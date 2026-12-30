//! 主循环：心跳、领单、开工、执行、提交和清理。
//!
//! 每个执行槽一个线程，槽位串行领单、并行执行，另有一个心跳线程。
//! 每个任务再带两个辅助线程：一个续租，一个盯着租约期限、退出信号和主人是否回来。
//! 任何一处要求停止都会置位同一个取消标志，沙箱和下载都检查它。
//!
//! 顺序遵守决策 D14：`start` 成功之前只取依赖、续租和拒单；之后不能拒单，
//! 放弃时只能提交 `infra_fault`。

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use base64::Engine as _;
use pmev_cas::local_store::LocalStore;
use pmev_cas::Hash;
use pmev_contract::cache_digest::{
    custody_digest, digest_key, BaselineFilter, DigestError, MAX_REPORTED_KEYS,
};
use pmev_contract::edge_v2::*;
use pmev_contract::pm_v1::{sanitize_detail, FailureClass};
use pmev_contract::tier::{home_sandbox_cap_mb, MemoryTier, HOME_LEAF_ESTIMATE_MB};
use pmev_sandbox::limits::{reserve_memory_cap, HostMemory, MIB};

use crate::client::{system_now_ms, Assigned, Backoff, CallError, EdgeClient, EncodedSubmission};
use crate::self_updater::{ActivityGate, TaskGuard};

/// 写一行运行日志。调用处只传类别和标识符，不传令牌、源码或诊断全文。
#[macro_export]
macro_rules! log {
    ($($arg:tt)*) => { eprintln!("pmev-worker: {}", format_args!($($arg)*)) };
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

// ---------------------------------------------------------------- 宿主机状态

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hold {
    /// 主人正在使用机器，或机器正忙。
    OwnerActive,
    /// 正在用电池供电，但电量还够跑完手上的任务。
    OnBattery,
    /// 电量不足，正在跑的任务也要停。
    LowBattery,
}

pub trait HostProbe: Sync {
    fn memory(&self) -> Option<HostMemory>;
    /// `own_jobs` 为真时本进程的任务正在占用 CPU，不能把它算成主人在用。
    fn hold(&self, own_jobs: bool) -> Option<Hold>;
    /// `/proc/pressure/memory` 的 `some avg10`，测不到时为零。
    fn memory_pressure(&self) -> f64;
}

// ---------------------------------------------------------------- 任务控制

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stop {
    /// 租约过期，或服务端说它已失效。结果作废。
    LeaseLost,
    /// 服务端不再需要结果。
    Cancelled,
    Shutdown,
    HostBusy,
    LowBattery,
}

impl Stop {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::LeaseLost => "lease lost",
            Self::Cancelled => "cancelled by the server",
            Self::Shutdown => "worker is shutting down",
            Self::HostBusy => "owner is using the machine",
            Self::LowBattery => "battery is low",
        }
    }
}

/// 一个任务的共享状态。
#[derive(Debug)]
pub struct JobControl {
    cancel: Arc<AtomicBool>,
    stop: Mutex<Option<Stop>>,
    phase: Mutex<ExecutionPhase>,
    deadline: Mutex<Instant>,
    started: AtomicBool,
    done: AtomicBool,
}

impl JobControl {
    pub fn new(deadline: Instant) -> Self {
        Self {
            cancel: Arc::new(AtomicBool::new(false)),
            stop: Mutex::new(None),
            phase: Mutex::new(ExecutionPhase::FetchingDeps),
            deadline: Mutex::new(deadline),
            started: AtomicBool::new(false),
            done: AtomicBool::new(false),
        }
    }

    /// 交给沙箱和下载器检查。
    pub fn cancel_flag(&self) -> &Arc<AtomicBool> {
        &self.cancel
    }

    pub fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::SeqCst)
    }

    /// 只记第一个原因。
    pub fn stop(&self, reason: Stop) {
        lock(&self.stop).get_or_insert(reason);
        self.cancel.store(true, Ordering::SeqCst);
    }

    /// 只在尚未请求开工时停下。请求一旦发出，服务端可能已经计次。
    fn stop_before_start(&self, reason: Stop) {
        let mut stop = lock(&self.stop);
        if !self.started.load(Ordering::SeqCst) {
            stop.get_or_insert(reason);
            self.cancel.store(true, Ordering::SeqCst);
        }
    }

    /// 发出开工请求之前调用。已经停下时返回 `false`。
    fn begin_start(&self) -> bool {
        // 与 `stop_before_start` 共用一把锁，两者只有一个生效。
        let stop = lock(&self.stop);
        if stop.is_none() {
            self.started.store(true, Ordering::SeqCst);
        }
        stop.is_none()
    }

    pub fn stop_reason(&self) -> Option<Stop> {
        *lock(&self.stop)
    }

    pub fn set_phase(&self, phase: ExecutionPhase) {
        *lock(&self.phase) = phase;
    }

    fn phase(&self) -> ExecutionPhase {
        *lock(&self.phase)
    }

    fn deadline(&self) -> Instant {
        *lock(&self.deadline)
    }

    fn lease_over(&self) -> bool {
        Instant::now() >= self.deadline()
            || matches!(self.stop_reason(), Some(Stop::LeaseLost | Stop::Cancelled))
    }

    fn set_deadline(&self, deadline: Instant) {
        *lock(&self.deadline) = deadline;
    }
}

// ---------------------------------------------------------------- 执行引擎接口

#[derive(Debug)]
pub struct Submission {
    pub result: Box<EdgeResult>,
    /// 直传的 multipart 附件，按声明顺序。
    pub attachments: Vec<(&'static str, Vec<u8>)>,
    /// 分块凭证只持有匿名文件，工作区清理后仍可按块重发。
    pub chunk_file: Option<fs::File>,
}

impl From<EdgeResult> for Submission {
    fn from(result: EdgeResult) -> Self {
        Self {
            result: Box::new(result),
            attachments: Vec::new(),
            chunk_file: None,
        }
    }
}

pub fn infra_fault(class: FailureClass, detail: &str) -> Submission {
    EdgeResult::InfraFault(InfraFaultReport {
        failure_class: class,
        detail: sanitize_detail(detail),
    })
    .into()
}

const CERTIFICATE_TOO_LARGE: &str = "the center refused the certificate as too large";

/// 要分块发送的凭证。
struct ChunkedUpload {
    report: KproofReport,
    body: fs::File,
    /// 每一块送达后仍被要求重发的次数。
    strikes: Vec<u8>,
    /// 声称收齐、提交时又说缺块的次数。
    rounds: u8,
}

/// 分块上传没有完成的原因。
#[derive(Debug)]
enum NotSent {
    /// 租约已失效或任务被取消，结果作废。
    LeaseOver,
    Fault(FailureClass, String),
}

impl ChunkedUpload {
    const MAX_STRIKES: u8 = 3;

    /// 凭证太大时把附件从提交里取出来，留下只含元数据的提交。
    fn take(submission: &mut Submission) -> Option<Self> {
        let EdgeResult::KproofUploaded(report) = &*submission.result else {
            return None;
        };
        if !report.is_chunked() {
            return None;
        }
        let Some(body) = submission.chunk_file.take().filter(|file| {
            report.chunk_count() <= MAX_KPROOF_CHUNKS
                && file
                    .metadata()
                    .is_ok_and(|m| m.len() == report.encoded_size_bytes)
        }) else {
            *submission = infra_fault(FailureClass::Environment, "invalid certificate file");
            return None;
        };
        Some(Self {
            strikes: vec![0; report.chunk_count() as usize],
            rounds: 0,
            report: report.clone(),
            body,
        })
    }

    /// 中心可在提交时再次索要任意块，不能依赖上次读取的位置。
    fn read_chunk(&mut self, index: u32, buffer: &mut Vec<u8>) -> Result<(), NotSent> {
        let unreadable = || {
            NotSent::Fault(
                FailureClass::Environment,
                "cannot read a certificate chunk".into(),
            )
        };
        let len = self.report.chunk_len(index).ok_or_else(unreadable)? as usize;
        if len > buffer.capacity() {
            buffer.try_reserve_exact(len - buffer.len()).map_err(|_| {
                NotSent::Fault(FailureClass::ResourceLimit, "chunk buffer is full".into())
            })?;
        }
        buffer.resize(len, 0);
        self.body
            .seek(SeekFrom::Start(u64::from(index) * KPROOF_CHUNK_BYTES))
            .and_then(|_| self.body.read_exact(buffer))
            .map_err(|_| unreadable())
    }

    fn strike(&mut self, index: u32) -> Result<(), NotSent> {
        let strikes = self.strikes.get_mut(index as usize);
        let spent = strikes.is_none_or(|strikes| {
            *strikes += 1;
            *strikes > Self::MAX_STRIKES
        });
        if spent {
            return Err(NotSent::Fault(
                FailureClass::Environment,
                format!("the center keeps losing chunk {index} of the certificate"),
            ));
        }
        Ok(())
    }
}

/// Outcome of prewarming one pack from `HeartbeatResponse.prewarm_packs` while idle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrewarmOutcome {
    /// All modules of the pack are already verified and cached locally.
    AlreadyCached,
    /// Downloaded, verified, and stored the pack into local CAS.
    Downloaded,
    /// Interrupted because a job arrived, host became busy, update paused claims, or shutting down.
    Cancelled,
    /// Temporary network, server or unpack workspace pressure. Retry after backoff.
    TransientError,
    /// Not applicable or permanently unusable (e.g., no trust root, mismatched toolchain, corrupt).
    Skipped,
    /// Local CAS capacity ceiling reached; halt further prewarm attempts for this pack set.
    CapacityExceeded,
}

pub trait JobEngine: Sync {
    /// 已就绪的工作区。丢弃它就会清理磁盘。
    type Prepared;

    /// 本机现在确实能执行的能力。为空时不领单。
    fn capabilities(&self) -> BTreeSet<String>;
    /// 已装好并在沙箱里跑通过的工具链，中心只派用得上它们的任务。
    fn toolchains(&self) -> BTreeSet<String>;
    /// 当前 P2P 状态。默认未开启（D37）。
    fn p2p_status(&self) -> P2pStatus {
        crate::p2p::disabled_p2p_status()
    }
    /// 当前持有的包签名信任根版本号（若未配置则为 `None`）。
    fn trust_root_version(&self) -> Option<u64> {
        None
    }
    /// 将本地持久化信任根轮转到至少 `min_version`，返回同步后的当前版本。
    fn sync_trust_root(
        &self,
        _min_version: u64,
        _announced_base_url: Option<&str>,
        _cancel: &Arc<AtomicBool>,
    ) -> Result<u64, String> {
        Err("no pack_trust_root configured".to_owned())
    }
    /// 空闲时在后台提前下载并校验一个基础包入本地缓存（不占用任务租约）。
    fn prewarm_pack(&self, _pack: &PackRef, _cancel: &Arc<AtomicBool>) -> PrewarmOutcome {
        PrewarmOutcome::Skipped
    }
    /// `start` 之前的工作：取依赖、校验、拼装工作区。不得运行沙箱。
    fn prepare(
        &self,
        job: &ClaimAssignment,
        control: &JobControl,
    ) -> Result<Self::Prepared, DeclineReason>;
    /// `start` 之后的工作。
    fn execute(
        &self,
        prepared: Self::Prepared,
        job: &ClaimAssignment,
        control: &JobControl,
    ) -> Submission;
    fn store(&self) -> Option<&LocalStore>;
}

// ---------------------------------------------------------------- 运行器

#[derive(Debug, Clone)]
pub struct Settings {
    pub slots: u16,
    pub lean_threads: u16,
    pub claim_wait_secs: u8,
    /// 全部任务合计的内存上限，由配置给出，只会比自动计算的更低。
    pub max_memory_mb: Option<u32>,
    pub renew_interval: Duration,
    pub backoff_base: Duration,
    pub backoff_max: Duration,
    /// 令牌无效或版本过旧时，重试间隔至少这么长。
    pub refused_wait: Duration,
    /// 宿主机忙时多久再看一次。
    pub hold_poll: Duration,
    /// 退出时最多花这么久提交已有结果。
    pub shutdown_submit: Duration,
    pub status_file: Option<PathBuf>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            slots: 1,
            lean_threads: 1,
            claim_wait_secs: MAX_CLAIM_WAIT_SECS,
            max_memory_mb: None,
            renew_interval: Duration::from_secs(RENEW_INTERVAL_SECS.into()),
            backoff_base: Duration::from_secs(1),
            backoff_max: Duration::from_secs(300),
            refused_wait: Duration::from_secs(300),
            hold_poll: Duration::from_secs(5),
            shutdown_submit: Duration::from_secs(10),
            status_file: None,
        }
    }
}

const TICK: Duration = Duration::from_millis(50);
/// 同一节点各槽共用一个提前报空闲的额度，失败尝试也计入。
const CAPACITY_REFRESH_INTERVAL: Duration = Duration::from_secs(15);
/// `ExecutionSpec` 允许的最小沙箱。
const MIN_ASSIGNMENT_MB: u32 = 256;
const PREFERRED_SLOT_MB: u32 = 4 * 1024;
/// 部分额度可能接不到队首的大任务，尽早用整额再试。
const SPLIT_CLAIM_WAIT_SECS: u8 = 2;
/// 连续用部分额度接单后，留一次整额报价给等待中的大任务。
const MAX_PARTIAL_CLAIMS: u8 = 16;

/// 关停时只等一个短窗口，涵盖迟到响应和退租。更晚的租约由中心到期回收。
const CLAIM_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(1);

#[derive(Default, Clone, Copy)]
struct Admission {
    updater_paused: bool,
    draining: bool,
    quarantined: bool,
    heartbeat_failed: bool,
    trust_root_outdated: bool,
}

pub struct Runner<'a, E> {
    client: Arc<EdgeClient>,
    engine: &'a E,
    host: &'a dyn HostProbe,
    gate: Option<ActivityGate>,
    profile: NodeProfile,
    settings: Settings,
    shutdown: &'a AtomicBool,
    on_online: Option<Box<dyn Fn() + Send + Sync + 'a>>,
    /// 首次上线或断线重连时，等心跳和信任根检查完成再领单。
    online: AtomicBool,
    /// 与预留、开工决策互斥。不能使用跨越长轮询的 claiming 锁。
    admission: Mutex<Admission>,
    /// 首次在提交时发现要退出，由此定下的最晚离开时间。
    leave_by: OnceLock<Instant>,
    /// 中心只保留同一节点最后一个等待者。领单和空答、错误后的等待共用一个许可。
    claiming: Mutex<()>,
    running: Mutex<Running>,
    /// 中心在心跳里建议空闲时提前预热的资料包列表。
    prewarm_packs: Mutex<Vec<PackRef>>,
    /// 当前正在执行后台预热下载的取消标志，领单或暂停升级时可零延迟中断预热。
    active_prewarm_cancel: Mutex<Option<Arc<AtomicBool>>>,
    prewarm_done: AtomicUsize,
    prewarm_total: AtomicUsize,
}

#[derive(Debug, Default, Clone, Copy)]
struct Running {
    /// 经协商的满槽心跳发出前置位。只挡下一次领单，不挡已领租约。
    awaiting_capacity: bool,
    /// 与在途数一起采样，心跳无需等待长轮询持有的领单锁。
    partial_claims: u8,
    exclusive: bool,
    jobs: u16,
    memory_mb: u32,
}

#[derive(Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
enum ResourceConstraint {
    MemoryBound,
    ThreadBound,
    SingleSlotWholeBudget,
}

#[derive(Default)]
struct ClaimOffer {
    available_slots: u16,
    memory_class: Option<MemoryClass>,
    cap_mb: u32,
    free_ram_mb: u32,
    /// 包括另一槽位尚在执行时，拆分节点用剩余预算发出的报价。
    split: bool,
}

/// 持有换版守卫，直到执行或退单结束。预留失败也必须退还已领的租约。
struct Pending<'a> {
    assigned: Assigned,
    slot: Option<Slot<'a>>,
    _guard: Option<TaskGuard>,
}

/// 任务占用的槽位和内存额度，丢弃时归还。
struct Slot<'a> {
    running: &'a Mutex<Running>,
    memory_mb: u32,
}

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        let mut running = lock(self.running);
        running.jobs -= 1;
        running.memory_mb -= self.memory_mb;
        if running.jobs == 0 {
            running.exclusive = false;
        }
    }
}

/// 作用域内的辅助线程靠它退出，发生 panic 时也会置位。
struct Done<'a>(&'a AtomicBool);

impl Drop for Done<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

impl<'a, E: JobEngine> Runner<'a, E> {
    pub fn new(
        client: Arc<EdgeClient>,
        engine: &'a E,
        host: &'a dyn HostProbe,
        profile: NodeProfile,
        settings: Settings,
        shutdown: &'a AtomicBool,
    ) -> Self {
        Self {
            client,
            engine,
            host,
            gate: None,
            profile,
            settings,
            shutdown,
            on_online: None,
            online: AtomicBool::new(false),
            admission: Mutex::default(),
            leave_by: OnceLock::new(),
            claiming: Mutex::new(()),
            running: Mutex::default(),
            prewarm_packs: Mutex::new(Vec::new()),
            active_prewarm_cancel: Mutex::new(None),
            prewarm_done: AtomicUsize::new(0),
            prewarm_total: AtomicUsize::new(0),
        }
    }

    pub fn with_gate(mut self, gate: ActivityGate) -> Self {
        self.gate = Some(gate);
        self
    }

    /// 首次心跳成功后调用一次，用来确认新版本可用。
    pub fn with_on_online(mut self, call: impl Fn() + Send + Sync + 'a) -> Self {
        self.on_online = Some(Box::new(call));
        self
    }

    pub fn pause_claims(&self, paused: bool) {
        lock(&self.admission).updater_paused = paused;
        if paused {
            self.interrupt_prewarm();
        }
    }

    fn interrupt_prewarm(&self) {
        if let Some(flag) = lock(&self.active_prewarm_cancel).as_ref() {
            flag.store(true, Ordering::SeqCst);
        }
    }

    /// 一直运行到 `shutdown` 置位，返回前所有任务都已停止并清理。
    pub fn run(&self) {
        thread::scope(|scope| {
            scope.spawn(|| self.heartbeat_loop());
            scope.spawn(|| self.prewarm_loop());
            for _ in 0..self.effective_slots() {
                scope.spawn(|| self.slot_loop());
            }
        });
    }

    fn stopping(&self) -> bool {
        self.shutdown.load(Ordering::SeqCst)
    }

    fn backoff(&self) -> Backoff {
        Backoff::new(self.settings.backoff_base, self.settings.backoff_max)
    }

    /// 可被退出信号打断的等待。
    fn pause(&self, wait: Duration) {
        let until = Instant::now() + wait;
        while !self.stopping() {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return;
            }
            thread::sleep(left.min(TICK));
        }
    }

    /// 服务端明确拒绝本节点时等久一些，但不退出：退出会耗尽新版本的试启动次数。
    fn wait_after(&self, error: &CallError, backoff: &mut Backoff) -> Duration {
        let wait = backoff.after(error);
        if error.is_transient() {
            wait
        } else {
            wait.max(self.settings.refused_wait)
        }
    }

    // ------------------------------------------------------------ 心跳

    fn heartbeat_loop(&self) {
        let mut cache = CacheReporter::new(system_now_ms());
        let mut backoff = self.backoff();
        let mut send_profile = true;
        let mut custody: Option<CustodyResponse> = None;
        let mut answered_early = false;
        let mut confirmed = false;
        let mut refresh_after = Instant::now();
        let mut refresh = None;
        while !self.stopping() {
            let early = refresh.is_some();
            let capacity = refresh.take().unwrap_or_else(|| self.capacity_report());
            let negotiated = self.client.accepts_capacity_report();
            let busy = negotiated
                && capacity.capacity_reason == "slots_busy"
                && capacity.available_slots == 0;
            if busy {
                // 探测宿主机时不持锁。若期间已还槽，丢掉旧快照重采；否则先关领单口，
                // 再发请求，连忙回包在途期间的还槽也不会抢跑。
                let mut running = lock(&self.running);
                if running.jobs != capacity.active_slots
                    || (!running.exclusive && running.jobs < capacity.effective_slots)
                {
                    continue;
                }
                running.awaiting_capacity = true;
            }
            let request = HeartbeatRequest {
                protocol_version: EDGE_PROTOCOL_VERSION,
                worker_id: self.client.worker_id().to_owned(),
                free_ram_mb: self.free_memory_mb(),
                sandbox_slots_free: capacity.available_slots,
                p2p: self.engine.p2p_status(),
                cache: cache.next(self.engine.store()),
                profile: send_profile.then(|| self.profile.clone()),
                custody_response: custody.clone(),
                trust_root_version: self.engine.trust_root_version(),
            };
            if early {
                refresh_after = Instant::now() + CAPACITY_REFRESH_INTERVAL;
            }
            let wait = match self.client.heartbeat(&request, &capacity) {
                Ok(mut reply) => {
                    backoff.reset();
                    cache.acknowledged(reply.need_baseline);
                    send_profile = reply.need_profile;
                    self.apply_heartbeat_admission(&reply);
                    // 心跳线程独占协商状态。先处理排空和信任根，再按本次确实发出的
                    // 容量报告解锁；中心撤销协商则恢复旧路径。
                    if !self.client.accepts_capacity_report()
                        || (negotiated
                            && capacity.capacity_reason == "ok"
                            && capacity.available_slots > 0
                            && self.check_admission().is_ok())
                    {
                        lock(&self.running).awaiting_capacity = false;
                    }
                    if !reply.prewarm_packs.is_empty() {
                        reply
                            .prewarm_packs
                            .retain(|pack| !pmev_cas::r2_fetcher::is_presigned_pack(pack));
                        let mut queue = lock(&self.prewarm_packs);
                        if *queue != reply.prewarm_packs {
                            self.prewarm_total
                                .store(reply.prewarm_packs.len(), Ordering::Relaxed);
                            *queue = reply.prewarm_packs.clone();
                        }
                    }
                    if !self.online.swap(true, Ordering::SeqCst) {
                        log!("online as {}", self.client.worker_id());
                    }
                    if !confirmed {
                        confirmed = true;
                        if let Some(call) = &self.on_online {
                            call();
                        }
                    }
                    self.write_status(&reply);
                    custody = reply
                        .custody_challenge
                        .map(|challenge| answer_custody(&challenge, self.engine.store()));
                    // 质询有时限，尽快答复；但不连续提前，否则一答一问会变成空转。
                    if custody.is_some() && !answered_early {
                        answered_early = true;
                        TICK
                    } else {
                        answered_early = false;
                        let wait = Duration::from_secs(reply.next_heartbeat_secs.into());
                        if busy && self.client.accepts_capacity_report() {
                            refresh =
                                self.wait_for_capacity(wait, refresh_after, capacity.active_slots);
                            continue;
                        }
                        wait
                    }
                }
                Err(error) => {
                    let wait = self.wait_after(&error, &mut backoff);
                    self.note_quarantine(&error);
                    lock(&self.admission).heartbeat_failed = true;
                    if self.online.swap(false, Ordering::SeqCst) || !error.is_transient() {
                        log!("heartbeat failed: {error}; retrying in {}s", wait.as_secs());
                    }
                    wait
                }
            };
            self.pause(wait);
        }
    }

    /// 仅在成功上报满槽后使用。还槽才重新探测，多个槽同时归还合并为一次。
    /// 临近定时心跳时直接用定时那一轮；质询和失败退避走原来的等待路径。
    fn wait_for_capacity(
        &self,
        wait: Duration,
        refresh_after: Instant,
        mut jobs: u16,
    ) -> Option<CapacityReport> {
        let due = Instant::now() + wait;
        while !self.stopping() {
            let now = Instant::now();
            if now >= due {
                break;
            }
            if now >= refresh_after && now + TICK < due {
                let running = *lock(&self.running);
                if running.jobs < jobs {
                    jobs = running.jobs;
                    let report = self.capacity_snapshot(running).0;
                    if report.capacity_reason == "ok" && report.available_slots > 0 {
                        return Some(report);
                    }
                }
            }
            thread::sleep((due - now).min(TICK));
        }
        None
    }

    /// 同一次心跳的排空与信任根要求一起生效，避免解除排空时短暂放行旧版本。
    fn apply_heartbeat_admission(&self, reply: &HeartbeatResponse) {
        let current = self.engine.trust_root_version();
        let required = reply
            .min_trust_root_version
            .filter(|min| current.is_none_or(|version| version < *min));
        let was_outdated = {
            let mut state = lock(&self.admission);
            state.draining = reply.drain;
            state.heartbeat_failed = false;
            if !reply.drain {
                state.quarantined = false;
            }
            std::mem::replace(&mut state.trust_root_outdated, required.is_some())
        };
        let Some(min_ver) = required else {
            if was_outdated {
                log!("trust root requirement satisfied or cleared; resuming claims");
            }
            return;
        };
        // 网络和验签不持准入锁。同步失败时保持暂停。
        let announced_base_url = reply.trust_root_base_url.as_deref();
        let cancel = Arc::new(AtomicBool::new(self.stopping()));
        let finished = AtomicBool::new(false);
        let outcome = thread::scope(|scope| {
            let cancel_watch = Arc::clone(&cancel);
            let done_flag = &finished;
            scope.spawn(move || {
                while !done_flag.load(Ordering::Acquire) {
                    if self.stopping() {
                        cancel_watch.store(true, Ordering::SeqCst);
                        return;
                    }
                    thread::sleep(TICK);
                }
            });
            let result = self
                .engine
                .sync_trust_root(min_ver, announced_base_url, &cancel);
            finished.store(true, Ordering::Release);
            result
        });
        match outcome {
            Ok(version) if version >= min_ver => {
                lock(&self.admission).trust_root_outdated = false;
                log!("rotated trust root to v{version} (center requires >= v{min_ver})");
            }
            Ok(version) => {
                if !was_outdated {
                    log!("trust root at v{version} is below required v{min_ver}; pausing claims");
                }
            }
            Err(error) => {
                if !was_outdated {
                    log!(
                        "trust root sync to v{min_ver} failed ({error}); pausing claims until updated"
                    );
                }
            }
        }
    }

    fn free_memory_mb(&self) -> u32 {
        self.host
            .memory()
            .map_or(0, |memory| to_mb(memory.available_bytes))
    }

    /// 运行中 cgroup 可能缩容。注册时的档位失效后，不再按旧档位领单或开工。
    fn memory_for_jobs(&self) -> Option<HostMemory> {
        let host = self.host.memory()?;
        let tier = MemoryTier::from_total_ram_mb(to_mb(host.total_bytes))?;
        (tier >= self.profile.memory_tier).then_some(host)
    }

    fn effective_slots(&self) -> u16 {
        self.settings
            .slots
            .min(self.profile.cpu_logical_cores.max(1) / self.settings.lean_threads.max(1))
    }

    fn reservation_limit_mb(&self) -> u32 {
        self.profile
            .sandbox_cap_ram_mb
            .min(self.settings.max_memory_mb.unwrap_or(u32::MAX))
    }

    /// 领单时上报的空闲内存。中心按它定任务的内存上限，而 [`Self::reserve`] 会在领到后按当时的
    /// 空闲内存复核；长轮询期间空闲内存常会少一些，所以先留出余量，否则领到的任务都得拒掉。
    fn claim_offer(&self, whole: bool) -> ClaimOffer {
        let running = *lock(&self.running);
        self.offer_for(whole, running)
    }

    fn offer_for(&self, whole: bool, running: Running) -> ClaimOffer {
        if running.exclusive {
            return ClaimOffer::default();
        }
        let Some(host) = self.memory_for_jobs() else {
            return ClaimOffer::default();
        };
        let total = to_mb(host.total_bytes);
        // 商不超过原值，转换不会失败。
        let steady = u32::try_from(u64::from(to_mb(host.available_bytes)) * 85 / 100).unwrap_or(0);
        // 对累计预留总和应用 min(空闲的 60%, 总内存 50%, max_memory_mb)（O3）。
        let budget = home_sandbox_cap_mb(total, steady).min(self.reservation_limit_mb());
        let room = budget.saturating_sub(running.memory_mb);
        let slots = self.effective_slots();
        if slots > 1 && running.jobs > 0 && room < HOME_LEAF_ESTIMATE_MB {
            // 其余槽位暂时让出，避免持有领单权等待一次不能接普通任务的长轮询。
            return ClaimOffer::default();
        }
        let remaining = slots.saturating_sub(running.jobs);
        let parts = u32::from(remaining).min(room / HOME_LEAF_ESTIMATE_MB);
        let tier_cap = self.profile.memory_tier.sandbox_ram_mb();
        let full_cap = room.min(tier_cap);
        // Only an idle node can offer an exclusive sandbox. Small and single-slot
        // nodes keep accepting either class at the full live cap.
        let can_split = slots > 1 && budget >= 2 * HOME_LEAF_ESTIMATE_MB;
        let cap_mb = if can_split && parts >= 2 && !whole {
            // 优先给当前任务 4 GiB，同时为其余可用槽保留普通任务所需的额度。
            (room / parts)
                .max(PREFERRED_SLOT_MB)
                .min(room - (parts - 1) * HOME_LEAF_ESTIMATE_MB)
                .min(full_cap)
        } else {
            full_cap
        };
        let free_ram_mb = if self.profile.memory_tier == MemoryTier::T4_128G {
            // 中心对这一档直接用上报值作上限，不再乘 60%。
            cap_mb
        } else {
            // 中心向下取整，反推时须向上取整。4096 MiB 需上报 6827。
            u32::try_from((u64::from(cap_mb) * 100).div_ceil(60)).unwrap_or(u32::MAX)
        };
        let split = can_split && (!whole || running.jobs > 0);
        ClaimOffer {
            available_slots: if cap_mb < MIN_ASSIGNMENT_MB {
                0
            } else {
                remaining.min(u16::try_from(parts.max(1)).unwrap_or(u16::MAX))
            },
            cap_mb,
            free_ram_mb,
            split,
            memory_class: if split {
                Some(MemoryClass::Split)
            } else if can_split {
                Some(MemoryClass::Whole)
            } else {
                None
            },
        }
    }

    /// Capacity for ordinary leaves. A smaller idle node can still take one narrow job.
    fn capacity(&self, running: Running) -> (u16, Option<ResourceConstraint>) {
        let slots = self.effective_slots();
        let available = self.offer_for(false, running).available_slots;
        let free = slots.saturating_sub(running.jobs);
        let reason = if available < free {
            Some(ResourceConstraint::MemoryBound)
        } else if slots < self.settings.slots {
            Some(ResourceConstraint::ThreadBound)
        } else if slots == 1 {
            Some(ResourceConstraint::SingleSlotWholeBudget)
        } else {
            None
        };
        (available, reason)
    }

    fn capacity_report(&self) -> CapacityReport {
        let running = *lock(&self.running);
        self.capacity_snapshot(running).0
    }

    fn capacity_snapshot(&self, running: Running) -> (CapacityReport, Option<ResourceConstraint>) {
        let capabilities = self.engine.capabilities();
        let toolchains = self.engine.toolchains();
        let effective_slots = self.effective_slots();
        let (mut available, constraint) = self.capacity(running);
        let admission = *lock(&self.admission);
        let reason = if self.stopping() || admission.draining || admission.quarantined {
            "draining"
        } else if admission.updater_paused {
            "paused"
        } else if admission.trust_root_outdated {
            "trust_root"
        } else if admission.heartbeat_failed {
            "heartbeat_failed"
        } else if capabilities.is_empty() || toolchains.is_empty() {
            "no_capability"
        } else if self.host.hold(running.jobs > 0).is_some() {
            "host_busy"
        } else if running.partial_claims >= MAX_PARTIAL_CLAIMS && running.jobs > 0 {
            "draining"
        } else if running.exclusive || running.jobs >= effective_slots {
            "slots_busy"
        } else if available == 0 {
            "insufficient_memory"
        } else {
            "ok"
        };
        if reason != "ok" {
            available = 0;
        } else if running.partial_claims >= MAX_PARTIAL_CLAIMS {
            // 排空后先给一份整额任务报价。
            available = available.min(1);
        }
        let report = CapacityReport {
            configured_slots: self.settings.slots,
            effective_slots,
            active_slots: running.jobs,
            available_slots: available,
            capabilities,
            toolchains,
            private_packs: true,
            capacity_reason: reason.into(),
        };
        (report, constraint)
    }

    /// 供 `status` 子命令读取。写失败不影响运行。
    fn write_status(&self, reply: &HeartbeatResponse) {
        let Some(path) = &self.settings.status_file else {
            return;
        };
        let usage = self.engine.store().map(LocalStore::usage);
        let p2p = self.engine.p2p_status();
        let running = *lock(&self.running);
        let (capacity, constraint) = self.capacity_snapshot(running);
        let trust_root_outdated = lock(&self.admission).trust_root_outdated;
        let status = serde_json::json!({
            "worker_id": self.client.worker_id(),
            "updated_at_ms": system_now_ms(),
            "draining": reply.drain,
            "running_jobs": running.jobs,
            "reserved_memory_mb": running.memory_mb,
            "effective_slots": capacity.effective_slots,
            "lean_threads": self.settings.lean_threads,
            "resource_constraint": constraint,
            "sandbox_slots_free": capacity.available_slots,
            "capacity_reason": capacity.capacity_reason,
            "slots": self.settings.slots,
            "total_ram_mb": self.profile.total_ram_mb,
            "sandbox_cap_ram_mb": self.profile.sandbox_cap_ram_mb,
            "cpu_logical_cores": self.profile.cpu_logical_cores,
            "memory_tier": self.profile.memory_tier,
            "capabilities": capacity.capabilities,
            "p2p_enabled": p2p.iroh_node_id.is_some(),
            "p2p_upload_limit_kbps": p2p.upload_limit_kbps,
            "trust_root_version": self.engine.trust_root_version(),
            "min_trust_root_version": reply.min_trust_root_version,
            "trust_root_outdated": trust_root_outdated,
            "prewarm_packs_done": self.prewarm_done.load(Ordering::Relaxed),
            "prewarm_packs_total": self.prewarm_total.load(Ordering::Relaxed),
            "cache_used_bytes": usage.map(|usage| usage.used),
            "cache_capacity_bytes": usage.map(|usage| usage.capacity),
        });
        let staged = path.with_extension("tmp");
        let _ = fs::write(&staged, status.to_string()).and_then(|()| fs::rename(&staged, path));
    }

    // ------------------------------------------------------------ 空闲预热

    /// 仅在完全空闲、未停机、未排空、未暂停升级、信任根有效且宿主机空闲时做后台预热。
    fn may_prewarm(&self) -> bool {
        self.online.load(Ordering::SeqCst)
            && self.check_admission().is_ok()
            && lock(&self.running).jobs == 0
            && self.host.hold(false).is_none()
    }

    /// 消费心跳下发的 `prewarm_packs`，在不占任务租约的前提下于空闲期预先下载基础包。
    fn prewarm_loop(&self) {
        type PackListKey = (Option<u64>, Vec<(String, String)>);
        let mut backoff = self.backoff();
        let mut settled: HashSet<(Option<u64>, String, String)> = HashSet::new();
        let mut capacity_blocked_key: Option<PackListKey> = None;
        let idle_poll = self.settings.hold_poll.min(Duration::from_secs(1));
        while !self.stopping() {
            if !self.may_prewarm() {
                self.pause(idle_poll);
                continue;
            }
            let packs = lock(&self.prewarm_packs).clone();
            if packs.is_empty() {
                self.pause(idle_poll);
                continue;
            }
            let trust_ver = self.engine.trust_root_version();
            let list_sig: Vec<(String, String)> = packs
                .iter()
                .map(|p| (p.pack_id.clone(), p.bao_root.clone()))
                .collect();
            if capacity_blocked_key
                .as_ref()
                .is_some_and(|(v, sig)| *v == trust_ver && *sig == list_sig)
            {
                self.pause(self.settings.hold_poll);
                continue;
            }
            let done_count = packs
                .iter()
                .filter(|p| settled.contains(&(trust_ver, p.pack_id.clone(), p.bao_root.clone())))
                .count();
            self.prewarm_done.store(done_count, Ordering::Relaxed);
            self.prewarm_total.store(packs.len(), Ordering::Relaxed);
            let Some((index, pack)) = packs.iter().enumerate().find(|(_, p)| {
                !settled.contains(&(trust_ver, p.pack_id.clone(), p.bao_root.clone()))
            }) else {
                self.pause(self.settings.hold_poll);
                continue;
            };

            let cancel = Arc::new(AtomicBool::new(false));
            *lock(&self.active_prewarm_cancel) = Some(Arc::clone(&cancel));
            if !self.may_prewarm() {
                cancel.store(true, Ordering::SeqCst);
            }
            let finished = AtomicBool::new(false);
            let outcome = thread::scope(|scope| {
                let cancel_watch = Arc::clone(&cancel);
                let done_flag = &finished;
                scope.spawn(move || {
                    while !done_flag.load(Ordering::Acquire) {
                        if !self.may_prewarm() {
                            cancel_watch.store(true, Ordering::SeqCst);
                            return;
                        }
                        thread::sleep(TICK);
                    }
                });
                let result = self.engine.prewarm_pack(pack, &cancel);
                finished.store(true, Ordering::Release);
                result
            });
            *lock(&self.active_prewarm_cancel) = None;

            let key = (trust_ver, pack.pack_id.clone(), pack.bao_root.clone());
            match outcome {
                PrewarmOutcome::AlreadyCached => {
                    settled.insert(key);
                    self.prewarm_done.store(done_count + 1, Ordering::Relaxed);
                    backoff.reset();
                }
                PrewarmOutcome::Downloaded => {
                    settled.insert(key);
                    let now_done = done_count + 1;
                    self.prewarm_done.store(now_done, Ordering::Relaxed);
                    backoff.reset();
                    log!(
                        "prewarmed pack {} ({}/{})",
                        pack.pack_id,
                        now_done,
                        packs.len()
                    );
                }
                PrewarmOutcome::Skipped => {
                    settled.insert(key);
                    self.prewarm_done.store(done_count + 1, Ordering::Relaxed);
                }
                PrewarmOutcome::CapacityExceeded => {
                    log!(
                        "prewarm paused at pack {}: local cache capacity reached",
                        pack.pack_id
                    );
                    capacity_blocked_key = Some((trust_ver, list_sig));
                }
                PrewarmOutcome::Cancelled => {
                    // Interrupted by a claimed job, host activity, pause, drain, or shutdown.
                    // Leave unsettled without backoff so prewarming resumes once idle.
                }
                PrewarmOutcome::TransientError => {
                    let wait = backoff.next();
                    log!(
                        "prewarm pack {} ({}/{}) transient error; retrying in {}s",
                        pack.pack_id,
                        index + 1,
                        packs.len(),
                        wait.as_secs()
                    );
                    self.pause(wait);
                }
            }
        }
    }

    // ------------------------------------------------------------ 领单

    /// 守卫只跨越本地决策，不跨越宿主机探测、网络请求或执行。
    fn admission_guard(&self) -> Result<MutexGuard<'_, Admission>, DeclineReason> {
        let state = lock(&self.admission);
        if self.stopping() || state.updater_paused || state.draining || state.quarantined {
            return Err(DeclineReason::ShuttingDown);
        }
        if state.heartbeat_failed || state.trust_root_outdated {
            return Err(DeclineReason::DependencyUnavailable);
        }
        Ok(state)
    }

    fn check_admission(&self) -> Result<(), DeclineReason> {
        self.admission_guard().map(drop)
    }

    fn may_claim(&self) -> Result<(), DeclineReason> {
        self.check_admission()?;
        if !self.online.load(Ordering::SeqCst) {
            return Err(DeclineReason::DependencyUnavailable);
        }
        if self.host_hold().is_some() {
            return Err(DeclineReason::HostBusy);
        }
        Ok(())
    }

    fn note_quarantine(&self, error: &CallError) {
        if matches!(error, CallError::Edge(EdgeErrorCode::WorkerQuarantined)) {
            lock(&self.admission).quarantined = true;
        }
    }

    fn host_hold(&self) -> Option<Hold> {
        let own_jobs = lock(&self.running).jobs > 0;
        self.host.hold(own_jobs)
    }

    fn slot_loop(&self) {
        let mut backoff = self.backoff();
        while let Some(pending) = self.next_assignment(&mut backoff) {
            if self.run_job(pending) {
                backoff.reset();
            } else {
                // 拒单后立刻再领，多半还是同一个做不了的任务。
                self.pause(backoff.next());
            }
        }
    }

    /// 只允许一个槽位长轮询。取到许可后再检查停机、宿主机和可用资源。
    /// 领到任务后先预留内存，再交给下一槽位。取依赖、执行和退单都在领单锁之外。
    fn next_assignment(&self, backoff: &mut Backoff) -> Option<Pending<'_>> {
        let mut permit = lock(&self.claiming);
        let mut whole = false;
        while !self.stopping() {
            // 暂停补位，等已有槽位归还预留。这里只持有领单许可，执行和清理不需要它。
            let running = *lock(&self.running);
            if running.awaiting_capacity {
                self.pause(TICK);
                continue;
            }
            if running.partial_claims >= MAX_PARTIAL_CLAIMS {
                if running.jobs > 0 {
                    self.pause(TICK);
                    continue;
                }
                whole = true;
            }
            let capabilities = self.engine.capabilities();
            if capabilities.is_empty() || self.may_claim().is_err() {
                self.pause(self.settings.hold_poll);
                continue;
            }
            let offer = self.claim_offer(whole);
            if offer.cap_mb < MIN_ASSIGNMENT_MB {
                self.pause(self.settings.hold_poll.min(Duration::from_millis(200)));
                continue;
            }
            // 换版与任务互斥：先占住守卫再领单。
            let guard = match self.gate.as_ref().map(ActivityGate::begin_task) {
                None => None,
                Some(Ok(Some(guard))) => Some(guard),
                Some(Ok(None)) => {
                    self.pause(self.settings.hold_poll);
                    continue;
                }
                Some(Err(error)) => {
                    log!("cannot take the activity lock: {error}");
                    self.pause(backoff.next());
                    continue;
                }
            };
            let wait_secs = if whole {
                // 旧中心忽略分槽请求头，仍按最短一秒处理整额探测。
                0
            } else if offer.split {
                self.settings.claim_wait_secs.min(SPLIT_CLAIM_WAIT_SECS)
            } else if self.settings.claim_wait_secs >= 10 {
                // Phase-desync jitter `[w-4, w]` breaks 200-worker 25.0s lockstep waves
                // hitting `BlockingGate(8)` with 0ms blind gap between long polls.
                let span = 5u64;
                let offset = (std::hash::BuildHasher::hash_one(
                    &std::collections::hash_map::RandomState::new(),
                    self.client.worker_id(),
                ) % span) as u8;
                self.settings.claim_wait_secs.saturating_sub(offset)
            } else {
                self.settings.claim_wait_secs
            };
            let request = ClaimRequest {
                protocol_version: EDGE_PROTOCOL_VERSION,
                worker_id: self.client.worker_id().to_owned(),
                wait_secs,
                memory_tier: self.profile.memory_tier,
                free_ram_mb: offer.free_ram_mb,
                capabilities,
                toolchains: self.engine.toolchains(),
            };
            if self.check_admission().is_err() || lock(&self.running).awaiting_capacity {
                continue;
            }
            let began = Instant::now();
            let (claimed, guard) = self.claim(request, offer.memory_class, guard)?;
            match claimed {
                Ok(Some(assigned)) => {
                    // 响应可能跨过暂停或排空。拒单在领单锁外进行，且不占用槽位。
                    if let Err(reason) = self.may_claim() {
                        drop(permit);
                        let lease = assigned.assignment.lease.lease_ref();
                        let _ = self.client.decline_promptly(&lease, reason);
                        drop(guard);
                        permit = lock(&self.claiming);
                        continue;
                    }
                    let cap = assigned.assignment.execution_spec.memory_cap_mb;
                    let reservation = if offer.split {
                        Some(MemoryClass::Split)
                    } else {
                        (cap >= offer.cap_mb).then_some(MemoryClass::Whole)
                    };
                    let slot = self.reserve_for_claim(cap, reservation);
                    return Some(Pending {
                        assigned,
                        slot,
                        _guard: guard,
                    });
                }
                Ok(None) => {
                    drop(guard);
                    if !offer.split {
                        lock(&self.running).partial_claims = 0;
                    }
                    whole = offer.split && lock(&self.running).jobs == 0;
                    backoff.reset();
                    self.pause(self.empty_claim_delay(wait_secs, began.elapsed()));
                }
                Err(error) => {
                    self.note_quarantine(&error);
                    drop(guard);
                    let wait = self.wait_after(&error, backoff);
                    log!("claim failed: {error}; retrying in {}s", wait.as_secs());
                    self.pause(wait);
                }
            }
        }
        None
    }

    /// 正常到期立即续领。连一半都没等到的空答只做一次基础退避，避免拖长后续重试。
    fn empty_claim_delay(&self, wait_secs: u8, elapsed: Duration) -> Duration {
        let wait = Duration::from_secs(wait_secs.into());
        if elapsed < wait / 2 {
            self.backoff().next()
        } else {
            Duration::ZERO
        }
    }

    /// 单轮询许可的持有者负责等待后台线程。零容量通道保证只有一方接管租约。
    /// 停机时先断开接收端，再限时等待后台线程退租，避免主进程提前退出。
    #[allow(clippy::type_complexity)]
    fn claim(
        &self,
        request: ClaimRequest,
        memory_class: Option<MemoryClass>,
        guard: Option<TaskGuard>,
    ) -> Option<(Result<Option<Assigned>, CallError>, Option<TaskGuard>)> {
        let (sender, receiver) = mpsc::sync_channel(0);
        let client = Arc::clone(&self.client);
        let abort = Arc::new(AtomicBool::new(false));
        let cancel = Arc::clone(&abort);
        let handle = thread::spawn(move || {
            let claimed = client.claim(&request, memory_class, &cancel);
            if let Err(mpsc::SendError((Ok(Some(assigned)), _guard))) =
                sender.send((claimed, guard))
            {
                let lease = assigned.assignment.lease.lease_ref();
                let _ = client.decline_promptly(&lease, DeclineReason::ShuttingDown);
            }
        });
        loop {
            match receiver.recv_timeout(TICK) {
                Ok(answer) => return Some(answer),
                Err(mpsc::RecvTimeoutError::Timeout) if !self.stopping() => {}
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    abort.store(true, Ordering::SeqCst);
                    drop(receiver);
                    let until = Instant::now() + CLAIM_SHUTDOWN_TIMEOUT;
                    while !handle.is_finished() {
                        let left = until.saturating_duration_since(Instant::now());
                        if left.is_zero() {
                            log!(
                                "claim cleanup timed out; leaving any outstanding lease to expire"
                            );
                            return None;
                        }
                        thread::sleep(left.min(TICK));
                    }
                    let _ = handle.join();
                    return None;
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    let error = CallError::Protocol("claim thread failed".into());
                    return Some((Err(error), None));
                }
            }
        }
    }

    #[cfg(test)]
    fn reserve(&self, memory_mb: u32) -> Option<Slot<'_>> {
        self.reserve_for_claim(memory_mb, None)
    }

    /// 按任务要求的上限预留内存。给不出时拒绝，不会悄悄降低上限再跑：
    /// 那样触顶会被误当成任务需要更大的机器。
    ///
    /// 对累计预留总和同时应用空闲内存 60% 与总内存 50% 上限（审查发现 O3）。
    fn reserve_for_claim(
        &self,
        memory_mb: u32,
        reservation: Option<MemoryClass>,
    ) -> Option<Slot<'_>> {
        let exclusive = reservation == Some(MemoryClass::Whole);
        let host = self.memory_for_jobs()?;
        let admission = self.admission_guard().ok()?;
        let mut running = lock(&self.running);
        if running.exclusive || (exclusive && running.jobs > 0) {
            return None;
        }
        let after = running.memory_mb.checked_add(memory_mb)?;
        if after > self.reservation_limit_mb()
            || memory_mb > self.profile.memory_tier.sandbox_ram_mb()
        {
            return None;
        }
        let requested = u64::from(memory_mb).checked_mul(MIB)?;
        let reserved = u64::from(running.memory_mb).checked_mul(MIB)?;
        let granted = reserve_memory_cap(host, reserved, requested)?;
        if granted < requested {
            return None;
        }
        // 预留成功与暂停补位同时生效，心跳不会看到第 16 单已接但仍可补位。
        running.partial_claims = if reservation == Some(MemoryClass::Split) {
            running.partial_claims + 1
        } else {
            0
        };
        running.exclusive = exclusive;
        running.memory_mb = after;
        running.jobs += 1;
        drop(running);
        drop(admission);
        self.interrupt_prewarm();
        Some(Slot {
            running: &self.running,
            memory_mb,
        })
    }

    // ------------------------------------------------------------ 任务

    /// 返回 `false` 表示拒了单或没能开工。
    fn run_job(&self, pending: Pending<'_>) -> bool {
        let Pending {
            assigned,
            slot,
            _guard,
        } = pending;
        let Assigned {
            assignment,
            deadline,
            r2_upload,
        } = assigned;
        let lease = assignment.lease.lease_ref();
        log!(
            "claimed {} ({})",
            lease.lease_id,
            assignment.execution_spec.capability
        );
        let control = JobControl::new(deadline);
        thread::scope(|scope| {
            let _done = Done(&control.done);
            let outcome = match self.check_admission() {
                Err(reason) => Err(reason),
                Ok(()) if slot.is_none() => Err(DeclineReason::InsufficientMemory),
                Ok(()) => {
                    scope.spawn(|| self.watch(&control));
                    scope.spawn(|| self.renew_loop(&lease, &control));
                    self.drive(&assignment, &lease, &control, r2_upload)
                }
            };
            // 退租不等待在途续租。先归还内存和槽位，换版守卫仍持有至退租结束。
            drop(slot);
            if let Err(reason) = outcome {
                self.give_back(&lease, &control, reason);
                return false;
            }
            true
        })
    }

    fn drive(
        &self,
        job: &ClaimAssignment,
        lease: &LeaseRef,
        control: &JobControl,
        r2_upload: bool,
    ) -> Result<(), DeclineReason> {
        let began = Instant::now();
        let prepared = self.prepare(job, control)?;
        self.start(lease, control)?;
        let submission = catch_unwind(AssertUnwindSafe(|| {
            self.engine.execute(prepared, job, control)
        }))
        .unwrap_or_else(|_| infra_fault(FailureClass::Environment, "internal worker error"));
        if let Some(stop @ (Stop::LeaseLost | Stop::Cancelled)) = control.stop_reason() {
            log!("{}: {}; result discarded", lease.lease_id, stop.as_str());
            return Ok(());
        }
        // 引擎不能替草稿声称正式通过，反之亦然。
        let submission = if submission
            .result
            .fits_capability(&job.execution_spec.capability)
        {
            submission
        } else {
            infra_fault(
                FailureClass::Environment,
                "result does not fit the capability",
            )
        };
        self.submit(lease, control, began, submission, r2_upload);
        Ok(())
    }

    fn prepare(
        &self,
        job: &ClaimAssignment,
        control: &JobControl,
    ) -> Result<E::Prepared, DeclineReason> {
        self.check_admission()?;
        if !self
            .engine
            .capabilities()
            .contains(&job.execution_spec.capability)
        {
            return Err(DeclineReason::UnsupportedEnvironment);
        }
        if job.execution_spec.zram_cap_mb > self.profile.zram_cap_mb {
            return Err(DeclineReason::InsufficientMemory);
        }
        let prepared = catch_unwind(AssertUnwindSafe(|| self.engine.prepare(job, control)))
            .unwrap_or(Err(DeclineReason::DependencyUnavailable));
        self.check_admission()?;
        let prepared = prepared?;
        // 下载可能花了很久，开工前再看一眼主人是否回来了。
        if self.host_hold_before_start() {
            control.stop(Stop::HostBusy);
        }
        if control.cancelled() {
            return Err(DeclineReason::HostBusy);
        }
        // 准备期间 cgroup 硬上限可能缩小。只复查档位和总内存，热缓存引起的
        // 可用内存波动由沙箱启动时按实时数值收紧，不因此退掉已准备好的任务。
        let host = self
            .memory_for_jobs()
            .ok_or(DeclineReason::InsufficientMemory)?;
        let reserved = u64::from(lock(&self.running).memory_mb) * MIB;
        if reserved > host.total_bytes / 2 {
            return Err(DeclineReason::InsufficientMemory);
        }
        Ok(prepared)
    }

    fn host_hold_before_start(&self) -> bool {
        // 自己已占着一个槽位，但还没有运行编译；只有别的任务才算自己的负载。
        let other_jobs = lock(&self.running).jobs > 1;
        self.host.hold(other_jobs).is_some()
    }

    /// 每次发请求前都复查。开工决策和暂停互斥，网络重试不持锁。
    fn start(&self, lease: &LeaseRef, control: &JobControl) -> Result<(), DeclineReason> {
        let mut backoff = self.backoff();
        while !control.cancelled() {
            if self.host_hold_before_start() {
                return Err(DeclineReason::HostBusy);
            }
            {
                let _admission = self.admission_guard()?;
                if !control.begin_start() {
                    break;
                }
            }
            match self.client.start(lease) {
                Ok(deadline) => {
                    control.set_deadline(deadline);
                    // 即使停止信号同时到达，也已经计次，按已开工处理。
                    return Ok(());
                }
                Err(error) if error.is_transient() => {
                    let until = Instant::now() + backoff.after(&error);
                    while Instant::now() < until && !control.cancelled() {
                        self.check_admission()?;
                        thread::sleep(TICK);
                    }
                }
                Err(CallError::Edge(EdgeErrorCode::StaleLease)) => control.stop(Stop::LeaseLost),
                Err(error) => {
                    self.note_quarantine(&error);
                    log!("{}: start refused: {error}", lease.lease_id);
                    break;
                }
            }
        }
        Err(DeclineReason::DependencyUnavailable)
    }

    /// 开工前放弃任务。
    fn give_back(&self, lease: &LeaseRef, control: &JobControl, reason: DeclineReason) {
        let reason = match control.stop_reason() {
            Some(stop @ (Stop::LeaseLost | Stop::Cancelled)) => {
                log!("{}: {}", lease.lease_id, stop.as_str());
                return;
            }
            Some(Stop::Shutdown) => DeclineReason::ShuttingDown,
            Some(Stop::HostBusy | Stop::LowBattery) => DeclineReason::HostBusy,
            None => reason,
        };
        log!("{}: declining: {reason:?}", lease.lease_id);
        let mut backoff = self.backoff();
        for _ in 0..3 {
            let prompt = reason == DeclineReason::ShuttingDown || self.check_admission().is_err();
            let reply = if prompt {
                self.client.decline_promptly(lease, reason)
            } else {
                self.client.decline(lease, reason)
            };
            match reply {
                Err(error)
                    if !prompt && error.is_transient() && Instant::now() < control.deadline() =>
                {
                    thread::sleep(backoff.next().min(Duration::from_secs(2)));
                }
                // `start` 其实成功了，只是响应丢失；此时只能如实报故障。
                Err(CallError::Edge(EdgeErrorCode::AlreadyStarted)) => {
                    let fault = infra_fault(
                        FailureClass::Environment,
                        "the node gave up before running the job",
                    );
                    self.submit(lease, control, Instant::now(), fault, false);
                    return;
                }
                _ => return,
            }
        }
    }

    /// 提交结果。响应丢失时原样重发，直到成功、被拒绝或租约到期。
    /// 装不进一个请求的凭证先分块送完。
    fn submit(
        &self,
        lease: &LeaseRef,
        control: &JobControl,
        began: Instant,
        mut submission: Submission,
        r2_upload: bool,
    ) {
        let elapsed_ms = u64::try_from(began.elapsed().as_millis()).unwrap_or(u64::MAX);
        let mut chunks = ChunkedUpload::take(&mut submission);
        loop {
            if let Some(upload) = &mut chunks {
                match self.send_chunks(lease, control, upload) {
                    Ok(()) => {}
                    Err(NotSent::LeaseOver) => {
                        log!("{}: lease is over; certificate discarded", lease.lease_id);
                        return;
                    }
                    Err(NotSent::Fault(class, detail)) => {
                        log!("{}: certificate not uploaded: {detail}", lease.lease_id);
                        submission = infra_fault(class, &detail);
                        chunks = None;
                    }
                }
            }
            let meta = SubmitResultRequest {
                protocol_version: EDGE_PROTOCOL_VERSION,
                worker_id: self.client.worker_id().to_owned(),
                lease: lease.clone(),
                elapsed_ms,
                result: (*submission.result).clone(),
            };
            let direct = r2_upload
                && matches!(&meta.result, EdgeResult::KproofUploaded(report) if !report.is_chunked());
            if direct {
                match self.submit_r2(control, &meta, &mut submission.attachments) {
                    Ok(()) | Err(NotSent::LeaseOver) => return,
                    Err(NotSent::Fault(class, detail)) => {
                        log!("{}: direct upload failed: {detail}", lease.lease_id);
                        submission = infra_fault(class, &detail);
                        continue;
                    }
                }
            }
            let encoded = match EncodedSubmission::new(&meta, &submission.attachments) {
                Ok(encoded) => encoded,
                Err(error) => {
                    log!("{}: cannot encode the result: {error}", lease.lease_id);
                    return;
                }
            };
            let refused = self.submit_encoded(lease, control, &encoded);
            // 被拒说明这次提交没有记录，可以换成别的内容。
            let Some(code) = refused else { return };
            let certificate = matches!(*submission.result, EdgeResult::KproofUploaded(_));
            let (class, detail) = match (code, &mut chunks) {
                // 直传的凭证也可能解压后超过上限。
                (EdgeErrorCode::PayloadTooLarge, _) if certificate => {
                    (FailureClass::ResourceLimit, CERTIFICATE_TOO_LARGE)
                }
                (EdgeErrorCode::IncompleteUpload, Some(upload))
                    if upload.rounds < ChunkedUpload::MAX_STRIKES =>
                {
                    upload.rounds += 1;
                    continue;
                }
                (EdgeErrorCode::IncompleteUpload, Some(_)) => (
                    FailureClass::Environment,
                    "the center keeps losing chunks of the certificate",
                ),
                // 每一块都对而整体对不上，重发同样的内容没有用。
                (EdgeErrorCode::InvalidRequest, Some(_)) => (
                    FailureClass::Environment,
                    "the center could not reassemble the certificate",
                ),
                _ => return,
            };
            submission = infra_fault(class, detail);
            chunks = None;
        }
    }

    /// 返回服务端明确拒绝时的错误码；送达或放弃时返回 `None`。
    fn submit_encoded(
        &self,
        lease: &LeaseRef,
        control: &JobControl,
        encoded: &EncodedSubmission,
    ) -> Option<EdgeErrorCode> {
        let mut backoff = self.backoff();
        let give_up = || {
            let now = Instant::now();
            control.lease_over() || self.leave_by().is_some_and(|end| now >= end)
        };
        loop {
            match self.client.submit(encoded, &give_up) {
                Ok(reply) => {
                    log!("{}: submitted: {:?}", lease.lease_id, reply.disposition);
                    return None;
                }
                Err(error) if error.is_transient() => {
                    log!("{}: submit failed: {error}", lease.lease_id);
                    let until = Instant::now() + backoff.after(&error);
                    while Instant::now() < until {
                        if give_up() {
                            log!("{}: gave up submitting", lease.lease_id);
                            return None;
                        }
                        thread::sleep(TICK);
                    }
                }
                Err(error) => {
                    log!("{}: result refused: {error}", lease.lease_id);
                    return match error {
                        CallError::Edge(code) => Some(code),
                        _ => None,
                    };
                }
            }
        }
    }

    /// 收到退出信号后，最晚何时放弃提交。
    fn leave_by(&self) -> Option<Instant> {
        self.stopping().then(|| {
            *self
                .leave_by
                .get_or_init(|| Instant::now() + self.settings.shutdown_submit)
        })
    }

    /// 退出时只用一半时间续传，另一半留给上报放弃。
    fn stopping_upload(&self) -> bool {
        self.leave_by()
            .is_some_and(|end| Instant::now() + self.settings.shutdown_submit / 2 >= end)
    }

    /// 失败后不把凭证重新放回中心的 multipart 通道。最多申请三次短效 PUT 授权，
    /// PUT 成功后原样重发完成消息，仅在中心明确答复未收齐时才重新申请授权。
    fn submit_r2(
        &self,
        control: &JobControl,
        meta: &SubmitResultRequest,
        attachments: &mut Vec<(&'static str, Vec<u8>)>,
    ) -> Result<(), NotSent> {
        use sha2::{Digest, Sha256};

        control.set_phase(ExecutionPhase::ExportingKproof);
        let environment = |detail: &str| NotSent::Fault(FailureClass::Environment, detail.into());
        if !matches!(attachments.as_slice(), [(PART_KPROOF, _)]) {
            return Err(environment("invalid certificate attachment"));
        }
        let body = Arc::new(attachments.remove(0).1);
        let digest = hex::encode(Sha256::digest(body.as_slice()));
        let mut backoff = self.backoff();
        let halt = || control.lease_over() || self.stopping_upload();
        let mut attempts = 0;
        loop {
            if control.lease_over() {
                return Err(NotSent::LeaseOver);
            }
            if self.stopping_upload() {
                return Err(environment("shutdown during certificate upload"));
            }
            attempts += 1;
            let error = match self.client.upload_r2(meta, &body, &digest, &halt) {
                Ok(complete) => match self.submit_encoded(&meta.lease, control, &complete) {
                    None => return Ok(()),
                    Some(code) => CallError::Edge(code),
                },
                Err(error) => error,
            };
            match error {
                CallError::Edge(EdgeErrorCode::StaleLease) => return Err(NotSent::LeaseOver),
                CallError::Edge(EdgeErrorCode::PayloadTooLarge) => {
                    return Err(NotSent::Fault(
                        FailureClass::ResourceLimit,
                        CERTIFICATE_TOO_LARGE.into(),
                    ));
                }
                CallError::Transient { .. } | CallError::Edge(EdgeErrorCode::IncompleteUpload)
                    if attempts < 3 =>
                {
                    let until = Instant::now() + backoff.after(&error);
                    while Instant::now() < until && !halt() {
                        thread::sleep(TICK);
                    }
                }
                _ if control.lease_over() => return Err(NotSent::LeaseOver),
                _ => return Err(environment(&format!("cannot upload certificate: {error}"))),
            }
        }
    }

    /// 逐块发送，直到服务端一块不缺。每次出错后先问进度，已收到的块不再发。
    fn send_chunks(
        &self,
        lease: &LeaseRef,
        control: &JobControl,
        upload: &mut ChunkedUpload,
    ) -> Result<(), NotSent> {
        control.set_phase(ExecutionPhase::ExportingKproof);
        let environment = |detail: String| NotSent::Fault(FailureClass::Environment, detail);
        let halt = || control.lease_over() || self.stopping_upload();
        let mut backoff = self.backoff();
        // Fresh upload (rounds == 0): start optimistically with chunk 0 to eliminate
        // one full cross-network probe RTT + SQLite write lock; probe only on resume.
        let mut next = (upload.rounds == 0).then_some(0);
        let mut buffer = Vec::new();
        loop {
            if control.lease_over() {
                return Err(NotSent::LeaseOver);
            }
            if self.stopping_upload() {
                return Err(environment(
                    "the worker shut down before the certificate was uploaded".into(),
                ));
            }
            let chunk = if let Some(index) = next {
                upload.read_chunk(index, &mut buffer)?;
                Some((index, buffer.as_slice()))
            } else {
                None
            };
            let wait = match self
                .client
                .kproof_chunk(lease, &upload.report, chunk, &halt)
            {
                Ok(missing) => {
                    let sent = std::mem::replace(&mut next, missing.first().copied());
                    match sent {
                        _ if missing.is_empty() => return Ok(()),
                        // 答复成功却仍说缺这一块。
                        Some(sent) if missing.contains(&sent) => {
                            upload.strike(sent)?;
                            backoff.next()
                        }
                        _ => {
                            backoff.reset();
                            continue;
                        }
                    }
                }
                Err(error) if error.is_transient() => {
                    if !halt() {
                        log!("{}: certificate upload: {error}", lease.lease_id);
                    }
                    next = None;
                    backoff.after(&error)
                }
                Err(CallError::Edge(EdgeErrorCode::StaleLease)) => return Err(NotSent::LeaseOver),
                Err(CallError::Edge(EdgeErrorCode::PayloadTooLarge)) => {
                    return Err(NotSent::Fault(
                        FailureClass::ResourceLimit,
                        CERTIFICATE_TOO_LARGE.into(),
                    ));
                }
                // 块在途中损坏时，服务端核对摘要会得到这个答复。
                Err(CallError::Edge(EdgeErrorCode::InvalidRequest)) if chunk.is_some() => {
                    if let Some(sent) = next.take() {
                        upload.strike(sent)?;
                    }
                    backoff.next()
                }
                Err(error) => {
                    return Err(environment(format!(
                        "cannot upload the certificate: {error}"
                    )))
                }
            };
            let until = Instant::now() + wait;
            while Instant::now() < until && !halt() {
                thread::sleep(TICK);
            }
        }
    }

    /// 不做网络请求，所以断网时也能准时停下。
    fn watch(&self, control: &JobControl) {
        let mut next_host_check = Instant::now() + self.settings.hold_poll;
        while !control.done.load(Ordering::SeqCst) {
            if Instant::now() >= control.deadline() {
                control.stop(Stop::LeaseLost);
            }
            if self.stopping() {
                control.stop(Stop::Shutdown);
            } else if lock(&self.admission).quarantined && control.started.load(Ordering::SeqCst) {
                // 中心隔离时撤销存量租约，普通 drain 不影响已开工的任务。
                control.stop(Stop::LeaseLost);
            }
            if Instant::now() >= next_host_check {
                next_host_check = Instant::now() + self.settings.hold_poll;
                match self.host.hold(true) {
                    Some(Hold::LowBattery) => control.stop(Stop::LowBattery),
                    // 已开工的任务受内存上限约束，让它跑完，免得白费一次尝试。
                    Some(_) => control.stop_before_start(Stop::HostBusy),
                    None => {}
                }
            }
            thread::sleep(TICK);
        }
    }

    fn renew_loop(&self, lease: &LeaseRef, control: &JobControl) {
        let mut backoff = self.backoff();
        let mut last = Instant::now();
        let mut retry_at: Option<Instant> = None;
        while !control.done.load(Ordering::SeqCst) {
            let now = Instant::now();
            // 租约比默认间隔短时，剩余时间过三分之一就续。
            let left = control.deadline().saturating_duration_since(last);
            let due = retry_at.unwrap_or(last + self.settings.renew_interval.min(left / 3));
            if now < due || now >= control.deadline() {
                thread::sleep(TICK);
                continue;
            }
            match self
                .client
                .renew(lease, control.phase(), self.host.memory_pressure())
            {
                Ok(renewed) => {
                    backoff.reset();
                    retry_at = None;
                    last = Instant::now();
                    control.set_deadline(renewed.deadline);
                    if renewed.cancel {
                        control.stop(Stop::Cancelled);
                        return;
                    }
                }
                Err(error) if error.is_transient() => {
                    let wait = backoff.after(&error).min(Duration::from_secs(10));
                    retry_at = Some(Instant::now() + wait);
                }
                Err(error) => {
                    self.note_quarantine(&error);
                    // 提交成功后租约随即失效，此时的拒绝不必记录。
                    if !control.done.load(Ordering::SeqCst) {
                        control.stop(Stop::LeaseLost);
                        log!("{}: renew refused: {error}", lease.lease_id);
                    }
                    return;
                }
            }
        }
    }
}

fn to_mb(bytes: u64) -> u32 {
    u32::try_from(bytes / MIB).unwrap_or(u32::MAX)
}

// ---------------------------------------------------------------- 缓存上报

/// 产生连续编号的缓存增量，中心要求时改发全量快照。未获确认的一条会原样重发，
/// 服务端按编号去重。
pub(crate) struct CacheReporter {
    incarnation: u64,
    seq: u64,
    generation: u64,
    reported: HashSet<u64>,
    /// 已见过的包及其全部文件。
    packs: HashMap<Hash, Vec<Hash>>,
    pending: Option<CacheReport>,
    want_baseline: bool,
}

impl CacheReporter {
    pub(crate) fn new(incarnation: u64) -> Self {
        Self {
            incarnation,
            seq: 0,
            generation: 0,
            reported: HashSet::new(),
            packs: HashMap::new(),
            pending: None,
            want_baseline: true,
        }
    }

    fn next(&mut self, store: Option<&LocalStore>) -> CacheReport {
        if let Some(pending) = &self.pending {
            return pending.clone();
        }
        let held = store.map(|store| self.held(store)).unwrap_or_default();
        if self.want_baseline {
            match self.snapshot(&held) {
                Ok(report) => return report,
                Err(error) => log!("cannot build the cache baseline: {error}"),
            }
        }
        self.diff(&held)
    }

    /// 文件齐全的包只报 bao_root，其余逐个报文件；超出上限时保留最近使用的。
    pub(crate) fn held(&mut self, store: &LocalStore) -> HashSet<u64> {
        let hashes = store.hashes();
        let present: HashSet<&Hash> = hashes.iter().collect();
        let roots = store.cached_pack_roots();
        let mut known = std::mem::take(&mut self.packs);
        for root in roots {
            // 清单由哈希命名，内容不变，每个包只解析一次。
            let files = known
                .remove(&root)
                .unwrap_or_else(|| store.pack_files(&root).unwrap_or_default());
            self.packs.insert(root, files);
        }
        let mut keys = Vec::new();
        let mut covered: HashSet<&Hash> = HashSet::new();
        for (root, files) in &self.packs {
            if !files.is_empty() && files.iter().all(|file| present.contains(file)) {
                keys.push(digest_key(root.as_bytes()));
                covered.extend(files);
            }
        }
        let loose = hashes.iter().filter(|hash| !covered.contains(hash));
        keys.into_iter()
            .chain(loose.map(|hash| digest_key(hash.as_bytes())))
            .take(MAX_REPORTED_KEYS)
            .collect()
    }

    /// 全量快照。它取代此前的全部增量，因此 `covers_seq` 是最后一条增量的编号，
    /// 本条消息不再另带增量。
    fn snapshot(&mut self, held: &HashSet<u64>) -> Result<CacheReport, DigestError> {
        let keys: Vec<u64> = held.iter().copied().collect();
        let filter = BaselineFilter::build(&keys)?.encode();
        self.generation += 1;
        self.reported = held.clone();
        let report = CacheReport {
            incarnation: self.incarnation,
            baseline: Some(BaselineDigest {
                generation: self.generation,
                covers_seq: self.seq,
                filter_b64: base64::engine::general_purpose::STANDARD.encode(filter),
            }),
            ..CacheReport::default()
        };
        self.pending = Some(report.clone());
        Ok(report)
    }

    fn diff(&mut self, held: &HashSet<u64>) -> CacheReport {
        // 先报淘汰：误称持有比漏报更糟。
        let evicted: Vec<u64> = self
            .reported
            .difference(held)
            .copied()
            .take(MAX_DELTA_KEYS)
            .collect();
        let added: Vec<u64> = held
            .difference(&self.reported)
            .copied()
            .take(MAX_DELTA_KEYS - evicted.len())
            .collect();
        if evicted.is_empty() && added.is_empty() {
            return CacheReport {
                incarnation: self.incarnation,
                ..CacheReport::default()
            };
        }
        self.seq += 1;
        for key in &evicted {
            self.reported.remove(key);
        }
        self.reported.extend(&added);
        let report = CacheReport {
            incarnation: self.incarnation,
            delta_seq: self.seq,
            delta_added: added,
            delta_evicted: evicted,
            baseline: None,
        };
        self.pending = Some(report.clone());
        report
    }

    fn acknowledged(&mut self, need_baseline: bool) {
        self.pending = None;
        self.want_baseline = need_baseline;
    }
}

/// `BLAKE3(nonce || 文件片段)`。文件不在、读不到或偏移越界都答“没有”，不编造。
fn answer_custody(challenge: &CustodyChallenge, store: Option<&LocalStore>) -> CustodyResponse {
    let digest = || -> Option<String> {
        let hash = Hash::from_hex(&challenge.file_blake3).ok()?;
        let nonce: [u8; 32] = hex::decode(&challenge.nonce).ok()?.try_into().ok()?;
        let object = store?.get(&hash)?;
        if challenge.byte_offset >= object.len() {
            return None;
        }
        let mut file = object.open().ok()?;
        file.seek(SeekFrom::Start(challenge.byte_offset)).ok()?;
        let mut slice = Vec::new();
        file.take(CUSTODY_SLICE_BYTES)
            .read_to_end(&mut slice)
            .ok()?;
        Some(custody_digest(&nonce, &slice).to_hex().to_string())
    };
    CustodyResponse {
        nonce: challenge.nonce.clone(),
        digest: digest(),
    }
}

#[cfg(test)]
mod drain_pause_tests;
#[cfg(test)]
pub(crate) mod tests;

#[cfg(test)]
mod memory_budget_tests;
