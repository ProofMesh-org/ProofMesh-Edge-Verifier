//! 主循环：心跳、领单、开工、执行、提交和清理。
//!
//! 每个执行槽一个线程，槽位串行领单、并行执行，另有一个心跳线程。
//! 每个任务再带两个辅助线程：一个续租，一个盯着租约期限、退出信号和主人是否回来。
//! 任何一处要求停止都会置位同一个取消标志，沙箱和下载都检查它。
//!
//! 顺序遵守决策 D14：`start` 成功之前只取依赖、续租和拒单；之后不能拒单，
//! 放弃时只能提交 `infra_fault`。

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use pmev_cas::local_store::LocalStore;
use pmev_contract::edge_v2::*;
use pmev_contract::pm_v1::{sanitize_detail, FailureClass};
use pmev_sandbox::limits::HostMemory;

use crate::client::{Assigned, Backoff, CallError, EdgeClient};
use crate::self_updater::{ActivityGate, TaskGuard};

/// 写一行运行日志。调用处只传类别和标识符，不传令牌、源码或诊断全文。
#[macro_export]
macro_rules! log {
    ($($arg:tt)*) => { eprintln!("pmev-worker: {}", format_args!($($arg)*)) };
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

mod cache;
mod capacity;
mod claim;
mod execution;
mod heartbeat;
mod onboarding;
mod prewarm;
mod submit;

pub(crate) use cache::CacheReporter;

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

/// 只跟踪本任务实际携带排队预约的续租。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum QueuedRenewal {
    Idle,
    InFlight,
    TooLarge,
}

/// 本机停止计算时，租约仍可能允许上报。
#[derive(Debug, Default)]
struct StopState {
    first: Option<Stop>,
    terminal: Option<Stop>,
}

impl StopState {
    fn record(&mut self, reason: Stop) {
        self.first.get_or_insert(reason);
        if matches!(reason, Stop::Cancelled | Stop::LeaseLost) {
            self.terminal.get_or_insert(reason);
        }
    }
}

/// 一个任务的共享状态。
#[derive(Debug)]
pub struct JobControl {
    cancel: Arc<AtomicBool>,
    stop: Mutex<StopState>,
    phase: Mutex<ExecutionPhase>,
    pub(crate) compile: OnceLock<pmev_contract::metrics::CompileSample>,
    deadline: Mutex<Instant>,
    lease_invalidated: Arc<AtomicBool>,
    queued_renewal: Mutex<QueuedRenewal>,
    started: AtomicBool,
    done: AtomicBool,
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

    /// 复查本次启动的沙箱条件。返回 false 后本进程不再接单。
    fn ready_for_claim(&self) -> bool {
        true
    }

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
/// `ExecutionSpec` 允许的最小沙箱。
const MIN_ASSIGNMENT_MB: u32 = 256;
/// 连续用部分额度接单后，留一次整额报价给等待中的大任务。
const MAX_PARTIAL_CLAIMS: u8 = 16;

#[derive(Default, Clone, Copy)]
struct Admission {
    updater_paused: bool,
    draining: bool,
    quarantined: bool,
    heartbeat_failed: bool,
    trust_root_outdated: bool,
    /// 进程内单向关闭，心跳成功或解除暂停都不能恢复。
    sandbox_unavailable: bool,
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
    leave_by: Arc<OnceLock<Instant>>,
    /// 中心只保留同一节点最后一个等待者。领单和空答、错误后的等待共用一个许可。
    claiming: Mutex<onboarding::ClaimNotices>,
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
    /// 协商容量后，首次上线待补报或满槽心跳发出前置位。只挡下一次领单，不挡已领租约。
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
            leave_by: Arc::new(OnceLock::new()),
            claiming: Mutex::default(),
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
}

#[cfg(test)]
use {
    self::cache::answer_custody,
    self::submit::{ChunkedUpload, NotSent},
    crate::client::system_now_ms,
    base64::Engine as _,
    pmev_contract::cache_digest::{digest_key, BaselineFilter},
    pmev_contract::tier::{home_sandbox_cap_mb, MemoryTier},
    pmev_sandbox::limits::MIB,
    std::collections::{HashMap, HashSet},
    std::io::Read,
};

#[cfg(test)]
mod drain_pause_tests;
#[cfg(test)]
pub(crate) mod tests;

#[cfg(test)]
mod memory_budget_tests;
