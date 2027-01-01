//! 用本地假中心驱动运行器。

use super::*;
use crate::config::Token;
use pmev_contract::pm_v1::DRAFT_CAPABILITY;
use sha2::Digest as _;
use std::collections::{HashMap, VecDeque};
use std::io::Write;
use std::net::TcpListener;
use std::sync::atomic::{AtomicU64, AtomicUsize};

mod capacity_refresh;
mod chunk_sessions;
mod http;
#[cfg(windows)]
pub(crate) mod order_math;
#[cfg(windows)]
mod orders;
mod r2;
mod recover;
mod recover_budget;
mod recover_legacy;
mod recover_submit;
mod startup;

use http::{header, read_request, serve};

pub(crate) const TOKEN: &str = "pmt_loop_test_token";
pub(crate) const TOOLCHAIN: &str = "leanprover/lean4:v4.36.0";
/// 这么久没有任何进展才算卡住。
const PATIENCE: Duration = Duration::from_secs(30);

// ---------------------------------------------------------------- 假中心

#[derive(Default)]
pub(crate) struct Inner {
    r2: r2::Scenario,
    pub jobs: VecDeque<ClaimAssignment>,
    /// 指定时用队列里的额度作门槛，跳过放不下的任务，按本次报价填写实际租约。
    match_offers: Option<NodeProfile>,
    pub heartbeats: Vec<HeartbeatRequest>,
    advertise_capacity: bool,
    need_profile: bool,
    heartbeat_secs: u16,
    hold_heartbeat: Option<Arc<AtomicBool>>,
    reports: Vec<Option<CapacityReport>>,
    report_times: Vec<Instant>,
    capacity_at_claim: Vec<Option<(String, u16)>>,
    pub claims: Vec<ClaimRequest>,
    claim_times: Vec<Instant>,
    pending_claims: usize,
    peak_claims: usize,
    pub starts: Vec<LeaseRef>,
    /// 记下开工之后、答复之前等待的时间。
    pub start_delay: Duration,
    pub renews: Vec<ExecutionPhase>,
    /// Optional simulation of the center's one attachment per worker limit.
    upload_probe: Option<UploadProbe>,
    busy_submits: usize,
    // 首次 busy 时同步安排行为，避免测试线程轮询时第二次提交已经完成。
    refuse_after_busy: Option<(&'static str, EdgeErrorCode)>,
    renews_at_busy: usize,
    submit_attempts: Vec<(String, Instant, Vec<u8>)>,
    pub declines: Vec<DeclineReason>,
    /// 解码后即记录，包含拒绝和重试。
    submitted_leases: Vec<LeaseRef>,
    /// 原始请求体与解出的元数据。
    pub submissions: Vec<(Vec<u8>, SubmitResultRequest)>,
    pub compile_headers: Vec<String>,
    /// 断网：不答复就关闭连接，也不处理请求。
    pub offline: bool,
    pub refused_connections: usize,
    /// 处理了请求但丢掉这么多次响应。
    pub lost_replies: HashMap<&'static str, usize>,
    pub refuse: HashMap<&'static str, EdgeErrorCode>,
    pub cancel: bool,
    pub drain: bool,
    pub custody: Option<CustodyChallenge>,
    pub prewarm_packs: Vec<PackRef>,
    pub min_trust_root_version: Option<u64>,
    pub trust_root_base_url: Option<String>,
    pub lease_ms: u64,
    pub poll_ms: u64,
    /// 收到的凭证块，以及每次分块请求带的序号。
    pub chunks: HashMap<String, HashMap<u32, Vec<u8>>>,
    pub chunk_requests: Vec<Option<u32>>,
    /// 包括探测和发生冲突或被拒绝的请求。
    chunk_leases: Vec<LeaseRef>,
    chunk_owner: Option<String>,
    chunk_conflicts: usize,
    advertise_queued: bool,
    queued_reports: Vec<(LeaseRef, KproofReport)>,
    queued_refusal: Option<EdgeErrorCode>,
    hold_queued_reply: Option<Arc<AtomicBool>>,
    cancel_queued: bool,
    hold_first_chunk: Option<Arc<AtomicBool>>,
    hold_chunk_submit: Option<Arc<AtomicBool>>,
    /// 分块提交已受理、通道已释放，只扣住回包。
    hold_chunk_reply: Option<Arc<AtomicBool>>,
    chunk_finalizing: bool,
    /// 收下块却当作没收到。
    pub drop_chunks: bool,
    /// 声称收齐，提交时却丢了第 0 块，发生这么多次。
    pub lose_at_submit: usize,
    /// 凭证解压后超过服务端上限。
    pub too_large_at_submit: bool,
    /// 收到的请求数，不含心跳、领单和续租：它们不管任务有没有进展都会来。
    pub progress: usize,
    /// 每一块都对，但拼起来与声明不符。
    pub reject_whole: bool,
    started: HashSet<String>,
}

impl Inner {
    fn missing(&self, lease: &str, report: &KproofReport) -> Vec<u32> {
        let chunks = self.chunks.get(lease);
        (0..report.chunk_count())
            .filter(|index| !chunks.is_some_and(|parts| parts.contains_key(index)))
            .collect()
    }
}

pub(crate) struct Center {
    pub url: String,
    pub inner: Arc<Mutex<Inner>>,
    stop: Arc<AtomicBool>,
}

impl Drop for Center {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

impl Center {
    pub fn new() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let center = Self {
            url: format!("http://{}", listener.local_addr().unwrap()),
            inner: Arc::new(Mutex::new(Inner {
                lease_ms: 60_000,
                poll_ms: 50,
                heartbeat_secs: 1,
                ..Inner::default()
            })),
            stop: Arc::default(),
        };
        let (inner, stop) = (Arc::clone(&center.inner), Arc::clone(&center.stop));
        thread::spawn(move || {
            while !stop.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let inner = Arc::clone(&inner);
                        thread::spawn(move || serve(stream, &inner));
                    }
                    Err(_) => thread::sleep(Duration::from_millis(5)),
                }
            }
        });
        center
    }

    pub fn with<T>(&self, call: impl FnOnce(&mut Inner) -> T) -> T {
        call(&mut lock(&self.inner))
    }

    #[track_caller]
    pub fn wait(&self, what: &str, ready: impl Fn(&Inner) -> bool) {
        let mut seen = self.with(|inner| inner.progress);
        let mut until = Instant::now() + PATIENCE;
        while !self.with(|inner| ready(inner)) {
            let progress = self.with(|inner| inner.progress);
            if progress != seen {
                seen = progress;
                until = Instant::now() + PATIENCE;
            }
            assert!(Instant::now() < until, "stuck waiting for {what}");
            thread::sleep(Duration::from_millis(5));
        }
    }

    pub fn client(&self) -> Arc<EdgeClient> {
        let mut client = EdgeClient::new(&self.url, &Token::parse(TOKEN).unwrap()).unwrap();
        if let Some(origin) = self.with(|inner| inner.r2.pin.clone()) {
            client = client.with_r2_upload_endpoint(&origin).unwrap();
        }
        Arc::new(client)
    }

    fn results(&self) -> Vec<EdgeResult> {
        self.with(|inner| {
            inner
                .submissions
                .iter()
                .map(|(_, meta)| meta.result.clone())
                .collect()
        })
    }
}

#[track_caller]
pub(crate) fn wait_until(what: &str, patience: Duration, ready: impl Fn() -> bool) {
    let until = Instant::now() + patience;
    while !ready() {
        assert!(Instant::now() < until, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(5));
    }
}

/// 与 `pmev-server` 的 `edge_api/assign.rs` 用同一条规则。
fn center_cap(profile: &NodeProfile, free_ram_mb: u32) -> u32 {
    let now = if profile.memory_tier == MemoryTier::T4_128G {
        free_ram_mb
    } else {
        home_sandbox_cap_mb(profile.total_ram_mb, free_ram_mb)
    };
    now.min(profile.sandbox_cap_ram_mb)
        .min(profile.memory_tier.sandbox_ram_mb())
}

pub(crate) fn job(number: u64) -> ClaimAssignment {
    ClaimAssignment {
        protocol_version: EDGE_PROTOCOL_VERSION,
        lease: EdgeLease {
            lease_id: format!("lease-{number:016x}"),
            request_id: format!("job-{number:048x}"),
            epoch: 1,
            attempt: 1,
            expires_at_ms: 1,
        },
        execution_spec: ExecutionSpec {
            capability: DRAFT_CAPABILITY.into(),
            environment_id: "env-1".into(),
            toolchain: TOOLCHAIN.into(),
            allow_sorry: false,
            memory_cap_mb: 1024,
            zram_cap_mb: 0,
            fsize_cap_mb: 16,
            timeout_secs: 60,
            max_heartbeats: 200_000,
            delivery_mode: DeliveryMode::DraftDiagnostics,
        },
        dependency_plan: DependencyPlan::default(),
        target_payload: TargetPayload {
            assembled_lean_source_zst_b64: "AAAA".into(),
            target_module: None,
            target_constants: Vec::new(),
            frozen_type_check_snippet: None,
        },
    }
}

fn upload_job(number: u64) -> ClaimAssignment {
    let mut formal = job(number);
    formal.execution_spec.capability = "lean4:l1".into();
    formal.execution_spec.delivery_mode = DeliveryMode::KproofUploadUnder16Mb;
    formal.target_payload.target_constants = vec!["t".into()];
    formal
}

// ---------------------------------------------------------------- 替身

type Execute = dyn Fn(&ClaimAssignment, &JobControl) -> Submission + Send + Sync;
type Prepare = dyn Fn(&JobControl) -> Result<(), DeclineReason> + Send + Sync;
type Prewarm = dyn Fn(&PackRef, &Arc<AtomicBool>) -> PrewarmOutcome + Send + Sync;

struct FakeEngine {
    prepare: Box<Prepare>,
    execute: Box<Execute>,
    prewarm: Box<Prewarm>,
    capabilities: BTreeSet<String>,
    /// 尚未清理的工作区数。
    live: Arc<AtomicUsize>,
    executed: AtomicUsize,
}

struct Workspace(Arc<AtomicUsize>);

impl Drop for Workspace {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl FakeEngine {
    fn new(
        execute: impl Fn(&ClaimAssignment, &JobControl) -> Submission + Send + Sync + 'static,
    ) -> Self {
        Self {
            prepare: Box::new(|_| Ok(())),
            execute: Box::new(execute),
            prewarm: Box::new(|_, _| PrewarmOutcome::Skipped),
            capabilities: [DRAFT_CAPABILITY.to_owned()].into(),
            live: Arc::default(),
            executed: AtomicUsize::new(0),
        }
    }

    fn executed(&self) -> usize {
        self.executed.load(Ordering::SeqCst)
    }
}

impl JobEngine for FakeEngine {
    type Prepared = Workspace;

    fn capabilities(&self) -> BTreeSet<String> {
        self.capabilities.clone()
    }

    fn toolchains(&self) -> BTreeSet<String> {
        [TOOLCHAIN.to_owned()].into()
    }

    fn prewarm_pack(&self, pack: &PackRef, cancel: &Arc<AtomicBool>) -> PrewarmOutcome {
        (self.prewarm)(pack, cancel)
    }

    fn prepare(
        &self,
        _: &ClaimAssignment,
        control: &JobControl,
    ) -> Result<Workspace, DeclineReason> {
        self.live.fetch_add(1, Ordering::SeqCst);
        let workspace = Workspace(Arc::clone(&self.live));
        (self.prepare)(control).map(|()| workspace)
    }

    fn execute(&self, _: Workspace, job: &ClaimAssignment, control: &JobControl) -> Submission {
        self.executed.fetch_add(1, Ordering::SeqCst);
        (self.execute)(job, control)
    }

    fn store(&self) -> Option<&LocalStore> {
        None
    }
}

pub(crate) struct FakeHost {
    pub hold: Mutex<Option<Hold>>,
    pub total_mb: AtomicU64,
    pub free_mb: AtomicU64,
}

impl Default for FakeHost {
    fn default() -> Self {
        Self {
            hold: Mutex::default(),
            total_mb: AtomicU64::new(32_768),
            free_mb: AtomicU64::new(20_000),
        }
    }
}

impl HostProbe for FakeHost {
    fn memory(&self) -> Option<HostMemory> {
        Some(HostMemory {
            total_bytes: self.total_mb.load(Ordering::SeqCst) * MIB,
            available_bytes: self.free_mb.load(Ordering::SeqCst) * MIB,
        })
    }
    fn hold(&self, _: bool) -> Option<Hold> {
        *lock(&self.hold)
    }
    fn memory_pressure(&self) -> f64 {
        0.0
    }
}

pub(crate) fn profile() -> NodeProfile {
    NodeProfile {
        display_name: None,
        client_version: "0.1.0".into(),
        memory_tier: MemoryTier::T2_32G,
        total_ram_mb: 32_768,
        sandbox_cap_ram_mb: 16_384,
        zram_cap_mb: 0,
        cpu_logical_cores: 8,
        isp_region_tag: "unknown".into(),
    }
}

pub(crate) fn quick() -> Settings {
    Settings {
        claim_wait_secs: 1,
        renew_interval: Duration::from_millis(50),
        backoff_base: Duration::from_millis(20),
        backoff_max: Duration::from_millis(200),
        refused_wait: Duration::from_millis(200),
        hold_poll: Duration::from_millis(20),
        shutdown_submit: Duration::from_millis(500),
        ..Settings::default()
    }
}

/// 运行 `body`，结束（或 panic）时要求退出，并等运行器收尾。
pub(crate) fn drive<E: JobEngine>(
    center: &Center,
    engine: &E,
    host: &FakeHost,
    settings: Settings,
    body: impl FnOnce(&AtomicBool),
) {
    drive_with_client(center, engine, host, settings, |shutdown, _| body(shutdown));
}

fn drive_with_client<E: JobEngine>(
    center: &Center,
    engine: &E,
    host: &FakeHost,
    settings: Settings,
    body: impl FnOnce(&AtomicBool, &EdgeClient),
) {
    let shutdown = AtomicBool::new(false);
    let runner = Runner::new(
        center.client(),
        engine,
        host,
        profile(),
        settings,
        &shutdown,
    );
    thread::scope(|scope| {
        scope.spawn(|| runner.run());
        let _stop = Done(&shutdown);
        body(&shutdown, &runner.client);
    });
}

fn passed() -> Submission {
    EdgeResult::DraftPassed(DraftPassedReport { diagnostics: None }).into()
}

/// 像真实引擎那样一直运行到被取消。
fn until_cancelled(_: &ClaimAssignment, control: &JobControl) -> Submission {
    let until = Instant::now() + PATIENCE;
    while !control.cancelled() && Instant::now() < until {
        thread::sleep(Duration::from_millis(5));
    }
    let reason = control.stop_reason().map_or("never stopped", Stop::as_str);
    infra_fault(FailureClass::Environment, reason)
}

fn fault_detail(result: &EdgeResult) -> &str {
    match result {
        EdgeResult::InfraFault(fault) => fault.detail.as_deref().unwrap_or(""),
        other => panic!("expected a fault, got {other:?}"),
    }
}

// Keep the original loop_runner::tests::* paths for test filters.
include!("claims.rs");
include!("memory.rs");
include!("leases.rs");
include!("uploads.rs");
include!("declines.rs");
include!("shutdown.rs");
include!("cache.rs");
