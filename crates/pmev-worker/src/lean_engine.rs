//! 真实的执行引擎：取依赖、拼工作区、在沙箱里运行 Lean。
//!
//! 正式档需要 `.kproof` 导出器（[`KproofExporter`]）。没有接入时不声明正式档能力，
//! 因而不会领到这类任务；万一收到也只会拒单或报环境故障，不会报通过。

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use pmev_cas::local_store::{LocalStore, ResolvedFile};
use pmev_cas::packfile::{
    FileKind, TrustRoot, TrustRootLedger, TrustRootSpec, TrustStore, BASE_NAMESPACES,
};
use pmev_cas::r2_fetcher::{FetchError, HttpFetcher};
use pmev_cas::Hash;
use pmev_contract::edge_v2::ExecutionSpec;
use pmev_contract::pm_v1::FailureClass;
use pmev_sandbox::limits::{Limits, MIB};
use pmev_sandbox::outcome::{ExecReport, SandboxError};
use pmev_sandbox::workspace_asm::{CrossVolume, JobWorkspace, WorkspaceEntry};

use crate::config::{ConfigError, PackTrustRoot};
use crate::host::{SandboxRunner, MEASURES_PRESSURE};
use crate::log;
use crate::loop_runner::{infra_fault, JobControl, Submission};
use crate::p2p::WorkerP2p;
use crate::pch_cache::PchCache;
use crate::verdict::Redactor;

mod base_gate;
#[cfg(target_os = "linux")]
mod base_integrity;
mod base_view;
mod dag;
mod dependency;
mod execution;
mod header;
mod job;
mod pch;
mod process;
mod toolchain;
mod upload;

use dag::{DagJob, DAG_MODULE};
pub(crate) use header::*;
use job::FetchFailure;
pub(crate) use upload::open_regular_file;

/// 正式档能力，只有接入导出器后才声明。
const FORMAL_CAPABILITIES: [&str; 3] = ["lean4:l1", "lean4:l1-glue", DAG_MODULE];
const JOB_PREFIX: &str = "pmev-job-";
const PROBE_TIMEOUT: Duration = Duration::from_secs(60);
/// 进程/线程上限触顶后，仅在剩余预算充足且首次为多线程时做一次串行重试。
const MIN_PID_RETRY_TIME: Duration = Duration::from_secs(5);

/// 导出请求。工作区的 `lib`（与可选只读 `base_lib`）已含全部依赖，`scratch` 是空目录。
pub struct ExportRequest<'a> {
    pub toolchain: &'a Toolchain,
    pub workspace: &'a JobWorkspace,
    /// Optional persistent read-only base-pack library directory (`LEAN_PATH` fallback).
    pub base_lib: Option<&'a Path>,
    /// 中心装配好的源码，不得增删内容。
    pub source: &'a [u8],
    /// DAG targets are compiled from a named, read-only file instead of stdin.
    pub named_source: Option<(&'a str, &'a Path)>,
    /// `lean` 的公共参数（`-M`、`-j`、`--json` 等）。编译时必须原样带上，否则无法归类。
    pub lean_args: &'a [OsString],
    /// 两次沙箱运行合计的上限。
    pub limits: Limits,
    /// 可选的编译阶段只读挂载（如本机只读 PCH 快照）；不传给 `kproof-export`。
    pub extra_read_only: &'a [PathBuf],
    /// 可选的编译阶段环境变量（如 `LEAN_IMPORT_WORKERS`）；不传给 `kproof-export`。
    pub extra_env: &'a [(OsString, OsString)],
}

pub struct ExportOutcome {
    /// 第一次运行 `lean -o` 的报告，由引擎归类。
    pub compile: ExecReport,
    /// 编译没有成功时为 `None`。
    pub certificate: Option<Certificate>,
}

pub enum Certificate {
    /// 沙箱留下的 `.kproof` 文件。
    Written(PathBuf),
    /// 导出程序没有成功，附它的运行报告。
    Failed(ExecReport),
}

/// 编译源码并导出 `KPRF\x01` 凭证。只管运行，不判断证明对错，也不脱敏。
///
/// 实现必须在给定的沙箱里运行，并把 `control` 的取消标志交给它。
pub trait KproofExporter: Send + Sync {
    fn export(
        &self,
        request: &ExportRequest<'_>,
        sandbox: &dyn SandboxRunner,
        control: &JobControl,
    ) -> Result<ExportOutcome, SandboxError>;
}

// ---------------------------------------------------------------- 工具链

#[derive(Debug, Clone)]
pub struct Toolchain {
    pub root: PathBuf,
    pub lean: PathBuf,
    /// 例如 `4.36.0`。
    pub version: String,
}

/// Windows 的 `canonicalize` 返回 `\\?\` 前缀，Lean 不认识这种路径。
pub(crate) fn simplified(path: PathBuf) -> PathBuf {
    match path.to_str().and_then(|text| text.strip_prefix(r"\\?\")) {
        Some(rest) if !rest.starts_with("UNC") => PathBuf::from(rest),
        _ => path,
    }
}

fn sandbox_limits(memory: u64, swap: u64, wall: Duration, fsize_mb: u32) -> Limits {
    let mut limits = Limits::new(memory, wall);
    limits.swap_bytes = swap;
    limits.max_file_bytes = u64::from(fsize_mb) * MIB;
    if !MEASURES_PRESSURE {
        limits.watchdog.pressure = None;
    }
    limits
}

// ---------------------------------------------------------------- 信任根

pub fn trust_root(config: &PackTrustRoot) -> Result<TrustRoot, ConfigError> {
    let bad = |message: String| ConfigError::Invalid(format!("pack_trust_root: {message}"));
    let keys = |keys: &[String]| -> Result<Vec<[u8; 32]>, ConfigError> {
        keys.iter()
            .map(|key| {
                let mut bytes = [0; 32];
                hex::decode_to_slice(key, &mut bytes)
                    .map(|()| bytes)
                    .map_err(|_| bad("a key is not 64 hex digits".into()))
            })
            .collect()
    };
    let mut reserved: BTreeSet<String> =
        BASE_NAMESPACES.iter().map(|name| (*name).into()).collect();
    reserved.extend(config.reserved_namespaces.iter().cloned());
    TrustRoot::new(TrustRootSpec {
        version: config.version,
        base_keys: keys(&config.base_keys)?,
        base_threshold: config.base_threshold,
        extension_keys: keys(&config.extension_keys)?,
        extension_threshold: config.extension_threshold,
        reserved_namespaces: reserved.into_iter().collect(),
    })
    .map_err(|error| bad(error.to_string()))
}

// ---------------------------------------------------------------- 引擎

pub struct EngineConfig {
    pub toolchains: BTreeMap<String, Toolchain>,
    pub store: LocalStore,
    /// 必须与 `store` 在同一个卷上，才能硬链接。
    pub jobs_root: PathBuf,
    pub fetcher: HttpFetcher,
    /// 持久化的信任根账本；没有信任根时，凡是需要依赖包的任务一律拒绝。
    pub trust: Option<TrustRootLedger>,
    /// 可选的信任根轮转基地址（未配置时仍可采信中心在认证心跳里下发的地址）。
    pub trust_root_base_url: Option<String>,
    pub threads: u16,
    pub home: Option<PathBuf>,
}

pub struct LeanEngine {
    toolchains: BTreeMap<String, Toolchain>,
    store: LocalStore,
    jobs_root: PathBuf,
    fetcher: HttpFetcher,
    /// Persisted ledger locked only by rotation updates.
    trust: Option<Mutex<TrustRootLedger>>,
    /// Fast in-memory TrustStore snapshot read by `fetch()` and heartbeats without ever
    /// blocking on rotation network I/O.
    trust_snapshot: Option<Mutex<TrustStore>>,
    trust_root_base_url: Option<String>,
    threads: u16,
    home: Option<PathBuf>,
    sandbox: Box<dyn SandboxRunner>,
    exporter: Option<Box<dyn KproofExporter>>,
    p2p: WorkerP2p,
    /// 本机严格隔离的只读 PCH 快照缓存（永不进入 CAS 或 P2P）。
    pch_cache: Option<Arc<PchCache>>,
    /// 可选的草案（`lean4:l1-draft`）自动 T1 `module` 注入开关（默认关闭，永不作用于正式档）。
    draft_auto_module: bool,
    /// 本机从源码编译过的模块：键为模块名和公开 olean 的哈希，值为整组产物。
    builds: Mutex<HashMap<(String, Hash), BuiltFiles>>,
    /// Persistent read-only base-pack hard-link views keyed by
    /// `BLAKE3(trust_root_version || toolchain || sorted(pack_id, bao_root, size))`.
    /// Eliminates rebuilding ~58,618 hard links + 138 Ed25519 verifies on every job.
    base_views: Mutex<HashMap<Hash, Arc<CachedBaseView>>>,
    base_gate: base_gate::BaseGate,
    /// Monotonic LRU access counter for base-view eviction.
    base_view_tick: AtomicU64,
    /// Center-advertised `kproof_z2` support flag shared with `EdgeClient`.
    kpz2_negotiated: Arc<AtomicBool>,
    /// True for loopback/same-host links (>1 Gbps) where Identity beats compression CPU.
    prefer_identity_upload: bool,
}

type BuiltFiles = Vec<(FileKind, Hash)>;

/// Persistent read-only hard-link view of a `base_packs` set.
/// Field drop order ensures the directory is removed before CAS pins are released.
struct CachedBaseView {
    key: Hash,
    workspace: JobWorkspace,
    _files: Vec<ResolvedFile>,
    manifests: Vec<(Hash, Hash)>,
    modules: HashMap<String, BTreeSet<String>>,
    #[cfg(target_os = "linux")]
    snapshot: base_integrity::Snapshot,
    file_hashes: HashMap<String, Hash>,
    trust_version: u64,
    last_used: AtomicU64,
}

/// 已解码、待编译的依赖。
struct SourceBuild {
    module: String,
    encoded_hash: Hash,
    expected: Hash,
}

/// 字段按声明顺序丢弃：先删每任务覆盖工作区，再放开覆盖 CAS 对象，最后释放共享基座引用。
pub struct PreparedJob {
    workspace: JobWorkspace,
    files: Vec<ResolvedFile>,
    base_view: Option<Arc<CachedBaseView>>,
    builds: Vec<SourceBuild>,
    dag: Option<DagJob>,
    source: Vec<u8>,
}

impl LeanEngine {
    /// 同时清掉上次崩溃留下的工作区。调用方持有 `store`，它对目录的独占锁保证
    /// 没有别的 worker 正在使用这些工作区。
    pub fn new(config: EngineConfig, sandbox: Box<dyn SandboxRunner>) -> io::Result<Self> {
        crate::config::create_private_dir(&config.jobs_root)?;
        let removed = remove_stale_jobs(&config.jobs_root)?;
        if removed > 0 {
            log!("removed {removed} leftover job directories");
        }
        let trust_snapshot = config
            .trust
            .as_ref()
            .map(|ledger| Mutex::new(ledger.store().clone()));
        Ok(Self {
            toolchains: config.toolchains,
            store: config.store,
            jobs_root: config.jobs_root,
            fetcher: config.fetcher,
            trust: config.trust.map(Mutex::new),
            trust_snapshot,
            trust_root_base_url: config.trust_root_base_url,
            threads: config.threads,
            home: config.home,
            sandbox,
            exporter: None,
            p2p: WorkerP2p::disabled(),
            pch_cache: None,
            draft_auto_module: false,
            builds: Mutex::default(),
            base_views: Mutex::default(),
            base_gate: base_gate::BaseGate::default(),
            base_view_tick: AtomicU64::new(1),
            kpz2_negotiated: Arc::new(AtomicBool::new(false)),
            prefer_identity_upload: false,
        })
    }

    /// 启用本机只读 PCH 快照缓存（与 CAS/P2P 彻底隔离，绝不跨节点分发）。
    pub fn enable_pch_cache(&mut self, cache: PchCache) {
        self.pch_cache = Some(Arc::new(cache));
    }

    /// 控制草案（`lean4:l1-draft`）自动 T1 `module` 优化；正式档（`lean4:l1`/`lean4:l1-glue`）永不生效。
    pub fn enable_draft_auto_module(&mut self, enabled: bool) {
        self.draft_auto_module = enabled;
    }

    /// Binds upload encoding selection to `EdgeClient`'s negotiated header capability
    /// and local-loopback fast path (skips CPU-bound compression on >1 Gbps loopback).
    pub fn configure_upload_negotiation(
        &mut self,
        kpz2_negotiated: Arc<AtomicBool>,
        prefer_identity_upload: bool,
    ) {
        self.kpz2_negotiated = kpz2_negotiated;
        self.prefer_identity_upload = prefer_identity_upload;
    }

    /// 接入已启动的 P2P 节点；若已配置信任根，立即在后台刷新可分享列表。
    pub fn enable_p2p(&mut self, p2p: WorkerP2p) {
        if let Some(trust) = self.trust_store_snapshot() {
            p2p.refresh_shared(trust);
        }
        self.p2p = p2p;
    }

    /// 停止 P2P 节点并中止进行中的上传。
    pub fn shutdown_p2p(&self) {
        self.p2p.shutdown();
    }

    #[cfg(all(test, feature = "p2p"))]
    pub(crate) fn wait_p2p_refresh_idle(&self) {
        self.p2p.wait_refresh_idle();
    }

    fn trust_store_snapshot(&self) -> Option<TrustStore> {
        self.trust_snapshot.as_ref().map(|snapshot| {
            snapshot
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
        })
    }
}

/// 一次执行中不变的部分。
struct Run<'a> {
    spec: &'a ExecutionSpec,
    toolchain: &'a Toolchain,
    control: &'a JobControl,
    /// 依赖编译与目标编译共用一个总时限。
    ends: Instant,
    swap: u64,
    redact: Redactor,
}

impl Run<'_> {
    fn memory_bytes(&self) -> u64 {
        u64::from(self.spec.memory_cap_mb) * MIB
    }

    fn remaining(&self) -> Duration {
        self.ends.saturating_duration_since(Instant::now())
    }

    fn limits(&self) -> Result<Limits, Submission> {
        let left = self.remaining();
        if left.is_zero() {
            return Err(infra_fault(
                FailureClass::Timeout,
                "the job exceeded its time limit",
            ));
        }
        Ok(sandbox_limits(
            self.memory_bytes(),
            self.swap,
            left,
            self.spec.fsize_cap_mb,
        ))
    }

    /// 沙箱没能运行，与证明无关。
    fn sandbox_fault(&self, error: &SandboxError) -> Submission {
        let class = match error {
            SandboxError::InsufficientMemory { .. } => FailureClass::ResourceLimit,
            _ => FailureClass::Environment,
        };
        infra_fault(class, &self.redact.clean(&format!("sandbox: {error}")))
    }
}

impl LeanEngine {
    fn assemble(&self, name: &str, files: &[ResolvedFile]) -> Result<JobWorkspace, SandboxError> {
        JobWorkspace::assemble(
            self.store.root(),
            &self.jobs_root,
            name,
            &entries(files),
            CrossVolume::Reject,
        )
    }
}

fn entries(files: &[ResolvedFile]) -> Vec<WorkspaceEntry> {
    files
        .iter()
        .map(|file| WorkspaceEntry {
            target: file.target.clone(),
            source: file.file.relative_path(),
        })
        .collect()
}

/// 换成一个空目录。
fn fresh_dir(path: &Path) -> io::Result<()> {
    match fs::remove_dir_all(path) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    fs::create_dir(path)
}

/// 只删本程序命名的目录。`remove_dir_all` 不跟随链接，CAS 原件不受影响。
pub(crate) fn remove_stale_jobs(root: &Path) -> io::Result<usize> {
    #[cfg(target_os = "linux")]
    match fs::symlink_metadata(root) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(0),
        Err(error) => return Err(error),
        Ok(meta) if !meta.is_dir() => return Err(io::Error::other("invalid jobs root")),
        Ok(_) => {}
    }
    let mut removed = 0;
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        let ours = entry
            .file_name()
            .to_str()
            .is_some_and(|name| name.starts_with(JOB_PREFIX));
        if ours && entry.file_type()?.is_dir() {
            fs::remove_dir_all(entry.path())?;
            removed += 1;
        }
    }
    Ok(removed)
}

#[cfg(test)]
mod source_build_tests;
#[cfg(test)]
mod tests;
