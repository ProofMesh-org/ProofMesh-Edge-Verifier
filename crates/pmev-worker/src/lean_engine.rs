//! 真实的执行引擎：取依赖、拼工作区、在沙箱里运行 Lean。
//!
//! 正式档需要 `.kproof` 导出器（[`KproofExporter`]）。没有接入时不声明正式档能力，
//! 因而不会领到这类任务；万一收到也只会拒单或报环境故障，不会报通过。

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ffi::OsString;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use base64::Engine as _;
use pmev_cas::local_store::{LocalStore, ResolvedFile, StoreError};
use pmev_cas::packfile::{
    FileKind, PackError, TrustRoot, TrustRootLedger, TrustRootSpec, TrustStore, BASE_NAMESPACES,
};
use pmev_cas::r2_fetcher::{is_presigned_pack, FetchError, FetchErrorKind, HttpFetcher};
use pmev_cas::Hash;
use pmev_contract::edge_v2::*;
#[cfg(test)]
use pmev_contract::kproof_meta::{KPROOF_MAGIC, MAX_KPROOF_BYTES};
use pmev_contract::pm_v1::{FailureClass, DRAFT_CAPABILITY};
use pmev_sandbox::limits::{ExecSpec, Limits, MIB};
use pmev_sandbox::outcome::{ExecReport, SandboxError, Termination};
use pmev_sandbox::workspace_asm::{CrossVolume, JobWorkspace, WorkspaceEntry};
#[cfg(test)]
use sha2::{Digest, Sha256};

use crate::config::{ConfigError, PackTrustRoot};
use crate::host::{base_environment, usable_swap, SandboxRunner, MEASURES_PRESSURE};
use crate::log;
use crate::loop_runner::{infra_fault, JobControl, JobEngine, PrewarmOutcome, Submission};
use crate::p2p::WorkerP2p;
use crate::pch_cache::{
    derive_snap_key, extract_d_options, extract_setup_and_trust, probe_header_imports_are_module,
    should_poison_pch_and_retry, CanonicalHeader, HeaderKind, ImportProbeVerdict, PchCache,
    PchPlan, SnapHandle, SnapKeyInputs, StableLibScope, DEFAULT_IMPORT_WORKERS, DEPS_OUTPUT_NAME,
    LEAN_IMPORT_WORKERS_ENV, SNAP_OUTPUT_NAME,
};
use crate::verdict::{classify, rejected, stopped_by_limits, Expectation, Redactor, Verdict};

mod base_gate;
mod dag;
use dag::{DagJob, DAG_MODULE};
#[cfg(target_os = "linux")]
mod base_integrity;
mod upload;
pub(crate) use upload::open_regular_file;
use upload::upload;

/// 正式档能力，只有接入导出器后才声明。
const FORMAL_CAPABILITIES: [&str; 3] = ["lean4:l1", "lean4:l1-glue", DAG_MODULE];
const JOB_PREFIX: &str = "pmev-job-";
const BASE_VIEW_PREFIX: &str = "base-";
/// Default to 1 active base view so a base-pack upgrade on 10-16 GiB edge nodes
/// never pins multiple 8 GiB sets simultaneously and deadlocks CAS capacity.
const MAX_CACHED_BASE_VIEWS: usize = 1;
/// Globally unique generation counter for base-view directory names (`base-<hex>-<gen>`),
/// preventing concurrent rebuilds from clobbering a directory still mounted by an active job.
static NEXT_BASE_VIEW_GEN: AtomicU64 = AtomicU64::new(1);
const PROBE_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_REMEMBERED_BUILDS: usize = 4_096;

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

impl Toolchain {
    pub fn locate(name: &str, root: &Path) -> Result<Self, String> {
        let version = name
            .rsplit_once(":v")
            .map(|(_, version)| version.to_owned())
            .ok_or("toolchain name has no version")?;
        // 沙箱按绝对路径核对，链接会让两边看到的位置不同。
        let root =
            fs::canonicalize(root).map_err(|error| format!("toolchain directory: {error}"))?;
        let root = simplified(root);
        let lean = root
            .join("bin")
            .join(if cfg!(windows) { "lean.exe" } else { "lean" });
        if !lean.is_file() {
            return Err("toolchain has no bin/lean".into());
        }
        Ok(Self {
            root,
            lean,
            version,
        })
    }

    /// 在沙箱里运行 `lean --version`，同时证明隔离可用、版本相符。
    pub fn probe(&self, sandbox: &dyn SandboxRunner, scratch: &Path) -> Result<(), String> {
        fresh_dir(scratch).map_err(|error| format!("probe directory: {error}"))?;
        let spec = ExecSpec {
            program: self.lean.clone(),
            args: vec!["--version".into()],
            env: base_environment(scratch).map_err(|error| error.to_string())?,
            read_only: vec![self.root.clone()],
            scratch: scratch.to_owned(),
            ..ExecSpec::default()
        };
        let limits = sandbox_limits(1024 * MIB, 0, PROBE_TIMEOUT, 64);
        let report = sandbox
            .run(&spec, &limits, &std::sync::atomic::AtomicBool::new(false))
            .map_err(|error| error.to_string())?;
        let stdout = String::from_utf8_lossy(&report.stdout.bytes);
        if report.success() && stdout.starts_with(&format!("Lean (version {},", self.version)) {
            Ok(())
        } else {
            Err(format!(
                "unexpected answer to --version ({:?}): {}",
                report.termination,
                stdout.chars().take(200).collect::<String>()
            ))
        }
    }
}

impl Toolchain {
    /// 编译一段固定的小程序，供 `benchmark` 子命令报告耗时与峰值内存。
    pub fn benchmark(
        &self,
        sandbox: &dyn SandboxRunner,
        scratch: &Path,
        threads: u16,
    ) -> Result<ExecReport, String> {
        const SOURCE: &str = "import Lean\nexample : (List.range 2000).foldl (· + ·) 0 = 1999000 := by decide +kernel\n";
        fresh_dir(scratch).map_err(|error| format!("probe directory: {error}"))?;
        let spec = ExecSpec {
            program: self.lean.clone(),
            args: vec!["-j".into(), threads.to_string().into(), "--stdin".into()],
            env: base_environment(scratch).map_err(|error| error.to_string())?,
            read_only: vec![self.root.clone()],
            scratch: scratch.to_owned(),
            stdin: SOURCE.into(),
            ..ExecSpec::default()
        };
        let limits = sandbox_limits(4096 * MIB, 0, PROBE_TIMEOUT, 64);
        let report = sandbox
            .run(&spec, &limits, &std::sync::atomic::AtomicBool::new(false))
            .map_err(|error| error.to_string())?;
        if report.success() {
            Ok(report)
        } else {
            Err(format!("the test program failed: {:?}", report.termination))
        }
    }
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

impl CachedBaseView {
    fn intact(&self, store: &LocalStore, control: &JobControl) -> Result<bool, FetchFailure> {
        for (root, expected) in &self.manifests {
            if control.cancelled() {
                return Err(FetchError::Cancelled.into());
            }
            if !store
                .cached_manifest(root)
                .is_some_and(|signed| blake3::hash(&signed) == *expected)
            {
                return Ok(false);
            }
        }
        #[cfg(target_os = "linux")]
        {
            match self
                .snapshot
                .intact(&self.workspace, &self._files, store, control)
            {
                Ok(valid) => Ok(valid),
                Err(_) if control.cancelled() => Err(FetchError::Cancelled.into()),
                Err(_) => Ok(false),
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            Ok(fs::symlink_metadata(self.workspace.lib_dir()).is_ok_and(|m| m.is_dir()))
        }
    }
}

/// 已解码、待编译的依赖。
struct SourceBuild {
    module: String,
    encoded_hash: Hash,
    expected: Hash,
}

impl SourceBuild {
    fn prepare(module: &SourceModule, dag: Option<&mut DagJob>) -> Option<Self> {
        // start 之前必须逐份解码并校验长度和 UTF-8，包括可能命中缓存的依赖。
        let source = LeanEngine::decode_source(&module.source_zst_b64)?;
        if let Some(dag) = dag {
            dag.check_dependency(&module.module, &source)?;
        }
        Some(Self {
            module: module.module.clone(),
            encoded_hash: blake3::hash(module.source_zst_b64.as_bytes()),
            expected: Hash::from_hex(&module.expected_public_olean_blake3).ok()?,
        })
    }

    fn source(&self, encoded: &str) -> Option<Vec<u8>> {
        // prepare 和 execute 分两次借用任务，只接受预检过的那份输入。
        if blake3::hash(encoded.as_bytes()) != self.encoded_hash {
            return None;
        }
        LeanEngine::decode_source(encoded)
    }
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

    /// 用每个工具链实际导出一次小证明，全部成功才声明正式档能力。
    ///
    /// 领单时能力与工具链是分开上报的，说不出“只有某个版本能做正式档”，
    /// 所以有一个工具链导不出就整体不接正式档，免得接到做不了的任务。
    pub fn enable_export(&mut self, exporter: Box<dyn KproofExporter>) -> Result<(), String> {
        for (name, toolchain) in &self.toolchains {
            self.probe_export(&*exporter, toolchain)
                .map_err(|error| format!("{name}: {error}"))?;
        }
        self.exporter = Some(exporter);
        Ok(())
    }

    fn probe_export(
        &self,
        exporter: &dyn KproofExporter,
        toolchain: &Toolchain,
    ) -> Result<(), String> {
        let workspace = JobWorkspace::assemble(
            self.store.root(),
            &self.jobs_root,
            "probe",
            &[],
            CrossVolume::Reject,
        )
        .map_err(|error| error.to_string())?;
        let request = ExportRequest {
            toolchain,
            workspace: &workspace,
            named_source: None,
            base_lib: None,
            source: b"theorem t : True := trivial\n",
            lean_args: &["--json".into()],
            limits: sandbox_limits(2048 * MIB, 0, PROBE_TIMEOUT, 64),
            extra_read_only: &[],
            extra_env: &[],
        };
        let control = JobControl::new(Instant::now() + 2 * PROBE_TIMEOUT);
        let outcome = exporter
            .export(&request, &*self.sandbox, &control)
            .map_err(|error| error.to_string())?;
        match outcome.certificate {
            Some(Certificate::Written(path)) => match upload(&path, false, true) {
                Ok(_) => Ok(()),
                Err(_) => Err("the export program wrote no usable certificate".into()),
            },
            Some(Certificate::Failed(report)) => {
                Err(format!("export failed: {:?}", report.termination))
            }
            None => Err(format!(
                "the test source did not compile: {:?}",
                outcome.compile.termination
            )),
        }
    }

    fn decode_source(encoded: &str) -> Option<Vec<u8>> {
        let compressed = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .ok()?;
        let decoder = zstd::stream::read::Decoder::new(&compressed[..]).ok()?;
        let mut source = Vec::new();
        decoder
            .take(MAX_EDGE_SOURCE_BYTES as u64 + 1)
            .read_to_end(&mut source)
            .ok()?;
        (source.len() <= MAX_EDGE_SOURCE_BYTES && std::str::from_utf8(&source).is_ok())
            .then_some(source)
    }

    /// URLs can be renewed without invalidating verified content. A changed manifest
    /// byte limit or a switch between public and private inputs still requires a fresh check.
    fn pack_identity(pack: &PackRef) -> (&str, &str, u64, u32, bool, bool) {
        (
            &pack.pack_id,
            &pack.bao_root,
            pack.size,
            pack.manifest_size,
            pack.dictionary_url.is_some(),
            is_presigned_pack(pack),
        )
    }

    /// Computes a canonical cache key for `base_packs` bound to the active trust root
    /// version and toolchain so any trust-root rotation or pack change invalidates immediately.
    fn base_view_key(trust_version: u64, toolchain: &str, base_packs: &[PackRef]) -> Hash {
        let mut sorted: Vec<_> = base_packs.iter().map(Self::pack_identity).collect();
        sorted.sort_unstable();
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"pmev-base-view-v2\0");
        hasher.update(&trust_version.to_le_bytes());
        hasher.update(&(toolchain.len() as u64).to_le_bytes());
        hasher.update(toolchain.as_bytes());
        hasher.update(&(sorted.len() as u64).to_le_bytes());
        for (id, root, size, manifest_size, dictionary, private) in sorted {
            hasher.update(&(id.len() as u64).to_le_bytes());
            hasher.update(id.as_bytes());
            hasher.update(root.as_bytes());
            hasher.update(&size.to_le_bytes());
            hasher.update(&manifest_size.to_le_bytes());
            hasher.update(&[dictionary as u8, private as u8]);
        }
        hasher.finalize()
    }

    /// Purges cached base views built under any trust root older than `min_version`,
    /// dropping evicted `Arc<CachedBaseView>` outside the mutex so workspace unlink
    /// never blocks other threads.
    fn purge_stale_base_views(&self, min_version: u64) {
        let mut dropped = Vec::new();
        {
            let mut guard = self
                .base_views
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            guard.retain(|_, view| {
                if view.trust_version < min_version {
                    dropped.push(Arc::clone(view));
                    false
                } else {
                    true
                }
            });
        }
        drop(dropped);
    }

    /// Evicts idle (`Arc::strong_count == 1`) cached base views and drops them outside
    /// the lock so their hard links and CAS pins are immediately released for reclamation.
    /// Returns `true` if at least one idle view was freed.
    fn evict_idle_base_views(&self) -> bool {
        let mut dropped = Vec::new();
        {
            let mut guard = self
                .base_views
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            guard.retain(|_, view| {
                if Arc::strong_count(view) == 1 {
                    dropped.push(Arc::clone(view));
                    false
                } else {
                    true
                }
            });
        }
        let freed = !dropped.is_empty();
        drop(dropped);
        freed
    }

    /// Installs a whole pack, automatically evicting idle cached base views and retrying
    /// once on `StoreError::CapacityExceeded` (prevents permanent CAS pin deadlock during
    /// base-pack upgrades on 10-16 GiB edge nodes).
    fn install_whole_pack_with_reclaim(
        &self,
        fetcher: &HttpFetcher,
        pack: &PackRef,
        toolchain: &str,
        trust: &TrustStore,
    ) -> Result<(Vec<pmev_cas::r2_fetcher::InstalledModule>, Hash), FetchError> {
        match fetcher.install_whole_pack_with_digest(pack, toolchain, trust, &self.store) {
            Err(FetchError::Store(StoreError::CapacityExceeded { .. }))
                if self.evict_idle_base_views() =>
            {
                let _ = self.store.shrink_to(0);
                fetcher.install_whole_pack_with_digest(pack, toolchain, trust, &self.store)
            }
            other => other,
        }
    }

    /// Returns or builds the persistent read-only `base_packs` hard-link view.
    /// Hardened invariants:
    /// - BUG 9-BV-1: unique monotonic directory name (`base-<hex>-<gen>`) + LRU idle-first
    ///   single-entry eviction (dropped outside lock); active jobs are never clobbered.
    /// - BUG 9-BV-2: re-verifies latest `trust_store_snapshot()` BEFORE caching/returning so
    ///   an O1 trust-root rotation during download can never cache or expose revoked keys.
    /// - BUG 9-BV-3: `MAX_CACHED_BASE_VIEWS = 1` + auto-evict-and-retry on `CapacityExceeded`.
    fn acquire_base_view(
        &self,
        base_packs: &[PackRef],
        toolchain: &str,
        control: &JobControl,
    ) -> Result<Option<Arc<CachedBaseView>>, FetchFailure> {
        if base_packs.is_empty() {
            return Ok(None);
        }
        for _attempt in 0..2 {
            let trust = self
                .trust_store_snapshot()
                .ok_or(FetchFailure::NoTrustRoot)?;
            let trust_version = trust.root().version();
            self.purge_stale_base_views(trust_version);

            let key = Self::base_view_key(trust_version, toolchain, base_packs);
            let access = self.base_gate.acquire(key, control, || {
                let view = self
                    .base_views
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .get(&key)
                    .cloned();
                let Some(view) = view else { return Ok(None) };
                if view.trust_version == trust_version && view.intact(&self.store, control)? {
                    return Ok(Some(view));
                }
                let mut views = self
                    .base_views
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                if views.get(&key).is_some_and(|item| Arc::ptr_eq(item, &view)) {
                    // The local Arc keeps directory teardown outside this lock.
                    views.remove(&key);
                }
                Ok(None)
            })?;
            if self.trust_root_version() != Some(trust_version) {
                continue;
            }
            let _building = match access {
                base_gate::Access::Hit(view) => {
                    let tick = self.base_view_tick.fetch_add(1, Ordering::Relaxed);
                    view.last_used.store(tick, Ordering::Relaxed);
                    return Ok(Some(view));
                }
                base_gate::Access::Build(permit) => permit,
            };

            // Cold build: single-pass `install_whole_pack` (1x verify instead of 3x).
            let base_fetcher = self.fetcher.with_cancel(Arc::clone(control.cancel_flag()));
            let mut files: Vec<ResolvedFile> = Vec::new();
            let mut manifests = Vec::with_capacity(base_packs.len());
            let mut modules = HashMap::with_capacity(base_packs.len());
            for pack in base_packs {
                let fetcher = match self.p2p.source_for(pack) {
                    Some(source) => base_fetcher.with_source(source),
                    None => base_fetcher.clone(),
                };
                let (installed, digest) =
                    self.install_whole_pack_with_reclaim(&fetcher, pack, toolchain, &trust)?;
                let root = Hash::from_hex(&pack.bao_root).map_err(|_| FetchFailure::Conflict)?;
                manifests.push((root, digest));
                let mut names = BTreeSet::new();
                for module in installed {
                    names.insert(module.name);
                    files.extend(module.files);
                }
                modules.insert(pack.pack_id.clone(), names);
                if self.p2p.is_enabled() && !is_presigned_pack(pack) {
                    if let Some(latest) = self.trust_store_snapshot() {
                        self.p2p.refresh_shared(latest);
                    }
                }
            }

            // O1 revocation guard (BUG 9-BV-2): confirm trust root did not rotate while
            // downloading/verifying the 46 base packs. If it rotated, discard and retry
            // under the newer trust root without caching or returning stale artifacts.
            let latest_version = self
                .trust_store_snapshot()
                .ok_or(FetchFailure::NoTrustRoot)?
                .root()
                .version();
            if latest_version != trust_version {
                self.purge_stale_base_views(latest_version);
                continue;
            }

            // Key by case-folded target path so case-insensitive filesystems (Windows/macOS)
            // also catch conflicting overlay or SourceBuild collisions.
            let mut file_hashes: HashMap<String, Hash> = HashMap::with_capacity(files.len());
            let mut unique = Vec::with_capacity(files.len());
            for file in files {
                let folded = file.target.to_ascii_lowercase();
                match file_hashes.insert(folded, file.file.hash()) {
                    None => unique.push(file),
                    Some(hash) if hash == file.file.hash() => {}
                    Some(_) => return Err(FetchFailure::Conflict),
                }
            }

            // Unique monotonic directory name (BUG 9-BV-1): never collides with or deletes
            // a directory still mounted by an in-flight sandbox job.
            let short = &key.to_hex()[..16];
            let generation = NEXT_BASE_VIEW_GEN.fetch_add(1, Ordering::Relaxed);
            let view_name = format!("{BASE_VIEW_PREFIX}{short}-{generation}");
            let mut workspace = self
                .assemble(&view_name, &unique)
                .map_err(|_| FetchFailure::Conflict)?;
            workspace.seal_library();
            if control.cancelled() {
                return Err(FetchError::Cancelled.into());
            }
            #[cfg(target_os = "linux")]
            let snapshot = base_integrity::Snapshot::capture(&workspace, &unique)
                .map_err(|_| FetchFailure::Conflict)?;
            if control.cancelled() {
                return Err(FetchError::Cancelled.into());
            }

            // Final O1 trust-root check immediately before publishing to cache.
            let commit_version = self
                .trust_store_snapshot()
                .ok_or(FetchFailure::NoTrustRoot)?
                .root()
                .version();
            if commit_version != trust_version {
                drop(workspace);
                self.purge_stale_base_views(commit_version);
                continue;
            }

            let tick = self.base_view_tick.fetch_add(1, Ordering::Relaxed);
            let candidate = Arc::new(CachedBaseView {
                key,
                workspace,
                _files: unique,
                manifests,
                modules,
                #[cfg(target_os = "linux")]
                snapshot,
                file_hashes,
                trust_version,
                last_used: AtomicU64::new(tick),
            });

            let mut dropped: Vec<Arc<CachedBaseView>> = Vec::new();
            let chosen = {
                let mut guard = self
                    .base_views
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                // Purge any views superseded by newer trust root version.
                guard.retain(|_, v| {
                    if v.trust_version < trust_version {
                        dropped.push(Arc::clone(v));
                        false
                    } else {
                        true
                    }
                });
                // The per-key permit excludes a competing builder. Eviction
                // removes the cache reference only. Active jobs own their views.
                while guard.len() >= MAX_CACHED_BASE_VIEWS {
                    let victim = guard
                        .iter()
                        .min_by_key(|(_, v)| {
                            (
                                Arc::strong_count(v) > 1,
                                v.last_used.load(Ordering::Relaxed),
                            )
                        })
                        .map(|(k, _)| *k);
                    let Some(victim) = victim else { break };
                    if let Some(old) = guard.remove(&victim) {
                        dropped.push(old);
                    }
                }
                if let Some(old) = guard.insert(key, Arc::clone(&candidate)) {
                    dropped.push(old);
                }
                candidate
            };
            drop(dropped);
            if self.trust_root_version() != Some(trust_version) {
                continue;
            }
            return Ok(Some(chosen));
        }
        Err(FetchFailure::Conflict)
    }

    /// 取齐计划中的全部预编译文件，返回时每个文件都已校验并固定。
    /// `base_packs` 走持久化只读 `BaseViewCache`；本方法仅返回需写入每任务覆盖层的增量文件。
    fn fetch_overlay(
        &self,
        plan: &DependencyPlan,
        toolchain: &str,
        control: &JobControl,
    ) -> Result<(Option<Arc<CachedBaseView>>, Vec<ResolvedFile>), FetchFailure> {
        if plan.base_packs.is_empty() && plan.precompiled_modules.is_empty() {
            return Ok((None, Vec::new()));
        }
        let mut base_by_id: HashMap<&str, &PackRef> = HashMap::with_capacity(plan.base_packs.len());
        let mut unique_base_packs: Vec<PackRef> = Vec::with_capacity(plan.base_packs.len());
        for pack in &plan.base_packs {
            if let Some(prev) = base_by_id.get(pack.pack_id.as_str()) {
                if Self::pack_identity(prev) != Self::pack_identity(pack) {
                    return Err(FetchFailure::Conflict);
                }
                continue;
            }
            base_by_id.insert(pack.pack_id.as_str(), pack);
            unique_base_packs.push(pack.clone());
        }
        let mut extra_wanted: BTreeMap<&str, (&PackRef, BTreeSet<&str>)> = BTreeMap::new();
        for module in &plan.precompiled_modules {
            if let Some(base) = base_by_id.get(module.pack.pack_id.as_str()) {
                if Self::pack_identity(base) != Self::pack_identity(&module.pack) {
                    return Err(FetchFailure::Conflict);
                }
                continue;
            }
            let entry = extra_wanted
                .entry(&module.pack.pack_id)
                .or_insert_with(|| (&module.pack, BTreeSet::new()));
            if Self::pack_identity(entry.0) != Self::pack_identity(&module.pack) {
                return Err(FetchFailure::Conflict);
            }
            entry.1.insert(&module.module);
        }
        let base_view = self.acquire_base_view(&unique_base_packs, toolchain, control)?;
        // An explicit request for a module from a full base still needs
        // membership in that pack, including on a warm cache hit.
        if let Some(base) = &base_view {
            for module in &plan.precompiled_modules {
                if base
                    .modules
                    .get(&module.pack.pack_id)
                    .is_some_and(|names| !names.contains(&module.module))
                {
                    return Err(FetchFailure::Conflict);
                }
            }
        }
        if extra_wanted.is_empty() {
            return Ok((base_view, Vec::new()));
        }
        let trust = self
            .trust_store_snapshot()
            .ok_or(FetchFailure::NoTrustRoot)?;
        let base_fetcher = self.fetcher.with_cancel(Arc::clone(control.cancel_flag()));
        let store = &self.store;
        let mut files: Vec<ResolvedFile> = Vec::new();
        for (pack, names) in extra_wanted.into_values() {
            let fetcher = match self.p2p.source_for(pack) {
                Some(source) => base_fetcher.with_source(source),
                None => base_fetcher.clone(),
            };
            let names: Vec<&str> = names.into_iter().collect();
            let installed = match fetcher.install_pack(pack, toolchain, &names, &trust, store) {
                Err(FetchError::Store(StoreError::CapacityExceeded { .. }))
                    if self.evict_idle_base_views() =>
                {
                    let _ = store.shrink_to(0);
                    fetcher.install_pack(pack, toolchain, &names, &trust, store)?
                }
                other => other?,
            };
            for module in installed {
                files.extend(module.files);
            }
            if self.p2p.is_enabled() && !is_presigned_pack(pack) {
                if let Some(latest) = self.trust_store_snapshot() {
                    self.p2p.refresh_shared(latest);
                }
            }
        }
        let mut seen: HashMap<String, Hash> = HashMap::new();
        let mut unique = Vec::with_capacity(files.len());
        for file in files {
            let folded = file.target.to_ascii_lowercase();
            if let Some(base) = &base_view {
                if let Some(base_hash) = base.file_hashes.get(&folded) {
                    if *base_hash != file.file.hash() {
                        return Err(FetchFailure::Conflict);
                    }
                    continue;
                }
            }
            match seen.insert(folded, file.file.hash()) {
                None => unique.push(file),
                Some(hash) if hash == file.file.hash() => {}
                Some(_) => return Err(FetchFailure::Conflict),
            }
        }
        Ok((base_view, unique))
    }

    fn assemble(&self, name: &str, files: &[ResolvedFile]) -> Result<JobWorkspace, SandboxError> {
        JobWorkspace::assemble(
            self.store.root(),
            &self.jobs_root,
            name,
            &entries(files),
            CrossVolume::Reject,
        )
    }

    fn redactor(&self, workspace: &JobWorkspace, toolchain: &Toolchain) -> Redactor {
        let mut redact = Redactor::default();
        redact.add(workspace.root(), "<job>");
        redact.add(&toolchain.root, "<toolchain>");
        redact.add(self.store.root(), "<cache>");
        if let Some(cache) = &self.pch_cache {
            redact.add(cache.root(), "<pch>");
        }
        if let Some(home) = &self.home {
            redact.add(home, "<home>");
        }
        redact
    }

    fn environment(
        &self,
        workspace: &JobWorkspace,
        base_lib: Option<&Path>,
    ) -> Result<BTreeMap<OsString, OsString>, SandboxError> {
        let mut env = base_environment(&workspace.scratch_dir())?;
        let lean_path = match base_lib {
            Some(base) => std::env::join_paths([workspace.lib_dir().as_path(), base])
                .map_err(|_| SandboxError::invalid("cannot join LEAN_PATH"))?,
            None => workspace.lib_dir().into_os_string(),
        };
        env.insert("LEAN_PATH".into(), lean_path);
        Ok(env)
    }

    fn lean_args_with(
        &self,
        spec: &ExecutionSpec,
        threads: u16,
        disable_async: bool,
    ) -> Vec<OsString> {
        let mut args = vec![
            "-M".to_owned(),
            pmev_sandbox::limits::lean_rss_limit_mb(u64::from(spec.memory_cap_mb)).to_string(),
            "-j".to_owned(),
            threads.to_string(),
            format!("-DmaxHeartbeats={}", spec.max_heartbeats),
            "-DautoImplicit=false".to_owned(),
            "--json".to_owned(),
        ];
        if disable_async {
            args.push("-DElab.async=false".to_owned());
        }
        args.into_iter().map(Into::into).collect()
    }

    /// Target submissions (Draft/Formal) never compare `.olean` hashes against the center.
    /// When `threads <= 1`, disabling `Elab.async` avoids ~32% single-thread task/snapshot
    /// overhead measured on Lean 4.36.0.
    fn lean_args_for_target(&self, spec: &ExecutionSpec) -> Vec<OsString> {
        self.lean_args_with(spec, self.threads, self.threads <= 1)
    }

    /// Source dependency builds verify `blake3(module.olean) == expected_public_olean_blake3`.
    /// Keep `Elab.async=true` (default) even at `-j 1`, because `-DElab.async=false` alters
    /// auxiliary constant naming inside `.olean` on Lean 4.36.0 (EXP W11).
    fn lean_args_for_dependency(&self, spec: &ExecutionSpec, threads: u16) -> Vec<OsString> {
        self.lean_args_with(spec, threads, false)
    }

    fn serial_lean_args(&self, spec: &ExecutionSpec) -> Vec<OsString> {
        self.lean_args_with(spec, 1, true)
    }

    /// Only retry serially when the initial attempt actually ran with `> 1` threads;
    /// at `threads <= 1` the first attempt was already serial, so retrying repeats the
    /// exact same failing command.
    fn can_retry_serial(&self, run: &Run<'_>, report: &ExecReport) -> bool {
        self.threads > 1 && hit_process_limit(report) && run.remaining() >= MIN_PID_RETRY_TIME
    }

    /// 从源码编译一个依赖，核对公开 olean 的哈希，把整组产物放进 CAS。
    fn build_dependency(
        &self,
        build: &SourceBuild,
        encoded: &str,
        run: &Run<'_>,
        workspace: &JobWorkspace,
        base_view: Option<&CachedBaseView>,
    ) -> Result<Vec<ResolvedFile>, Submission> {
        const STEM: &str = "module";
        let environment = |detail: &str| infra_fault(FailureClass::Environment, detail);
        let base_lib_buf = base_view.map(|v| v.workspace.lib_dir());
        let base_lib = base_lib_buf.as_deref();
        let relative = build.module.replace('.', "/");
        // Shadowing guard (BUG 9-BV-3): reject any SourceBuild whose output path would
        // shadow an immutable base-pack artifact in `<job_lib>:<base_lib>` LEAN_PATH order.
        if let Some(base) = base_view {
            for kind in FileKind::ALL {
                let target = format!("{relative}{}", kind.extension()).to_ascii_lowercase();
                if base.file_hashes.contains_key(&target) {
                    return Err(environment(
                        "a source dependency would shadow an immutable base pack file",
                    ));
                }
            }
        }
        let key = (build.module.clone(), build.expected);
        // The regular source cache is keyed by public .olean alone. Never import
        // cached private artifacts from another lease or toolchain in a DAG.
        let dag = run.spec.capability == DAG_MODULE;
        if !dag {
            if let Some(files) = self.remembered(&key, &relative) {
                return Ok(files);
            }
        }
        let path = {
            let source = build
                .source(encoded)
                .ok_or_else(|| environment("cannot decode the prepared dependency"))?;
            workspace
                .write_source(&format!("{relative}.lean"), &source)
                .map_err(|error| run.sandbox_fault(&error))?
        };
        let extra_args: Vec<OsString> = vec![
            "-R".into(),
            workspace.src_dir().into(),
            "-o".into(),
            format!("{STEM}.olean").into(),
            path.into(),
        ];
        let outputs = FileKind::ALL
            .iter()
            .map(|kind| format!("{STEM}{}", kind.extension()).into())
            .collect();
        let report = self.run_lean_with_pid_retry(
            run,
            workspace,
            base_lib,
            &extra_args,
            Vec::new(),
            outputs,
            true,
            true,
        )?;
        if let Some(Verdict::Fault(fault)) = stopped_by_limits(&report, run.memory_bytes()) {
            return Err(fault);
        }
        if report.termination != Termination::Exited(0) {
            // 中心保证这些依赖能编译，所以失败不能算到提交者头上。
            return Err(environment("a dependency failed to compile from source"));
        }
        // Classic DAG sources cannot use the module system. The current
        // DispatchBundle commits only the public .olean. Fail closed on other
        // outputs until the center supplies their digests as well.
        if dag
            && report
                .outputs
                .iter()
                .any(|file| file != Path::new("module.olean"))
        {
            return Err(environment("unexpected unsigned DAG dependency sidecar"));
        }
        let mut files = Vec::new();
        for kind in FileKind::ALL {
            let name = PathBuf::from(format!("{STEM}{}", kind.extension()));
            if !report.outputs.contains(&name) {
                continue;
            }
            let output = workspace.scratch_dir().join(name);
            let (mut input, len) = open_regular_file(&output)
                .map_err(|_| environment("cannot read a compiled dependency"))?;
            if len > u64::from(run.spec.fsize_cap_mb) * MIB {
                return Err(environment("cannot read a compiled dependency"));
            }
            let mut hasher = blake3::Hasher::new();
            hasher
                .update_reader((&mut input).take(len.saturating_add(1)))
                .map_err(|_| environment("cannot read a compiled dependency"))?;
            if hasher.count() != len {
                return Err(environment("a compiled dependency changed length"));
            }
            let hash = hasher.finalize();
            if kind == FileKind::Olean && hash != build.expected {
                return Err(environment(
                    "a compiled dependency differs from the expected module",
                ));
            }
            let mut store_file = || -> Result<_, StoreError> {
                std::io::Seek::rewind(&mut input)?;
                self.store.get_or_put_reader(hash, len, &mut input)
            };
            let put = match store_file() {
                Err(StoreError::CapacityExceeded { .. }) if self.evict_idle_base_views() => {
                    let _ = self.store.shrink_to(0);
                    store_file()
                }
                other => other,
            };
            drop(input);
            // 下一次运行要求暂存目录为空。
            fs::remove_file(&output)
                .map_err(|_| environment("cannot clean up a compiled dependency"))?;
            let file = put.map_err(|error| {
                let class = match error {
                    StoreError::CapacityExceeded { .. } => FailureClass::ResourceLimit,
                    _ => FailureClass::Environment,
                };
                infra_fault(class, "cannot store a compiled dependency")
            })?;
            files.push(ResolvedFile {
                kind,
                target: format!("{relative}{}", kind.extension()),
                file,
            });
        }
        if files
            .first()
            .is_none_or(|file| file.kind != FileKind::Olean)
        {
            return Err(environment("a dependency produced no olean"));
        }
        if dag {
            return Ok(files);
        }
        let mut builds = self.builds.lock().unwrap_or_else(PoisonError::into_inner);
        if builds.len() >= MAX_REMEMBERED_BUILDS {
            builds.clear();
        }
        builds.insert(
            key,
            files
                .iter()
                .map(|file| (file.kind, file.file.hash()))
                .collect(),
        );
        Ok(files)
    }

    /// 编译过且整组文件仍在 CAS 中时直接复用。
    fn remembered(&self, key: &(String, Hash), relative: &str) -> Option<Vec<ResolvedFile>> {
        let kinds = self
            .builds
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(key)?
            .clone();
        kinds
            .into_iter()
            .map(|(kind, hash)| {
                Some(ResolvedFile {
                    kind,
                    target: format!("{relative}{}", kind.extension()),
                    file: self.store.get(&hash)?,
                })
            })
            .collect()
    }

    #[allow(clippy::too_many_arguments)]
    fn run_lean(
        &self,
        run: &Run<'_>,
        workspace: &JobWorkspace,
        base_lib: Option<&Path>,
        args: Vec<OsString>,
        stdin: Vec<u8>,
        outputs: Vec<PathBuf>,
        with_sources: bool,
    ) -> Result<(ExecReport, Vec<u8>), Submission> {
        self.run_lean_with_extras(
            run,
            workspace,
            base_lib,
            args,
            stdin,
            outputs,
            with_sources,
            &[],
            &[],
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn run_lean_with_extras(
        &self,
        run: &Run<'_>,
        workspace: &JobWorkspace,
        base_lib: Option<&Path>,
        args: Vec<OsString>,
        stdin: Vec<u8>,
        outputs: Vec<PathBuf>,
        with_sources: bool,
        extra_read_only: &[PathBuf],
        extra_env: &[(OsString, OsString)],
    ) -> Result<(ExecReport, Vec<u8>), Submission> {
        let fault = |error: SandboxError| run.sandbox_fault(&error);
        let limits = run.limits()?;
        // 沙箱要求临时目录为空，上一步的产物已经收走。
        fresh_dir(&workspace.scratch_dir())
            .map_err(|error| fault(SandboxError::io("reset scratch")(error)))?;
        let mut read_only = vec![run.toolchain.root.clone(), workspace.lib_dir()];
        if let Some(base) = base_lib {
            read_only.push(base.to_path_buf());
        }
        if with_sources {
            read_only.push(workspace.src_dir());
        }
        read_only.extend(extra_read_only.iter().cloned());
        let mut env = self.environment(workspace, base_lib).map_err(fault)?;
        for (key, value) in extra_env {
            env.insert(key.clone(), value.clone());
        }
        let spec = ExecSpec {
            program: run.toolchain.lean.clone(),
            args,
            env,
            read_only,
            scratch: workspace.scratch_dir(),
            outputs,
            stdin,
        };
        let report = self
            .sandbox
            .run(&spec, &limits, run.control.cancel_flag())
            .map_err(fault)?;
        Ok((report, spec.stdin))
    }

    /// 返回当前作业可用的持久化只读库作用域（无缝对接 `#9 CachedBaseView`！）；
    /// 若存在临时每任务覆盖库则返回 `None`，杜绝把易失 `pmev-job-<lease>/lib` 路径写进 `.snap.deps`。
    fn stable_lib_scope(&self, prepared: &PreparedJob) -> Option<StableLibScope> {
        if !prepared.files.is_empty() || !prepared.builds.is_empty() {
            return None;
        }
        match &prepared.base_view {
            Some(view) => StableLibScope::with_base_view(view.key, view.workspace.lib_dir()),
            None => Some(StableLibScope::toolchain_only()),
        }
    }

    /// 草案专用 T1 自动 `module` 注入门控（严格 6 重条件 + 105 字节二进制探针，正式档永不触发）。
    fn maybe_apply_draft_t1_module(
        &self,
        run: &Run<'_>,
        prepared: &PreparedJob,
        base_lib: Option<&Path>,
        source: &[u8],
    ) -> Option<Vec<u8>> {
        if !self.draft_auto_module
            || run.spec.capability != DRAFT_CAPABILITY
            || run.spec.delivery_mode != DeliveryMode::DraftDiagnostics
            || !prepared.builds.is_empty()
        {
            return None;
        }
        let header = extract_canonical_header(source)?;
        if header.kind != HeaderKind::Classic || has_non_module_imports(&header.text) {
            return None;
        }
        let ws_lib = prepared.workspace.lib_dir();
        let tc_lib = run.toolchain.root.join("lib").join("lean");
        let mut search_roots: Vec<&Path> = Vec::with_capacity(3);
        search_roots.push(ws_lib.as_path());
        if let Some(base) = base_lib {
            search_roots.push(base);
        }
        search_roots.push(tc_lib.as_path());

        let upstream_is_module = match probe_header_imports_are_module(&search_roots, &header.text)
        {
            ImportProbeVerdict::AllModule => true,
            ImportProbeVerdict::HasClassicOrInvalid => false,
            ImportProbeVerdict::Unresolved => {
                all_dependencies_are_module(&prepared.files)
                    || (prepared.files.is_empty()
                        && prepared.base_view.is_none()
                        && all_imports_are_lean_stdlib(&header.text))
            }
        };
        if !upstream_is_module {
            return None;
        }
        let mut transformed = Vec::with_capacity(7 + source.len());
        transformed.extend_from_slice(b"module ");
        transformed.extend_from_slice(source);
        Some(transformed)
    }

    /// 按 6 重安全不变量尝试获取或独家预热本机只读 PCH 快照（支持 `Classic` 与 `Module` 双模式 + `#9 CachedBaseView`）。
    fn acquire_pch(
        &self,
        run: &Run<'_>,
        prepared: &PreparedJob,
        base_lib: Option<&Path>,
        source: &[u8],
        target_args: &[OsString],
    ) -> Option<Arc<SnapHandle>> {
        let cache = self.pch_cache.as_ref()?;
        let scope = self.stable_lib_scope(prepared)?;
        let header = extract_canonical_header(source)?;
        let toolchain_exe_hash = cache.exe_hash(&run.toolchain.lean).ok()?;
        let d_opts_owned = extract_d_options(target_args);
        let d_opts: Vec<&str> = d_opts_owned.iter().map(String::as_str).collect();
        let (setup_hash, trust_flag) = extract_setup_and_trust(target_args).ok()?;
        let key = derive_snap_key(&SnapKeyInputs {
            toolchain_version: &run.toolchain.version,
            toolchain_root: &run.toolchain.root,
            toolchain_exe_hash,
            base_view_key: scope.base_view_key,
            stable_lib_dir: scope.stable_lib_dir.as_deref(),
            lean_d_options: &d_opts,
            setup_hash,
            trust_flag,
            header_kind: header.kind,
            canonical_header: &header.text,
        });
        match cache.lookup_or_plan(key) {
            PchPlan::Use(handle) => Some(handle),
            PchPlan::Skip => None,
            PchPlan::Build(guard) => {
                if run.remaining() < MIN_PCH_BUILD_TIME {
                    return None;
                }
                let mut build_args = target_args.to_vec();
                build_args.push(format!("--incr-header-save={SNAP_OUTPUT_NAME}").into());
                build_args.push("--stdin".into());
                let outputs = vec![
                    PathBuf::from(SNAP_OUTPUT_NAME),
                    PathBuf::from(DEPS_OUTPUT_NAME),
                ];
                let Ok((report, _)) = self.run_lean_with_extras(
                    run,
                    &prepared.workspace,
                    base_lib,
                    build_args,
                    header.text.into_bytes(),
                    outputs,
                    false,
                    &[],
                    &[],
                ) else {
                    return None;
                };
                let published =
                    guard.publish_from_scratch(&prepared.workspace.scratch_dir(), &report);
                let _ = fresh_dir(&prepared.workspace.scratch_dir());
                match published {
                    Ok(handle) => Some(handle),
                    Err(error) => {
                        log!("PCH snapshot build skipped: {error}");
                        None
                    }
                }
            }
        }
    }

    fn run_draft_target(
        &self,
        run: &Run<'_>,
        prepared: &PreparedJob,
        base_lib: Option<&Path>,
        source: Vec<u8>,
    ) -> Result<ExecReport, Submission> {
        if let Some(module_source) =
            self.maybe_apply_draft_t1_module(run, prepared, base_lib, &source)
        {
            let report = self.run_draft_once(run, prepared, base_lib, module_source)?;
            if should_fallback_draft_t1_to_classic(&report, run.memory_bytes())
                && run.remaining() >= MIN_PID_RETRY_TIME
            {
                log!("draft auto-module hit module-incompatible upstream or unexposed def; falling back to classic source");
                return self.run_draft_once(run, prepared, base_lib, source);
            }
            return Ok(report);
        }
        self.run_draft_once(run, prepared, base_lib, source)
    }

    fn run_draft_once(
        &self,
        run: &Run<'_>,
        prepared: &PreparedJob,
        base_lib: Option<&Path>,
        source: Vec<u8>,
    ) -> Result<ExecReport, Submission> {
        let extra_args: [OsString; 1] = ["--stdin".into()];
        let base_args = self.lean_args_for_target(run.spec);
        let Some(snap) = self.acquire_pch(run, prepared, base_lib, &source, &base_args) else {
            return self.run_lean_with_pid_retry(
                run,
                &prepared.workspace,
                base_lib,
                &extra_args,
                source,
                Vec::new(),
                false,
                false,
            );
        };
        let mut pch_args = base_args;
        pch_args.push(format!("--incr-load={}", snap.snap_path().display()).into());
        pch_args.push("--stdin".into());
        let extra_ro = snap.sandbox_read_only_paths();
        let extra_env = [(
            OsString::from(LEAN_IMPORT_WORKERS_ENV),
            OsString::from(DEFAULT_IMPORT_WORKERS),
        )];
        let (report, source) = self.run_lean_with_extras(
            run,
            &prepared.workspace,
            base_lib,
            pch_args,
            source,
            Vec::new(),
            false,
            &extra_ro,
            &extra_env,
        )?;
        if should_poison_pch_and_retry(&report, run.memory_bytes()) {
            let key = snap.key();
            if let Some(cache) = &self.pch_cache {
                cache.poison(&key);
            }
            drop(snap);
            log!(
                "PCH draft run failed abnormally ({:?}); poisoned snapshot and retrying cold",
                report.termination
            );
            if run.remaining() >= MIN_PID_RETRY_TIME {
                return self.run_lean_with_pid_retry(
                    run,
                    &prepared.workspace,
                    base_lib,
                    &extra_args,
                    source,
                    Vec::new(),
                    false,
                    false,
                );
            }
            return Ok(report);
        }
        if self.can_retry_serial(run, &report) {
            drop(snap);
            log!(
                "lean PCH run hit process limit (pids_hits={}); retrying cold serially with -j 1 -DElab.async=false",
                report.process_limit_hits
            );
            let mut serial = self.serial_lean_args(run.spec);
            serial.push("--stdin".into());
            let (retry, _) = self.run_lean(
                run,
                &prepared.workspace,
                base_lib,
                serial,
                source,
                Vec::new(),
                false,
            )?;
            return Ok(retry);
        }
        Ok(report)
    }

    #[allow(clippy::too_many_arguments)]
    fn run_lean_with_pid_retry(
        &self,
        run: &Run<'_>,
        workspace: &JobWorkspace,
        base_lib: Option<&Path>,
        extra_args: &[OsString],
        stdin: Vec<u8>,
        outputs: Vec<PathBuf>,
        with_sources: bool,
        preserve_olean_hash: bool,
    ) -> Result<ExecReport, Submission> {
        let mut args = if preserve_olean_hash {
            self.lean_args_for_dependency(run.spec, self.threads)
        } else {
            self.lean_args_for_target(run.spec)
        };
        args.extend(extra_args.iter().cloned());
        let (report, stdin) = self.run_lean(
            run,
            workspace,
            base_lib,
            args,
            stdin,
            outputs.clone(),
            with_sources,
        )?;
        if self.can_retry_serial(run, &report) {
            let mut serial = if preserve_olean_hash {
                log!(
                    "dependency compile hit process limit (pids_hits={}); retrying with -j 1 (keeping Elab.async=true to preserve .olean BLAKE3)",
                    report.process_limit_hits
                );
                self.lean_args_for_dependency(run.spec, 1)
            } else {
                log!(
                    "lean hit process limit (pids_hits={}); retrying serially with -j 1 -DElab.async=false",
                    report.process_limit_hits
                );
                self.serial_lean_args(run.spec)
            };
            serial.extend(extra_args.iter().cloned());
            let (retry, _) = self.run_lean(
                run,
                workspace,
                base_lib,
                serial,
                stdin,
                outputs,
                with_sources,
            )?;
            return Ok(retry);
        }
        Ok(report)
    }

    fn execute_inner(
        &self,
        mut prepared: PreparedJob,
        job: &ClaimAssignment,
        control: &JobControl,
    ) -> Result<Submission, Submission> {
        let spec = &job.execution_spec;
        if prepared.dag.as_ref().map(|d| d.matches(job))
            != (spec.capability == DAG_MODULE).then_some(true)
        {
            return Err(infra_fault(
                FailureClass::Environment,
                "DAG assignment changed after preparation",
            ));
        }
        let toolchain = self.toolchains.get(&spec.toolchain).ok_or_else(|| {
            infra_fault(FailureClass::Environment, "the toolchain is not installed")
        })?;
        let base_lib_buf = prepared
            .base_view
            .as_ref()
            .map(|view| view.workspace.lib_dir());
        let base_lib = base_lib_buf.as_deref();
        let mut redact = self.redactor(&prepared.workspace, toolchain);
        if let Some(view) = &prepared.base_view {
            redact.add(view.workspace.root(), "<base>");
        }
        let run = Run {
            spec,
            toolchain,
            control,
            ends: Instant::now() + Duration::from_secs(spec.timeout_secs.into()),
            swap: usable_swap().min(u64::from(spec.zram_cap_mb) * MIB),
            redact,
        };

        let modules = &job.dependency_plan.compile_from_source_modules;
        if modules.len() != prepared.builds.len() {
            return Err(infra_fault(
                FailureClass::Environment,
                "dependency count changed after preparation",
            ));
        }
        if !prepared.builds.is_empty() {
            control.set_phase(ExecutionPhase::CompilingLocalDeps);
        }
        for (build, module) in std::mem::take(&mut prepared.builds)
            .into_iter()
            .zip(modules)
        {
            let files = self.build_dependency(
                &build,
                &module.source_zst_b64,
                &run,
                &prepared.workspace,
                prepared.base_view.as_deref(),
            )?;
            prepared
                .workspace
                .add_library_files(self.store.root(), &entries(&files), CrossVolume::Reject)
                .map_err(|error| run.sandbox_fault(&error))?;
            prepared.files.extend(files);
        }

        control.set_phase(ExecutionPhase::ElaboratingTarget);
        let formal = spec.delivery_mode != DeliveryMode::DraftDiagnostics;
        let (compile, certificate) = if formal {
            self.compile_and_export(&run, &prepared, base_lib)?
        } else {
            let source = std::mem::take(&mut prepared.source);
            let report = self.run_draft_target(&run, &prepared, base_lib, source)?;
            (report, None)
        };
        let want = Expectation {
            memory_bytes: run.memory_bytes(),
            lean_version: &toolchain.version,
            allow_sorry: spec.allow_sorry,
            targets: &job.target_payload.target_constants,
            seals: prepared.dag.as_ref().map(|dag| &dag.seals),
        };
        let diagnostics = match classify(&compile, &want, &run.redact) {
            Verdict::Passed(diagnostics) => diagnostics,
            Verdict::Rejected(diagnostics) => return Ok(rejected(diagnostics)),
            Verdict::Fault(fault) => return Err(fault),
        };
        if !formal {
            return Ok(EdgeResult::DraftPassed(DraftPassedReport { diagnostics }).into());
        }
        match certificate {
            Some(Certificate::Written(path)) => upload(
                &path,
                self.kpz2_negotiated.load(Ordering::Relaxed),
                self.prefer_identity_upload,
            ),
            // 源码已经编译通过，导出失败不能说成证明有错。
            Some(Certificate::Failed(report)) => {
                Err(match stopped_by_limits(&report, run.memory_bytes()) {
                    Some(Verdict::Fault(fault)) => fault,
                    _ => infra_fault(
                        FailureClass::Environment,
                        &run.redact.clean(&format!(
                            "certificate export failed ({:?})\n{}",
                            report.termination,
                            String::from_utf8_lossy(&report.stderr.bytes).trim()
                        )),
                    ),
                })
            }
            None => Err(infra_fault(
                FailureClass::Environment,
                "the exporter produced no certificate",
            )),
        }
    }

    fn compile_and_export(
        &self,
        run: &Run<'_>,
        prepared: &PreparedJob,
        base_lib: Option<&Path>,
    ) -> Result<(ExecReport, Option<Certificate>), Submission> {
        let exporter = self.exporter.as_ref().ok_or_else(|| {
            infra_fault(
                FailureClass::Environment,
                "this worker cannot export certificates",
            )
        })?;
        let base_args = self.lean_args_for_target(run.spec);
        let target = if let Some(dag) = &prepared.dag {
            let file = format!("{}.lean", dag.target.replace('.', "/"));
            let path = prepared
                .workspace
                .write_source(&file, &prepared.source)
                .map_err(|error| run.sandbox_fault(&error))?;
            Some((dag.target.as_str(), path))
        } else {
            None
        };
        let named_source = target.as_ref().map(|(name, path)| (*name, path.as_path()));
        let pch = if named_source.is_none() {
            self.acquire_pch(run, prepared, base_lib, &prepared.source, &base_args)
        } else {
            None
        };
        fresh_dir(&prepared.workspace.scratch_dir())
            .map_err(|error| run.sandbox_fault(&SandboxError::io("reset scratch")(error)))?;

        let (lean_args, extra_ro, extra_env) = match &pch {
            Some(snap) => {
                let mut args = base_args.clone();
                args.push(format!("--incr-load={}", snap.snap_path().display()).into());
                (
                    args,
                    snap.sandbox_read_only_paths(),
                    vec![(
                        OsString::from(LEAN_IMPORT_WORKERS_ENV),
                        OsString::from(DEFAULT_IMPORT_WORKERS),
                    )],
                )
            }
            None => (base_args.clone(), Vec::new(), Vec::new()),
        };

        let request = ExportRequest {
            toolchain: run.toolchain,
            workspace: &prepared.workspace,
            base_lib,
            source: &prepared.source,
            named_source,
            lean_args: &lean_args,
            limits: run.limits()?,
            extra_read_only: &extra_ro,
            extra_env: &extra_env,
        };
        let outcome = exporter
            .export(&request, &*self.sandbox, run.control)
            .map_err(|error| run.sandbox_fault(&error))?;

        if let Some(snap) = pch {
            if outcome.certificate.is_none()
                && should_poison_pch_and_retry(&outcome.compile, run.memory_bytes())
            {
                let key = snap.key();
                if let Some(cache) = &self.pch_cache {
                    cache.poison(&key);
                }
                drop(snap);
                log!(
                    "PCH formal compile failed abnormally ({:?}); poisoned snapshot and retrying cold",
                    outcome.compile.termination
                );
                if run.remaining() >= MIN_PID_RETRY_TIME {
                    fresh_dir(&prepared.workspace.scratch_dir()).map_err(|error| {
                        run.sandbox_fault(&SandboxError::io("reset scratch")(error))
                    })?;
                    let cold_request = ExportRequest {
                        toolchain: run.toolchain,
                        workspace: &prepared.workspace,
                        base_lib,
                        source: &prepared.source,
                        named_source,
                        lean_args: &base_args,
                        limits: run.limits()?,
                        extra_read_only: &[],
                        extra_env: &[],
                    };
                    let retry = exporter
                        .export(&cold_request, &*self.sandbox, run.control)
                        .map_err(|error| run.sandbox_fault(&error))?;
                    return Ok((retry.compile, retry.certificate));
                }
                return Ok((outcome.compile, outcome.certificate));
            }
            drop(snap);
        }

        if outcome.certificate.is_none() && self.can_retry_serial(run, &outcome.compile) {
            log!(
                "formal compile hit process limit (pids_hits={}); retrying serially with -j 1 -DElab.async=false",
                outcome.compile.process_limit_hits
            );
            fresh_dir(&prepared.workspace.scratch_dir())
                .map_err(|error| run.sandbox_fault(&SandboxError::io("reset scratch")(error)))?;
            let serial_args = self.serial_lean_args(run.spec);
            let retry_request = ExportRequest {
                toolchain: run.toolchain,
                workspace: &prepared.workspace,
                base_lib,
                source: &prepared.source,
                named_source,
                lean_args: &serial_args,
                limits: run.limits()?,
                extra_read_only: &[],
                extra_env: &[],
            };
            let retry = exporter
                .export(&retry_request, &*self.sandbox, run.control)
                .map_err(|error| run.sandbox_fault(&error))?;
            return Ok((retry.compile, retry.certificate));
        }
        Ok((outcome.compile, outcome.certificate))
    }
}

/// 进程/线程上限触顶后，仅在剩余预算充足且首次为多线程时做一次串行重试。
const MIN_PID_RETRY_TIME: Duration = Duration::from_secs(5);
/// 预热一次纯头 PCH 快照所需的最小剩余预算，避免邻近超时任务被预热拖垮。
const MIN_PCH_BUILD_TIME: Duration = Duration::from_secs(15);

/// Zero-tolerance canonical header extractor for Stage-3 `Classic` + `Module` local PCH gating.
pub(crate) fn extract_canonical_header(source: &[u8]) -> Option<CanonicalHeader> {
    let text = std::str::from_utf8(source).ok()?;
    if text.starts_with('\u{feff}') {
        return None;
    }
    let mut lines = text.lines();
    let first_raw = lines.next()?;
    let first_line = first_raw.strip_suffix('\r').unwrap_or(first_raw);

    let (kind, mut header_lines, mut first_body_line): (HeaderKind, Vec<String>, Option<&str>);

    if first_line == "module" {
        kind = HeaderKind::Module;
        header_lines = vec!["module".to_owned()];
        let second_raw = lines.next()?;
        let second_line = second_raw.strip_suffix('\r').unwrap_or(second_raw);
        let parsed = parse_module_import_line(second_line)?;
        header_lines.push(parsed);
        first_body_line = None;
        for raw in &mut lines {
            let line = raw.strip_suffix('\r').unwrap_or(raw);
            if let Some(imp) = parse_module_import_line(line) {
                header_lines.push(imp);
            } else {
                first_body_line = Some(line);
                break;
            }
        }
    } else if let Some(rest) = first_line.strip_prefix("module import ") {
        if !is_valid_module_ident(rest) {
            return None;
        }
        kind = HeaderKind::Module;
        header_lines = vec![format!("module import {rest}")];
        first_body_line = None;
        for raw in &mut lines {
            let line = raw.strip_suffix('\r').unwrap_or(raw);
            if let Some(imp) = parse_module_import_line(line) {
                header_lines.push(imp);
            } else {
                first_body_line = Some(line);
                break;
            }
        }
    } else {
        let rest = first_line.strip_prefix("import ")?;
        if !is_valid_module_ident(rest) {
            return None;
        }
        kind = HeaderKind::Classic;
        header_lines = vec![format!("import {rest}")];
        first_body_line = None;
        for raw in &mut lines {
            let line = raw.strip_suffix('\r').unwrap_or(raw);
            if let Some(mod_name) = line.strip_prefix("import ") {
                if !is_valid_module_ident(mod_name) {
                    return None;
                }
                header_lines.push(format!("import {mod_name}"));
            } else {
                first_body_line = Some(line);
                break;
            }
        }
    }

    let has_header_directive = |raw: &str| {
        let mut tokens = raw.split_whitespace();
        let Some(first) = tokens.next() else {
            return false;
        };
        if matches!(first, "import" | "module" | "prelude") {
            return true;
        }
        if matches!(first, "public" | "private" | "meta") {
            let second = tokens.next();
            let third = tokens.next();
            return second == Some("import")
                || (matches!(second, Some("meta" | "public")) && third == Some("import"));
        }
        false
    };
    if first_body_line.is_some_and(has_header_directive) || lines.any(has_header_directive) {
        return None;
    }

    let mut out = header_lines.join("\n");
    out.push('\n');
    Some(CanonicalHeader { kind, text: out })
}

fn is_valid_module_ident(rest: &str) -> bool {
    if rest.is_empty() || rest == "all" || rest.contains("--") || rest.contains("/-") {
        return false;
    }
    rest.split('.').all(|seg| {
        let Some(first) = seg.bytes().next() else {
            return false;
        };
        (first.is_ascii_alphabetic() || first == b'_')
            && seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'\''))
    })
}

fn parse_module_import_line(line: &str) -> Option<String> {
    for prefix in [
        "public meta import ",
        "public import ",
        "meta import ",
        "import ",
    ] {
        if let Some(rest) = line.strip_prefix(prefix) {
            if is_valid_module_ident(rest) {
                return Some(format!("{prefix}{rest}"));
            }
            return None;
        }
    }
    None
}

/// 按 D7 `ModuleLayout::WithSidecars` 不变量检查工作区外部依赖是否全部为 `module` 产物：
/// 遇空切片 `&[]` 返回 `false`（杜绝空真误判）。
fn all_dependencies_are_module(files: &[ResolvedFile]) -> bool {
    if files.is_empty() {
        return false;
    }
    let mut oleans: BTreeSet<&str> = BTreeSet::new();
    let mut privates: BTreeSet<&str> = BTreeSet::new();
    for file in files {
        match file.kind {
            FileKind::Olean => {
                if let Some(stem) = file.target.strip_suffix(".olean") {
                    oleans.insert(stem);
                }
            }
            FileKind::OleanPrivate => {
                if let Some(stem) = file.target.strip_suffix(".olean.private") {
                    privates.insert(stem);
                }
            }
            _ => {}
        }
    }
    !oleans.is_empty() && oleans.iter().all(|stem| privates.contains(stem))
}

/// 核验头内全部导入模块是否均属于 Lean 4.36.0 工具链内置 `module` 命名空间。
fn all_imports_are_lean_stdlib(header_text: &str) -> bool {
    let mut count = 0usize;
    for line in header_text.lines() {
        if line == "module" {
            continue;
        }
        let Some(module) = line.split_whitespace().last() else {
            return false;
        };
        let root = module.split('.').next().unwrap_or_default();
        if !matches!(root, "Init" | "Std" | "Lean" | "Lake") {
            return false;
        }
        count += 1;
    }
    count > 0
}

/// 排除 Lean 4.36.0 工具链内仅存的 3 个非 `module` CLI 驱动模块。
fn has_non_module_imports(header_text: &str) -> bool {
    header_text.lines().any(|line| {
        let Some(module) = line.split_whitespace().last() else {
            return false;
        };
        matches!(module, "Leanc" | "LeanChecker" | "LeanExport")
    })
}

/// 识别 Draft T1 自动 `module` 特有的上游不兼容或缺失 `@[expose]` 报错，触发一次性冷回退 Classic。
fn should_fallback_draft_t1_to_classic(report: &ExecReport, memory_bytes: u64) -> bool {
    if report.success() || stopped_by_limits(report, memory_bytes).is_some() {
        return false;
    }
    let stdout = String::from_utf8_lossy(&report.stdout.bytes);
    let stderr = String::from_utf8_lossy(&report.stderr.bytes);
    let is_module_incompat = |text: &str| {
        [
            "cannot import non-`module`",
            "not an inductive type",
            "not exposed",
            "is opaque",
            "failed to unfold",
            "must be marked `meta`",
            "only available at meta",
        ]
        .iter()
        .any(|needle| text.contains(needle))
    };
    is_module_incompat(&stdout) || is_module_incompat(&stderr)
}

/// Derives the local-only PCH cache key for Stage-2 `--incr-header-save` / `--incr-load`.
///
/// SECURITY (R1 invariant): Lean 4.36.0 freezes `cmdState.scopes[0].opts` inside the saved v3
/// snapshot and silently ignores ALL load-time `-D*` CLI flags (`-DautoImplicit=false`,
/// `-DmaxHeartbeats=...`, `-DmaxRecDepth=...`, `-DElab.async=...`, `-DwarningAsError=...`, etc.)
/// on the fast path. Every `-D` option passed to Lean MUST therefore be canonicalized, sorted, and
/// length-prefixed into the snapshot key so two distinct option profiles never share a `.snap`.
///
/// TODO(stage2-pch): wire into `LeanEngine` local `pch_cache` once Worker PCH lifecycle lands.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn pch_cache_key(
    toolchain_version: &str,
    base_pack_bao_root: &str,
    canonical_header: &str,
    lean_d_options: &[&str],
) -> Hash {
    let mut sorted_opts: Vec<&str> = lean_d_options
        .iter()
        .copied()
        .filter(|opt| !opt.is_empty())
        .collect();
    sorted_opts.sort_unstable();
    sorted_opts.dedup();

    let mut hasher = blake3::Hasher::new();
    let feed = |h: &mut blake3::Hasher, part: &[u8]| {
        h.update(&(part.len() as u64).to_le_bytes());
        h.update(part);
    };
    feed(&mut hasher, b"pmev-local-pch-v2");
    feed(&mut hasher, toolchain_version.as_bytes());
    feed(&mut hasher, base_pack_bao_root.as_bytes());
    feed(&mut hasher, canonical_header.as_bytes());
    hasher.update(&(sorted_opts.len() as u64).to_le_bytes());
    for opt in sorted_opts {
        feed(&mut hasher, opt.as_bytes());
    }
    hasher.finalize()
}

/// Conservative O(N) classifier identifying tiny submissions (<=3 top-level declarations and
/// <=160 lines) that gain no intra-file parallelism from multi-threaded async elaboration.
///
/// TODO(stage2-pch): combine with PCH adaptive threading policy once local PCH cache lands.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn is_light_submission(source: &[u8]) -> bool {
    const MAX_LIGHT_LINES: usize = 160;
    const MAX_LIGHT_DECLS: usize = 3;
    let Ok(text) = std::str::from_utf8(source) else {
        return false;
    };
    let mut lines = 0usize;
    let mut decls = 0usize;
    for raw in text.lines() {
        lines += 1;
        if lines > MAX_LIGHT_LINES {
            return false;
        }
        let mut rest = raw.trim_start();
        loop {
            let stripped = [
                "private ",
                "protected ",
                "noncomputable ",
                "unsafe ",
                "partial ",
                "meta ",
                "scoped ",
                "local ",
            ]
            .iter()
            .find_map(|prefix| rest.strip_prefix(prefix));
            match stripped {
                Some(next) => rest = next.trim_start(),
                None => break,
            }
        }
        let is_decl = [
            "theorem",
            "lemma",
            "def",
            "abbrev",
            "inductive",
            "structure",
            "class",
            "instance",
            "example",
        ]
        .iter()
        .any(|kw| {
            rest.strip_prefix(kw)
                .is_some_and(|after| after.is_empty() || after.starts_with(char::is_whitespace))
        });
        if is_decl {
            decls += 1;
            if decls > MAX_LIGHT_DECLS {
                return false;
            }
        }
    }
    decls <= MAX_LIGHT_DECLS
}

fn hit_process_limit(report: &ExecReport) -> bool {
    if report.success()
        || report.scratch_exhausted
        || matches!(report.termination, Termination::Killed(_))
    {
        return false;
    }
    let stderr = String::from_utf8_lossy(&report.stderr.bytes);
    if stderr.contains("lean::memory_exception") || stderr.contains("std::bad_alloc") {
        return false;
    }
    if report.process_limit_hits > 0 {
        return true;
    }
    let lower = stderr.to_ascii_lowercase();
    [
        "resource temporarily unavailable",
        "pthread_create",
        "failed to spawn thread",
        "can't create thread",
        "cannot fork",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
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

impl JobEngine for LeanEngine {
    type Prepared = PreparedJob;

    fn capabilities(&self) -> BTreeSet<String> {
        if self.toolchains.is_empty() {
            return BTreeSet::new();
        }
        let formal = self.exporter.as_ref().map(|_| FORMAL_CAPABILITIES);
        formal
            .into_iter()
            .flatten()
            .chain([DRAFT_CAPABILITY])
            .map(Into::into)
            .collect()
    }

    fn toolchains(&self) -> BTreeSet<String> {
        self.toolchains.keys().cloned().collect()
    }

    fn p2p_status(&self) -> P2pStatus {
        self.p2p.status()
    }

    fn trust_root_version(&self) -> Option<u64> {
        self.trust_snapshot.as_ref().map(|snapshot| {
            snapshot
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .root()
                .version()
        })
    }

    fn sync_trust_root(
        &self,
        min_version: u64,
        announced_base_url: Option<&str>,
        cancel: &Arc<AtomicBool>,
    ) -> Result<u64, String> {
        let Some(ledger) = &self.trust else {
            return Err("no pack_trust_root configured".to_owned());
        };
        if let Some(current) = self.trust_root_version() {
            if current >= min_version {
                return Ok(current);
            }
        }
        let mut candidates: Vec<&str> = Vec::with_capacity(2);
        if let Some(configured) = self.trust_root_base_url.as_deref() {
            candidates.push(configured);
        }
        if let Some(announced) = announced_base_url {
            if !candidates.contains(&announced) {
                candidates.push(announced);
            }
        }
        if candidates.is_empty() {
            return Err("no trust_root_base_url configured or announced".to_owned());
        }
        let fetcher = self.fetcher.with_cancel(Arc::clone(cancel));
        let mut guard = ledger.lock().unwrap_or_else(PoisonError::into_inner);
        if guard.version() >= min_version {
            return Ok(guard.version());
        }
        let mut last_error: Option<String> = None;
        for base_url in candidates {
            let before = guard.version();
            let result = fetcher.rotate_ledger(base_url, min_version, &mut guard);
            if guard.version() > before {
                let updated = guard.store().clone();
                let new_version = updated.root().version();
                if let Some(snapshot) = &self.trust_snapshot {
                    *snapshot.lock().unwrap_or_else(PoisonError::into_inner) = updated.clone();
                }
                self.purge_stale_base_views(new_version);
                self.p2p.refresh_shared(updated);
            }
            match result {
                Ok(version) if version >= min_version => return Ok(version),
                Ok(version) => {
                    last_error = Some(format!(
                        "trust root reached v{version}, still below required v{min_version}"
                    ));
                }
                Err(error) => {
                    last_error = Some(error.to_string());
                }
            }
        }
        if guard.version() >= min_version {
            Ok(guard.version())
        } else {
            Err(last_error.unwrap_or_else(|| "trust root rotation failed".to_owned()))
        }
    }

    fn prewarm_pack(&self, pack: &PackRef, cancel: &Arc<AtomicBool>) -> PrewarmOutcome {
        // V1 私有依赖只随具体租约下发。没有租约时不缓存或消费短效授权。
        if is_presigned_pack(pack) {
            return PrewarmOutcome::Skipped;
        }
        if cancel.load(Ordering::SeqCst) {
            return PrewarmOutcome::Cancelled;
        }
        let Some(trust) = self.trust_store_snapshot() else {
            return PrewarmOutcome::Skipped;
        };
        let toolchains: Vec<String> = self.toolchains.keys().cloned().collect();
        if toolchains.is_empty() {
            return PrewarmOutcome::Skipped;
        }
        let base_fetcher = self.fetcher.with_cancel(Arc::clone(cancel));
        if toolchains
            .iter()
            .any(|tc| base_fetcher.is_whole_pack_cached(pack, tc, &trust, &self.store))
        {
            return PrewarmOutcome::AlreadyCached;
        }
        if cancel.load(Ordering::SeqCst) {
            return PrewarmOutcome::Cancelled;
        }
        for tc in &toolchains {
            match self.install_whole_pack_with_reclaim(&base_fetcher, pack, tc, &trust) {
                Ok(_) => {
                    if self.p2p.is_enabled() {
                        if let Some(latest) = self.trust_store_snapshot() {
                            self.p2p.refresh_shared(latest);
                        }
                    }
                    return PrewarmOutcome::Downloaded;
                }
                Err(FetchError::Cancelled) => return PrewarmOutcome::Cancelled,
                Err(FetchError::Store(StoreError::CapacityExceeded { .. })) => {
                    return PrewarmOutcome::CapacityExceeded;
                }
                Err(FetchError::Pack(PackError::Mismatch("toolchain"))) => continue,
                Err(FetchError::Pack(PackError::LimitExceeded("unpack workspace"))) => {
                    return PrewarmOutcome::TransientError;
                }
                Err(error) if error.kind() == FetchErrorKind::Network => {
                    return PrewarmOutcome::TransientError;
                }
                Err(error) if error.kind() == FetchErrorKind::StorageFull => {
                    return PrewarmOutcome::CapacityExceeded;
                }
                Err(_) => return PrewarmOutcome::Skipped,
            }
        }
        PrewarmOutcome::Skipped
    }

    fn prepare(
        &self,
        job: &ClaimAssignment,
        control: &JobControl,
    ) -> Result<PreparedJob, DeclineReason> {
        let spec = &job.execution_spec;
        let lease = &job.lease.lease_id;
        let Some(toolchain) = self.toolchains.get(&spec.toolchain) else {
            log!("{lease}: toolchain {} is not installed", spec.toolchain);
            return Err(DeclineReason::UnsupportedEnvironment);
        };
        // 只交回执要在本机复核凭证，尚未实现。
        if spec.delivery_mode == DeliveryMode::QuorumReceipt {
            log!("{lease}: quorum receipts are not supported");
            return Err(DeclineReason::UnsupportedEnvironment);
        }
        let invalid_source = || {
            log!("{lease}: a source in the assignment cannot be decoded");
            DeclineReason::UnsupportedEnvironment
        };
        let source = Self::decode_source(&job.target_payload.assembled_lean_source_zst_b64)
            .ok_or_else(invalid_source)?;
        let mut dag = if spec.capability == DAG_MODULE {
            if self.exporter.is_none() {
                return Err(DeclineReason::UnsupportedEnvironment);
            }
            Some(DagJob::new(job).ok_or_else(invalid_source)?)
        } else {
            None
        };
        let builds = job
            .dependency_plan
            .compile_from_source_modules
            .iter()
            .map(|module| SourceBuild::prepare(module, dag.as_mut()).ok_or_else(invalid_source))
            .collect::<Result<Vec<_>, _>>()?;
        if let Some(dag) = &mut dag {
            dag.check_target(&source).ok_or_else(invalid_source)?;
        }
        let (base_view, files) = self
            .fetch_overlay(&job.dependency_plan, &spec.toolchain, control)
            .map_err(|failure| {
                if let FetchFailure::Fetch(error) = &failure {
                    if error.is_presigned_access_denied() {
                        log!("{lease}: dependency grant refused, waiting for a fresh claim");
                    } else {
                        log!("{lease}: dependencies unavailable: {:?}", error.kind());
                    }
                } else {
                    log!("{lease}: dependencies unavailable: {failure}");
                }
                failure.reason()
            })?;
        if dag
            .as_ref()
            .is_some_and(|dag| !dag.imports_available(toolchain, base_view.as_deref()))
        {
            log!("{lease}: DAG import absent from the toolchain and signed base");
            return Err(DeclineReason::DependencyUnavailable);
        }
        if let Some(base) = &base_view {
            for module in builds
                .iter()
                .map(|build| &build.module)
                .chain(dag.iter().map(|job| &job.target))
            {
                let relative = module.replace('.', "/");
                for kind in FileKind::ALL {
                    let target = format!("{relative}{}", kind.extension()).to_ascii_lowercase();
                    if base.file_hashes.contains_key(&target) {
                        log!("{lease}: source module {module} conflicts with immutable base pack");
                        return Err(DeclineReason::UnsupportedEnvironment);
                    }
                }
            }
        }
        let workspace = self.assemble(lease, &files).map_err(|error| {
            log!("{lease}: cannot assemble the workspace: {error}");
            match error {
                SandboxError::Io { source, .. } if source.kind() == io::ErrorKind::StorageFull => {
                    DeclineReason::InsufficientDisk
                }
                _ => DeclineReason::DependencyUnavailable,
            }
        })?;
        Ok(PreparedJob {
            workspace,
            files,
            base_view,
            builds,
            dag,
            source,
        })
    }

    fn execute(
        &self,
        prepared: PreparedJob,
        job: &ClaimAssignment,
        control: &JobControl,
    ) -> Submission {
        let (Ok(submission) | Err(submission)) = self.execute_inner(prepared, job, control);
        submission
    }

    fn store(&self) -> Option<&LocalStore> {
        Some(&self.store)
    }
}

// ---------------------------------------------------------------- 辅助

#[derive(Debug, thiserror::Error)]
enum FetchFailure {
    #[error("no pack trust root is configured")]
    NoTrustRoot,
    #[error("the dependency plan contradicts itself")]
    Conflict,
    #[error(transparent)]
    Fetch(#[from] FetchError),
}

impl FetchFailure {
    fn reason(&self) -> DeclineReason {
        match self {
            Self::NoTrustRoot => DeclineReason::UnsupportedEnvironment,
            Self::Fetch(FetchError::Pack(PackError::LimitExceeded(_))) => {
                DeclineReason::InsufficientMemory
            }
            Self::Fetch(error) if error.kind() == FetchErrorKind::StorageFull => {
                DeclineReason::InsufficientDisk
            }
            _ => DeclineReason::DependencyUnavailable,
        }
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
mod tests;

#[cfg(test)]
mod source_build_tests {
    use super::*;

    fn pack(bytes: &[u8]) -> String {
        base64::engine::general_purpose::STANDARD.encode(zstd::bulk::compress(bytes, 1).unwrap())
    }

    #[test]
    fn source_builds_reopen_only_the_prechecked_input() {
        let source = vec![b' '; MAX_EDGE_SOURCE_BYTES];
        let encoded = pack(&source);
        let expected = blake3::hash(b"olean");
        let mut module = SourceModule {
            module: String::new(),
            source_zst_b64: encoded.clone(),
            expected_public_olean_blake3: expected.to_hex().to_string(),
        };
        // 64 MiB 解压内容。整个待编译队列只持有名称和两个摘要。
        let builds: Vec<_> = (0..8)
            .map(|i| {
                module.module = format!("Dep.M{i}");
                SourceBuild::prepare(&module, None).unwrap()
            })
            .collect();
        let changed = pack(b"def changed := 1");
        for (i, build) in builds.iter().enumerate() {
            let SourceBuild {
                module,
                encoded_hash,
                expected: hash,
            } = build;
            assert_eq!(module, &format!("Dep.M{i}"));
            assert_eq!(*encoded_hash, blake3::hash(encoded.as_bytes()));
            assert_eq!(*hash, expected);
            assert!(build.source(&changed).is_none());
            assert_eq!(build.source(&encoded).unwrap(), source);
        }
    }

    #[test]
    fn source_builds_reject_invalid_inputs_during_preparation() {
        let mut module = SourceModule {
            module: "Dep.A".into(),
            source_zst_b64: pack(b"def a := 1"),
            expected_public_olean_blake3: "invalid".into(),
        };
        assert!(SourceBuild::prepare(&module, None).is_none());
        module.expected_public_olean_blake3 = blake3::hash(b"olean").to_hex().to_string();
        let oversized = pack(&vec![b' '; MAX_EDGE_SOURCE_BYTES + 1]);
        for input in ["***".into(), "AAAA".into(), pack(&[0xff]), oversized] {
            module.source_zst_b64 = input;
            assert!(SourceBuild::prepare(&module, None).is_none());
        }
    }
}
