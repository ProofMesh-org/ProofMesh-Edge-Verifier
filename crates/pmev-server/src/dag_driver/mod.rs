//! DAG-L2 center compiler, D39 full-closure reviewer, and crash-safe auto-driver.
//!
//! Closes items 1, 2, 4, and 7 of `docs/DAG_L2.md` in accordance with decisions D28, D29,
//! D30, and D39:
//!
//! - [`SandboxDagCompiler`] compiles `definitions` modules, `axiom`-only proof seals, and
//!   frozen statements inside the center sandbox with read-only upstream `.olean` paths in
//!   `LEAN_PATH`, exporting raw `.kproof` bytes via `kproof-export` and verifying that every
//!   seal's exported type digests match the verified proof theorems.
//! - [`ArbiterDagClosureReviewer`] enforces D39: synthesizes an axiom-free full closure via
//!   `pmev_arbiter::dag_closure::{assemble, merge}`, enforces the 256 MiB center review
//!   ceiling (`MAX_KPROOF_BYTES`), builds the statement lock strictly from center-compiled
//!   raw definition `.kproof` files (`Frozen::from_kproofs`, never from the synthesized
//!   closure), and requires both `sieve` and official `kproof-replay` to accept the exact
//!   locked bytes with an empty `assumed` set and only standard kernel axioms.
//! - [`DagDriver`] drives open `lean4:dag-l2` jobs from persisted `Progress` and atomic
//!   on-disk artifacts (`<state_dir>/dag/<lane>/<request_sha256>-<generation>/`), preserving crash-safe
//!   write ordering (`artifacts -> seal -> save_dag -> conclude_dag_module`), enforcing D29
//!   overall deadlines from the first started module, and signing receipts exclusively for
//!   `lean4:dag-l2` (never for internal `lean4:dag-module` jobs).

mod artifacts;
mod compiler;
mod dispatch;
mod drive;
mod files;
mod jobs;
mod kproof;
mod retention;
mod review;
mod settlement;
mod submission;

#[cfg(test)]
mod tests;

pub use compiler::{
    CompiledModule, CompiledSeal, DagCompiler, DefinitionCompileRequest, SandboxDagCompiler,
    SealCompileRequest, StatementCompileRequest,
};
pub use kproof::{
    extract_theorem_digests, generate_seal_source, module_relative_base, signature_constant_name,
    verify_seal_kproof,
};
pub use review::{
    ArbiterDagClosureReviewer, ArbiterDagClosureReviewerConfig, ClosureReviewRequest,
    ClosureVerdict, DagClosureReviewer, UpstreamDefinition, UpstreamProof,
};

use files::{ensure_dir_no_symlink, safe_segment};

use crate::metrics::Metrics;
use crate::now_ms;
use pmev_arbiter::receipt_signer::{ReceiptSigner, SignerError};
use pmev_contract::edge_v2::SourceModule;
use pmev_contract::pm_v1::{is_valid_identifier, is_valid_worker_id};
use pmev_contract::tier::MemoryTier;
use pmev_scheduler::dag_l2::{Module, Plan, Progress, Role, DAG_CAPABILITY};
use pmev_store::{Store, StoreError};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
use std::io;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::Notify;

// Keep the original tracing target across the driver submodules.
const LOG_TARGET: &str = module_path!();

/// Default overall DAG deadline from the first started module (24 hours, per D29).
pub const DEFAULT_DAG_DEADLINE_MS: u64 = 24 * 60 * 60 * 1000;
/// Maximum open DAGs inspected per pass by default.
pub const DEFAULT_MAX_OPEN_DAGS_PER_PASS: u32 = 64;
/// Default poll interval used by [`DagDriver::run`].
pub const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(2);
/// Default canonical worker identity used when settling `lean4:dag-l2` receipts.
pub const DEFAULT_CANONICAL_WORKER_ID: &str = "dag-center";

const MAX_META_BYTES: u64 = 4 * 1024 * 1024;

const MAX_REJECTIONS: usize = 1_024;

/// Strictly partitioned center compilation errors (`docs/DAG_L2.md` §1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompileError {
    /// Lean deterministically rejected the source (clean exit 1 with elaboration errors).
    SourceRejected(String),
    /// Sandbox or Lean hit memory, output-size, scratch, heartbeat, recursion, or time limit.
    ResourceLimit(String),
    /// No deterministic answer was obtained (missing install, sandbox error, import failure,
    /// exporter failure, seal digest mismatch, or crash).
    Inconclusive(String),
    /// The server is shutting down; callers must stop cleanly without mutating durable state.
    Shutdown,
}

impl fmt::Display for CompileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SourceRejected(detail) => write!(f, "source rejected: {detail}"),
            Self::ResourceLimit(detail) => write!(f, "resource limit: {detail}"),
            Self::Inconclusive(detail) => write!(f, "inconclusive compilation: {detail}"),
            Self::Shutdown => write!(f, "server is shutting down"),
        }
    }
}

impl std::error::Error for CompileError {}

#[derive(Debug)]
pub enum DagDriverError {
    Config(&'static str),
    Store(StoreError),
    Signer(SignerError),
    Io(String, io::Error),
    CorruptArtifact(String),
}

impl fmt::Display for DagDriverError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(why) => write!(f, "invalid DAG driver configuration: {why}"),
            Self::Store(err) => write!(f, "DAG store error: {err}"),
            Self::Signer(err) => write!(f, "DAG receipt signer error: {err}"),
            Self::Io(context, err) => write!(f, "{context}: {err}"),
            Self::CorruptArtifact(why) => write!(f, "corrupt DAG artifact: {why}"),
        }
    }
}

impl std::error::Error for DagDriverError {}

impl From<StoreError> for DagDriverError {
    fn from(err: StoreError) -> Self {
        Self::Store(err)
    }
}

impl From<SignerError> for DagDriverError {
    fn from(err: SignerError) -> Self {
        Self::Signer(err)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ModuleArtifactMeta {
    module_name: String,
    role: Role,
    artifact_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    public_olean_blake3: Option<String>,
    raw_kproof_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    seal_kproof_sha256: Option<String>,
    #[serde(default)]
    olean_rel_paths: Vec<String>,
    #[serde(default)]
    olean_digests: BTreeMap<String, String>,
}

/// Persisted dependency payload for edge workers claiming a `lean4:dag-module` job
/// (`docs/DAG_L2.md` §3). Ready for `edge_api/assign.rs` integration without protocol changes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DispatchBundle {
    pub parent_request_id: String,
    pub module_name: String,
    /// Ordered topologically so every module only imports earlier entries.
    pub source_modules: Vec<SourceModule>,
}

#[derive(Debug, Clone)]
pub struct DagDriverConfig {
    /// Toolchain and immutable base roots configured for edge execution.
    pub dispatch_scope: Option<String>,
    pub lane_id: String,
    pub environment_id: String,
    pub canonical_worker_id: String,
    /// Overall deadline from the first started module (default 24h per D29).
    pub deadline_ms: u64,
    pub max_open_dags_per_pass: u32,
    pub poll_interval: Duration,
    /// Lowercase IDs of members running center-owned workers (decisions D33 / D41).
    /// Dual-kernel rejections / resource limits on certificates from these members settle
    /// directly without waiting for a second member.
    pub central_members: BTreeSet<String>,
}

impl DagDriverConfig {
    pub fn new(lane_id: impl Into<String>, environment_id: impl Into<String>) -> Self {
        Self {
            lane_id: lane_id.into(),
            dispatch_scope: None,
            environment_id: environment_id.into(),
            canonical_worker_id: DEFAULT_CANONICAL_WORKER_ID.into(),
            deadline_ms: DEFAULT_DAG_DEADLINE_MS,
            max_open_dags_per_pass: DEFAULT_MAX_OPEN_DAGS_PER_PASS,
            poll_interval: DEFAULT_POLL_INTERVAL,
            central_members: BTreeSet::new(),
        }
    }

    fn validate(&self) -> Result<(), DagDriverError> {
        if !is_valid_identifier(&self.lane_id) {
            return Err(DagDriverError::Config("invalid lane_id"));
        }
        if !is_valid_identifier(&self.environment_id) {
            return Err(DagDriverError::Config("invalid environment_id"));
        }
        if !is_valid_worker_id(&self.canonical_worker_id) {
            return Err(DagDriverError::Config("invalid canonical_worker_id"));
        }
        if self.deadline_ms == 0 || self.max_open_dags_per_pass == 0 {
            return Err(DagDriverError::Config(
                "deadline_ms and max_open_dags_per_pass must be >= 1",
            ));
        }
        Ok(())
    }
}

/// Bounded in-memory confirmation tracker for untrusted edge submissions on `lean4:dag-module`
/// jobs (mirrors `CentralReview::rejections` per decisions D33 / D40 / D41).
#[derive(Default)]
struct ConfirmationState {
    /// By `mod_req_id`: first non-central member (lowercase) whose `.kproof` both kernels
    /// refused with matching rejection kind.
    rejections: HashMap<String, String>,
    /// By `mod_req_id`: first non-central member (lowercase) whose `.kproof` hit
    /// `ResourceLimit` (>256 MiB / kernel OOM), preventing single-worker DoS.
    resource_limits: HashMap<String, String>,
    /// By `mod_req_id`: first non-central member (lowercase) whose `.kproof` failed
    /// integrity / synthesis / statement-lock validation (`InvalidCertificate`).
    invalid_certificates: HashMap<String, String>,
}

impl ConfirmationState {
    fn clear(&mut self, mod_req_id: &str) {
        self.rejections.remove(mod_req_id);
        self.resource_limits.remove(mod_req_id);
        self.invalid_certificates.remove(mod_req_id);
    }

    fn record_bounded(map: &mut HashMap<String, String>, mod_req_id: &str, member_lower: String) {
        if map.len() >= MAX_REJECTIONS && !map.contains_key(mod_req_id) {
            if let Some(old) = map.keys().next().cloned() {
                map.remove(&old);
            }
        }
        map.insert(mod_req_id.to_owned(), member_lower);
    }
}

type CenterCanRunFn = Arc<dyn Fn(&str, MemoryTier) -> bool + Send + Sync>;

pub struct DagDriver {
    config: DagDriverConfig,
    store: Store,
    signer: ReceiptSigner,
    state_dir: PathBuf,
    compiler: Arc<dyn DagCompiler>,
    reviewer: Arc<dyn DagClosureReviewer>,
    metrics: Arc<Metrics>,
    wake: Arc<Notify>,
    clock: Arc<dyn Fn() -> u64 + Send + Sync>,
    center_can_run: Option<CenterCanRunFn>,
    open_cursor: Mutex<Option<String>>,
    confirmations: Mutex<ConfirmationState>,
}

impl DagDriver {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        config: DagDriverConfig,
        store: Store,
        signer: ReceiptSigner,
        state_dir: PathBuf,
        compiler: Arc<dyn DagCompiler>,
        reviewer: Arc<dyn DagClosureReviewer>,
        metrics: Arc<Metrics>,
        wake: Arc<Notify>,
    ) -> Result<Self, DagDriverError> {
        config.validate()?;
        store.prepare_dag_storage()?;
        let base = state_dir.join("dag").join(safe_segment(&config.lane_id));
        ensure_dir_no_symlink(&state_dir.join("dag"))?;
        ensure_dir_no_symlink(&base)?;
        let mut config = config;
        config.central_members = config
            .central_members
            .into_iter()
            .map(|m| m.to_ascii_lowercase())
            .collect();
        Ok(Self {
            config,
            store,
            signer,
            state_dir,
            compiler,
            reviewer,
            metrics,
            wake,
            clock: Arc::new(now_ms),
            center_can_run: None,
            open_cursor: Mutex::new(None),
            confirmations: Mutex::default(),
        })
    }

    /// Overrides the wall clock (useful in deterministic deadline and recovery tests).
    pub fn with_clock(mut self, clock: Arc<dyn Fn() -> u64 + Send + Sync>) -> Self {
        self.clock = clock;
        self
    }

    /// Registers a callback answering whether a center machine can currently run jobs for
    /// `(environment_id, min_memory_tier)` (decision D41). When `true`, two independent
    /// untrusted member rejections route the module to `center_only` instead of immediately
    /// failing the DAG.
    pub fn with_center_can_run(mut self, can_run: CenterCanRunFn) -> Self {
        self.center_can_run = Some(can_run);
        self
    }

    pub fn lane_id(&self) -> &str {
        &self.config.lane_id
    }

    pub fn environment_id(&self) -> &str {
        &self.config.environment_id
    }

    /// Check every unfinished order before serving claims. In particular an environment
    /// change on restart must not leave earlier orders silently skipped by `drive_one`.
    pub fn check_recovery(&self) -> Result<(), DagDriverError> {
        self.clean_retired_dags()?;
        self.clean_legacy_orphans()?;
        Self::recover_lane(&self.store, self.lane_id(), Some(self))
    }

    /// The member certificate quota is shared by all lanes. Repair submissions
    /// even if their original listener is no longer configured. The active
    /// driver performs the same scan with additional scope and source checks.
    pub(crate) fn recover_disabled_lanes(
        store: &Store,
        active: Option<&str>,
    ) -> Result<(), DagDriverError> {
        for lane in store.submitted_dag_lanes()? {
            if Some(lane.as_str()) == active {
                continue;
            }
            match Self::recover_lane(store, &lane, None) {
                // A disabled lane can contain an older manifest we cannot
                // interpret. Without a complete scan no lease is safe to revoke.
                Err(DagDriverError::Config(_) | DagDriverError::Store(StoreError::Corrupt(_))) => {
                    tracing::warn!(target: LOG_TARGET, %lane, "cannot identify all live DAG orders; preserving submissions");
                }
                result => result?,
            }
        }
        Ok(())
    }

    fn recover_lane(
        store: &Store,
        lane: &str,
        driver: Option<&Self>,
    ) -> Result<(), DagDriverError> {
        // Retire nothing until every page has been checked. A disabled lane
        // needs no toolchain, signer, or matching environment to protect work.
        let mut stranded = store.submitted_dag_modules(lane)?;
        let limit = driver.map_or(DEFAULT_MAX_OPEN_DAGS_PER_PASS, |d| {
            d.config.max_open_dags_per_pass
        });
        let mut cursor = None;
        loop {
            let page = store.open_dags_after(lane, cursor.as_deref(), limit)?;
            for request_id in &page {
                let dag = store
                    .dag(lane, request_id)?
                    .ok_or(DagDriverError::Config("cannot reload unfinished DAG"))?;
                let plan = Plan::parse(&dag.payload.source)
                    .map_err(|_| DagDriverError::Config("invalid pending DAG manifest"))?;
                let progress = Progress::from_json(&plan, &dag.progress)
                    .map_err(|_| DagDriverError::Config("invalid pending DAG progress"))?;
                if let Some(driver) = driver {
                    driver.validate_pending(&dag, &plan)?;
                }
                if !stranded.is_empty() && progress.outcome(&plan).is_none() {
                    for id in Self::running_proof_ids(&dag.payload, &plan, &progress) {
                        // Pre-upgrade disabled lanes may have no binding tables.
                        // For an active driver, also fence by generation.
                        if driver.is_none() || store.owns_dag_module(lane, request_id, &id)? {
                            stranded.remove(&id);
                        }
                    }
                }
            }
            if page.len() < limit as usize {
                break;
            }
            cursor = page.into_iter().last();
        }
        for module in stranded {
            store.conclude_dag_module(lane, &module, driver.map_or_else(now_ms, Self::now))?;
        }
        Ok(())
    }

    fn validate_pending(
        &self,
        dag: &pmev_store::DagRecord,
        plan: &Plan,
    ) -> Result<(), DagDriverError> {
        let request = &dag.payload.request;
        if request.capability != DAG_CAPABILITY || request.environment_id != self.environment_id() {
            return Err(DagDriverError::Config(
                "unfinished DAG has a different scope",
            ));
        }
        self.check_order_scope(&dag.payload, dag.revision, false)?;
        // Reapply current admission rules to orders persisted by earlier binaries.
        let mut sources = BTreeMap::new();
        for module in plan.modules() {
            let digest = &module.source_sha256;
            if let std::collections::btree_map::Entry::Vacant(entry) = sources.entry(digest.clone())
            {
                let raw = self
                    .store
                    .dag_source(self.lane_id(), &request.request_id, digest)?;
                entry.insert(raw);
            }
        }
        plan.check_sources(&sources)
            .map_err(|_| DagDriverError::Config("invalid pending DAG sources"))?;
        crate::dag_api::mode_m::check(plan, &sources)
            .map_err(|_| DagDriverError::Config("pending DAG violates current module policy"))
    }

    fn now(&self) -> u64 {
        (self.clock)()
    }
}

/// Returns all transitive upstream modules of `module_name` in deterministic topological order.
fn transitive_upstream_modules<'a>(plan: &'a Plan, module_name: &str) -> Vec<&'a Module> {
    let Some(start) = plan.module(module_name) else {
        return Vec::new();
    };
    let mut needed: HashSet<&str> = HashSet::new();
    let mut stack: Vec<&str> = start.deps.iter().map(String::as_str).collect();
    while let Some(name) = stack.pop() {
        if needed.insert(name) {
            if let Some(m) = plan.module(name) {
                stack.extend(m.deps.iter().map(String::as_str));
            }
        }
    }
    plan.modules()
        .filter(|m| needed.contains(m.module_name.as_str()))
        .collect()
}
