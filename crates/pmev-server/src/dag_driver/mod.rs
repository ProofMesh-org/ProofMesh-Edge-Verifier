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
mod config;
mod dispatch;
mod drive;
mod errors;
mod files;
mod jobs;
mod kproof;
mod recovery;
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
pub use config::{
    DagDriverConfig, DEFAULT_CANONICAL_WORKER_ID, DEFAULT_DAG_DEADLINE_MS,
    DEFAULT_MAX_OPEN_DAGS_PER_PASS, DEFAULT_POLL_INTERVAL,
};
pub use errors::{CompileError, DagDriverError};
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
use pmev_arbiter::receipt_signer::ReceiptSigner;
use pmev_contract::edge_v2::SourceModule;
use pmev_contract::tier::MemoryTier;
use pmev_scheduler::dag_l2::{Module, Plan, Role};
use pmev_store::Store;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tokio::sync::Notify;

// Keep the original tracing target across the driver submodules.
const LOG_TARGET: &str = module_path!();

const MAX_META_BYTES: u64 = 4 * 1024 * 1024;

const MAX_REJECTIONS: usize = 1_024;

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
