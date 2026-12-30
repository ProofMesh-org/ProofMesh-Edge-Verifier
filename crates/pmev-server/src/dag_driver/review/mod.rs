//! D39 closure review inputs, verdicts and kernel backends.

mod synthesis;
mod verify;

use super::files::write_atomic;
use super::{DagCompiler, LOG_TARGET};

use crate::metrics::Metrics;
use pmev_arbiter::kernel_pool::{
    KProof, KernelFailure, KernelFailureKind, KernelPool, StagedProof, Staging,
};
use pmev_arbiter::official_replay::{ReplayFailure, ReplayPool};
use pmev_contract::kproof_meta::MAX_KPROOF_BYTES;
use pmev_contract::pm_v1::{sanitize_detail, LeanPayload};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

const MAX_SAVED_SAMPLES: usize = 32;

pub(super) const CLOSURE_LIMIT_DETAIL: &str = "closure exceeds 256 MiB center review limit";

#[derive(Debug, Clone)]
pub struct UpstreamDefinition {
    pub module_name: String,
    pub deps: Vec<String>,
    pub imports: BTreeSet<String>,
    /// Center-compiled raw `.kproof` bytes (never synthesized/merged).
    pub raw_kproof_bytes: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct UpstreamProof {
    pub module_name: String,
    pub deps: Vec<String>,
    pub imports: BTreeSet<String>,
    pub theorems: Vec<String>,
    /// Verified raw `.kproof` exported by the edge worker (never merged/locked).
    pub raw_kproof_bytes: Vec<u8>,
    /// Center-compiled seal `.kproof` exported by [`DagCompiler::compile_seal`].
    pub seal_kproof_bytes: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct ClosureReviewRequest {
    pub environment_id: String,
    pub parent_request_id: String,
    pub module_name: String,
    /// Authoritative module payload reconstructed by the center from `Plan` + stored source.
    pub module_payload: LeanPayload,
    pub worker_id: String,
    /// Path to the edge-submitted raw `.kproof` in `certificate_dir(state_dir)`.
    pub submitted_kproof_path: PathBuf,
    pub submitted_kproof_sha256: String,
    /// Direct dependencies of `module_name` within the DAG manifest.
    pub direct_deps: Vec<String>,
    /// External base library imports of `module_name` from the DAG manifest.
    pub external_imports: BTreeSet<String>,
    /// Transitive upstream `definitions` modules in topological order.
    pub upstream_definitions: Vec<UpstreamDefinition>,
    /// Transitive upstream verified `proof` modules in topological order.
    pub upstream_proofs: Vec<UpstreamProof>,
    /// Read-only `.olean` directories of all transitive upstream modules (for compiling the
    /// frozen statement at the center).
    pub upstream_olean_dirs: Vec<PathBuf>,
    /// Expected theorem signature digests of all transitive upstream proof modules
    /// (`Progress::assumptions`).
    pub expected_upstream_theorems: BTreeMap<String, String>,
}

/// Verdict of a D39 full-closure review.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClosureVerdict {
    Passed {
        closure_sha256: String,
        theorem_type_digests: BTreeMap<String, String>,
        raw_module_kproof_sha256: String,
    },
    /// Center text guard deterministically rejected the authoritative module source
    /// (independent of any worker `.kproof`; requires no second member).
    SourceGuardRejected {
        detail: String,
    },
    /// Both kernels refused the submitted closure with matching rejection kind.
    /// Untrusted edge submissions require confirmation by a second distinct member or center
    /// (decisions D33 / D41).
    Rejected {
        detail: String,
    },
    /// Submitted `.kproof` failed integrity, closure synthesis, or statement-lock checks
    /// (bars the submitting member via `reject_evidence` and retries another member).
    InvalidCertificate {
        detail: String,
    },
    ResourceLimit {
        detail: String,
    },
    Inconclusive {
        detail: String,
    },
    /// Server is shutting down; leave lease pending without consuming attempts.
    Shutdown,
}

/// D39 full-closure verifier for DAG proof modules.
pub trait DagClosureReviewer: Send + Sync {
    fn review_closure(&self, req: ClosureReviewRequest) -> ClosureVerdict;
}

/// Configuration for [`ArbiterDagClosureReviewer`].
#[derive(Debug, Clone)]
pub struct ArbiterDagClosureReviewerConfig {
    pub environment_id: String,
    /// Directory where kernel disagreement `.kproof` samples are persisted atomically.
    pub samples_dir: PathBuf,
    /// Maximum allowed closure `.kproof` size in bytes (always capped at [`MAX_KPROOF_BYTES`]).
    pub max_closure_bytes: u64,
}

impl ArbiterDagClosureReviewerConfig {
    pub fn new(environment_id: impl Into<String>, samples_dir: PathBuf) -> Self {
        Self {
            environment_id: environment_id.into(),
            samples_dir,
            max_closure_bytes: MAX_KPROOF_BYTES,
        }
    }

    fn effective_limit(&self) -> u64 {
        self.max_closure_bytes.clamp(1, MAX_KPROOF_BYTES)
    }
}

/// Internal normalized acceptance returned by [`ClosureKernels::check`].
/// Private to this module so external code can only construct verdicts via real
/// [`KernelPool`] + [`ReplayPool`] instances.
pub(super) struct SieveVerdict {
    pub(super) sha256: String,
    pub(super) roots: Vec<String>,
    pub(super) used_axioms: Vec<String>,
}

/// Internal normalized acceptance returned by [`ClosureKernels::replay`].
pub(super) struct OfficialVerdict {
    pub(super) sha256: String,
    pub(super) roots: Vec<String>,
}

/// Kernel execution boundary, abstracting over optional secondary `KernelPool` + mandatory
/// official `ReplayPool` so unit tests can exercise real synthesis + real statement locking
/// with controllable kernels (D39, D46).
pub(super) trait ClosureKernels: Send + Sync {
    /// Optional independent secondary kernel (e.g., `sieve`). `None` means official-only mode (D46).
    fn check(
        &self,
        proof: &StagedProof,
        roots: &[String],
        imports: &[String],
    ) -> Option<Result<SieveVerdict, KernelFailure>>;

    fn replay(
        &self,
        proof: &StagedProof,
        roots: &[String],
        imports: &[String],
    ) -> Result<OfficialVerdict, ReplayFailure>;
}

struct PoolClosureKernels {
    secondary: Option<Arc<KernelPool>>,
    official: Arc<ReplayPool>,
}

impl ClosureKernels for PoolClosureKernels {
    fn check(
        &self,
        proof: &StagedProof,
        roots: &[String],
        imports: &[String],
    ) -> Option<Result<SieveVerdict, KernelFailure>> {
        let secondary = self.secondary.as_ref()?;
        let res = match secondary.check(proof, roots) {
            Err(failure)
                if failure.kind == KernelFailureKind::MissingDependency
                    && secondary.needs_oneshot(imports) =>
            {
                secondary.check_oneshot(proof, roots, imports)
            }
            other => other,
        };
        Some(res.map(|accepted| SieveVerdict {
            sha256: accepted.sha256().to_owned(),
            roots: accepted.roots().to_vec(),
            used_axioms: accepted.used_axioms().to_vec(),
        }))
    }

    fn replay(
        &self,
        proof: &StagedProof,
        roots: &[String],
        imports: &[String],
    ) -> Result<OfficialVerdict, ReplayFailure> {
        let accepted = match self.official.replay(proof, roots) {
            Err(ReplayFailure::Refused(failure))
                if failure.kind == KernelFailureKind::MissingDependency
                    && self.official.needs_oneshot(imports) =>
            {
                self.official.replay_oneshot(proof, roots, imports)?
            }
            other => other?,
        };
        Ok(OfficialVerdict {
            sha256: accepted.sha256().to_owned(),
            roots: accepted.roots().to_vec(),
        })
    }
}

/// Production D39 closure reviewer wired to `dag_closure::{assemble, merge}`,
/// `statement_lock::Frozen::from_kproofs`, `sieve` (`KernelPool`), and official `kproof-replay`
/// (`ReplayPool`).
pub struct ArbiterDagClosureReviewer {
    config: ArbiterDagClosureReviewerConfig,
    compiler: Arc<dyn DagCompiler>,
    kernels: Box<dyn ClosureKernels>,
    staging: Arc<Staging>,
    metrics: Arc<Metrics>,
    saving: Mutex<()>,
}

impl ArbiterDagClosureReviewer {
    pub fn new(
        config: ArbiterDagClosureReviewerConfig,
        compiler: Arc<dyn DagCompiler>,
        sieve: Arc<KernelPool>,
        official: Arc<ReplayPool>,
        staging: Arc<Staging>,
        metrics: Arc<Metrics>,
    ) -> Self {
        Self::with_optional_secondary(config, compiler, Some(sieve), official, staging, metrics)
    }

    /// Official-only D39 closure reviewer (decision D46): runs full-closure synthesis,
    /// `Frozen::from_kproofs` statement lock, and official Lean 4.36.0 `kproof-replay`.
    pub fn new_official_only(
        config: ArbiterDagClosureReviewerConfig,
        compiler: Arc<dyn DagCompiler>,
        official: Arc<ReplayPool>,
        staging: Arc<Staging>,
        metrics: Arc<Metrics>,
    ) -> Self {
        Self::with_optional_secondary(config, compiler, None, official, staging, metrics)
    }

    pub fn with_optional_secondary(
        config: ArbiterDagClosureReviewerConfig,
        compiler: Arc<dyn DagCompiler>,
        secondary: Option<Arc<KernelPool>>,
        official: Arc<ReplayPool>,
        staging: Arc<Staging>,
        metrics: Arc<Metrics>,
    ) -> Self {
        Self::with_kernels(
            config,
            compiler,
            Box::new(PoolClosureKernels {
                secondary,
                official,
            }),
            staging,
            metrics,
        )
    }

    pub(super) fn with_kernels(
        config: ArbiterDagClosureReviewerConfig,
        compiler: Arc<dyn DagCompiler>,
        kernels: Box<dyn ClosureKernels>,
        staging: Arc<Staging>,
        metrics: Arc<Metrics>,
    ) -> Self {
        Self {
            config,
            compiler,
            kernels,
            staging,
            metrics,
            saving: Mutex::new(()),
        }
    }

    fn save_disagreement_sample(
        &self,
        proof: &KProof,
        req: &ClosureReviewRequest,
        sieve: &str,
        official: &str,
    ) -> Result<PathBuf, String> {
        let _guard = self.saving.lock().unwrap_or_else(PoisonError::into_inner);
        fs::create_dir_all(&self.config.samples_dir).map_err(|err| err.to_string())?;
        let path = self
            .config
            .samples_dir
            .join(format!("{}.kproof", proof.sha256()));
        if fs::symlink_metadata(&path).is_ok() {
            return Ok(path);
        }
        let kept = fs::read_dir(&self.config.samples_dir)
            .map_err(|err| err.to_string())?
            .filter_map(Result::ok)
            .filter(|entry| Path::new(&entry.file_name()).extension() == Some("kproof".as_ref()))
            .count();
        if kept >= MAX_SAVED_SAMPLES {
            return Err("the disagreement sample directory is full".into());
        }
        let note = json!({
            "parent_request_id": req.parent_request_id,
            "module_name": req.module_name,
            "worker_id": req.worker_id,
            "sieve": sieve,
            "official": official,
        });
        write_atomic(&path.with_extension("json"), note.to_string().as_bytes())
            .map_err(|err| err.to_string())?;
        write_atomic(&path, proof.bytes()).map_err(|err| err.to_string())?;
        Ok(path)
    }

    fn record_disagreement(
        &self,
        proof: &KProof,
        req: &ClosureReviewRequest,
        sieve: &str,
        official: &str,
    ) -> ClosureVerdict {
        self.metrics.kernel_disagreements.add(1);
        let sample = match self.save_disagreement_sample(proof, req, sieve, official) {
            Ok(path) => path.display().to_string(),
            Err(why) => format!("not kept: {why}"),
        };
        tracing::error!(
            target: LOG_TARGET,
            parent_request_id = %req.parent_request_id,
            module = %req.module_name,
            kproof_sha256 = %proof.sha256(),
            sieve,
            official,
            %sample,
            "DAG closure kernels disagree; one of them is wrong"
        );
        ClosureVerdict::Inconclusive {
            detail: sanitize_detail(&format!(
                "the kernels disagree on DAG closure; sieve: {sieve}; official: {official}"
            ))
            .unwrap_or_else(|| "the kernels disagree on DAG closure".into()),
        }
    }
}
