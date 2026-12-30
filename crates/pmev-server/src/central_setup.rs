//! Loads and checks the programs of the central review: the trusted compiler, official
//! Lean 4.36.0 `kproof-replay`, and optional secondary independent kernel (`sieve`, per
//! decision D46). Without the trusted compiler and official replay, nothing can be signed
//! as passed.

mod config;
mod prepare;
mod runtime;

#[cfg(test)]
mod tests;

pub use config::read_config;
pub use runtime::run;
pub(crate) use runtime::{prepare_dag, run_with_stop};

use crate::canary_checker::CenterCanaryChecker;
use crate::central_review::{CentralKernels, CentralReview};
use crate::dag_driver::{ArbiterDagClosureReviewer, SandboxDagCompiler};
use crate::edge_api::{CanaryDesk, EdgeConfig, PackIndex};
use crate::metrics::Metrics;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::num::NonZeroU32;
use std::path::PathBuf;
use std::sync::Arc;

const LOG_TARGET: &str = module_path!();

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Program {
    pub program: PathBuf,
    pub sha256: String,
}

/// A signed `.ltoc` file and the pack it must describe.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestFile {
    pub file: PathBuf,
    pub pack_id: String,
    pub bao_root: String,
    pub size: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LibraryDir {
    pub dir: PathBuf,
    pub manifests: Vec<ManifestFile>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Resources {
    /// Review threads running at the same time (and default for `replay_workers`).
    pub workers: usize,
    /// Resident `sieve` processes. Defaults to `1` when omitted: `sieve` holds ~99% unshareable
    /// private heap (`USS`) yet runs 3x-5x faster than `kproof-replay`, so 1 process saturates
    /// multi-thread review without duplicating ~3.5 GiB of private RAM per extra worker.
    pub sieve_workers: Option<usize>,
    /// Resident official `kproof-replay` processes. Defaults to `workers` when omitted:
    /// `kproof-replay` shares >90% of `.olean*` mmap pages across processes, so a 2nd process
    /// costs only ~7%-8% marginal physical RAM and hides `proofs_per_process` rotation latency.
    pub replay_workers: Option<usize>,
    /// Concurrent `CenterCompiler` + `CenterCanaryChecker` (`lean`) statement-compilation slots.
    /// Defaults to `(workers / 4).clamp(1, 8)` when omitted: stays `1` on small `1..=7`-worker
    /// hosts (preventing cold Mathlib `lean` overlap) while scaling to `4` on 16-worker hosts and
    /// capping at `8` on 32..=64-worker servers (saving ~25.6 GiB vs 1:1 coupling at 48 workers).
    pub compiler_parallel: Option<usize>,
    pub kernel_threads: u32,
    /// Per kernel process. Lean with Mathlib alone needs about 8 GB.
    pub kernel_memory_mb: u64,
    /// Optional soft post-job RSS ceiling per kernel process (MiB). When strictly above the
    /// worker's freshly-warmed baseline, exceeding it after a 300 ms allocator-purge grace
    /// window cleanly replaces the worker without error or backoff.
    pub kernel_recycle_memory_mb: Option<u64>,
    /// Soft post-job RSS growth ceiling above each worker's freshly-warmed baseline (MiB).
    /// Defaults to `2048` MiB (clamped to `kernel_memory_mb`) when omitted, preventing a single
    /// heavy Formal proof from leaving `sieve` or `kproof-replay` bloated for hours; set `0` to
    /// disable growth-based soft recycling.
    pub kernel_recycle_growth_mb: Option<u64>,
    pub compiler_memory_mb: u64,
    pub startup_secs: u64,
    pub check_secs: u64,
    pub proofs_per_process: NonZeroU32,
}

impl Resources {
    pub fn effective_sieve_workers(&self) -> usize {
        self.sieve_workers.unwrap_or(1)
    }

    pub fn effective_replay_workers(&self) -> usize {
        self.replay_workers.unwrap_or(self.workers)
    }

    pub fn effective_compiler_parallel(&self) -> usize {
        self.compiler_parallel
            .unwrap_or_else(|| (self.workers / 4).clamp(1, 8))
    }

    pub fn effective_recycle_memory_bytes(&self) -> Option<u64> {
        self.kernel_recycle_memory_mb.map(|mb| mb << 20)
    }

    pub fn effective_recycle_growth_bytes(&self) -> Option<u64> {
        match self.kernel_recycle_growth_mb {
            Some(0) => None,
            Some(mb) => Some(mb.min(self.kernel_memory_mb) << 20),
            None => Some(2_048u64.min(self.kernel_memory_mb) << 20),
        }
    }
}

impl Default for Resources {
    fn default() -> Self {
        Self {
            workers: 1,
            sieve_workers: None,
            replay_workers: None,
            compiler_parallel: None,
            kernel_threads: 4,
            kernel_memory_mb: 16_384,
            kernel_recycle_memory_mb: None,
            kernel_recycle_growth_mb: None,
            compiler_memory_mb: 4_096,
            startup_secs: 900,
            check_secs: 900,
            proofs_per_process: NonZeroU32::new(100).unwrap_or(NonZeroU32::MIN),
        }
    }
}

/// What the center uses to judge the jobs of one environment.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CentralEnvironment {
    /// The Lean installation, with `bin` and `lib`.
    pub lean: PathBuf,
    /// SHA-256 of every program and shared library below `lean`.
    pub native: BTreeMap<String, String>,
    /// Alone in its directory.
    pub exporter: Program,
    /// In search order; `lib/lean` of the installation has to be one of them.
    pub library: Vec<LibraryDir>,
    /// Optional independent secondary kernel (e.g., `sieve`). Omit for official-only mode (D46).
    #[serde(default)]
    pub sieve: Option<Program>,
    /// Official Lean 4.36.0 `kproof-replay` binary (always required).
    pub replay: Program,
    /// Modules the kernels keep loaded, for example `Mathlib`.
    pub preload: Vec<String>,
    #[serde(default)]
    pub resources: Resources,
}

/// By environment id of the Host.
pub type CentralConfig = BTreeMap<String, CentralEnvironment>;

pub(crate) struct DagReview {
    pub compiler: Arc<SandboxDagCompiler>,
    pub reviewer: Arc<ArbiterDagClosureReviewer>,
}

struct PreparedEnvironment {
    kernels: CentralKernels,
    canary: CenterCanaryChecker,
    dag: Option<DagReview>,
}

pub struct CentralSetup {
    pub config: CentralConfig,
    pub edge: EdgeConfig,
    pub state_dir: PathBuf,
    pub metrics: Arc<Metrics>,
    pub central: Arc<CentralReview>,
    pub canaries: Arc<CanaryDesk>,
    pub packs: Option<Arc<PackIndex>>,
}
