//! Strategy-B ("compute for bandwidth") dependency planner and verified module index
//! loader (decisions D7, D13, D20, D38).
//!
//! Given a job's `required_modules`, this module:
//! 1. Resolves the transitive dependency closure from `Store::modules_for_names` and the
//!    optional [`ModuleIndexCatalog`], skipping modules already carried by the
//!    environment's `base_packs`, and rejecting missing modules, cycles, or chains
//!    deeper than [`MAX_DEPENDENCY_DEPTH`].
//! 2. Evaluates [`ArtifactFetchPolicy`] per community module in deterministic
//!    topological order using compressed file sizes (`stored_len`) and D7 file hashes
//!    from signed `.ltoc` manifests cached in [`PackIndex`] (D20) plus the target
//!    worker's reported cache digest.
//! 3. Emits `compile_from_source_modules` in topological order when compiling from
//!    source is cheaper and safe (verified `.olean` BLAKE3, bounded UTF-8 source text,
//!    and within protocol limits), and safely falls back to `precompiled_modules`
//!    otherwise.
//! 4. Keeps `AlreadyCached` community modules (not in `base_packs`) in
//!    `precompiled_modules` so `pmev-worker`'s `LeanEngine::fetch` resolves them from
//!    local CAS with zero network downloads and hardlinks them into `workspace/lib`.

mod catalog;
mod graph;
mod manifest;
mod planner;
#[cfg(test)]
mod tests;

pub use catalog::{
    import_index_into_store, IndexedModuleDoc, IndexedModuleLayout, ModuleIndexCatalog,
    ModuleSourceEntry, StrategyBIndexDoc, STRATEGY_B_INDEX_SCHEMA,
};
pub(super) use manifest::verify_d7_manifest_entry;
pub use planner::plan_dependencies;

use crate::edge_api::{EdgeEnvironment, PackIndex};
use pmev_cas::fetch_policy::{ArtifactFetchPolicy, Delivery, Reason};
use pmev_contract::edge_v2::{PackRef, PrecompiledModule, SourceModule};
use pmev_store::{Store, StoreError};
use std::collections::BTreeSet;
use std::fmt;
#[cfg(unix)]
use std::fs::OpenOptions;
#[cfg(not(unix))]
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

#[cfg(test)]
use {
    base64::{engine::general_purpose::STANDARD, Engine},
    graph::topological_sort,
    manifest::file_costs,
    pmev_cas::{fetch_policy::CompileProfile, packfile::ModuleEntry},
    pmev_contract::{cache_digest::digest_key, edge_v2::module_key64},
    pmev_store::ModuleArtifact,
    std::collections::BTreeMap,
};

/// Maximum transitive dependency chain depth (number of modules along a path).
pub const MAX_DEPENDENCY_DEPTH: usize = 1_024;

const ZSTD_LEVEL: i32 = 3;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StrategyBError {
    /// Required or transitive community dependency cannot be safely supplied.
    DependencyUnavailable(String),
    /// One or more configured `base_packs` manifests have not yet been loaded into
    /// `PackIndex` (e.g. startup race or transient CDN fetch delay). Callers MUST
    /// postpone/retry the job instead of permanently abandoning it (Audit HIGH #5).
    ManifestsPending(String),
    /// Store read or write failed.
    Store(String),
}

impl fmt::Display for StrategyBError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DependencyUnavailable(reason) => write!(f, "dependency_unavailable: {reason}"),
            Self::ManifestsPending(reason) => write!(f, "manifests_pending: {reason}"),
            Self::Store(reason) => write!(f, "store error: {reason}"),
        }
    }
}

impl std::error::Error for StrategyBError {}

impl From<StoreError> for StrategyBError {
    fn from(err: StoreError) -> Self {
        Self::Store(err.to_string())
    }
}

/// Per-module outcome of `ArtifactFetchPolicy` evaluation (for observability and tests).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleDecisionRecord {
    pub module: String,
    pub delivery: Delivery,
    pub reason: Reason,
    pub missing_zst_bytes: u64,
    pub missing_raw_bytes: u64,
    pub decode_raw_bytes: u64,
    /// True when `ArtifactFetchPolicy` selected `CompileFromSource` but safety checks
    /// or protocol ceilings required falling back to `Precompiled`.
    pub fell_back_to_precompiled: bool,
}

/// Output of [`plan_dependencies`], ready to feed into `assign::assemble_with_dependencies`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResolvedDependencies {
    pub precompiled_modules: Vec<PrecompiledModule>,
    pub compile_from_source_modules: Vec<SourceModule>,
    pub decisions: Vec<ModuleDecisionRecord>,
}

/// Inputs for Strategy-B dependency planning (D7, D13, D20, D38).
pub struct PlanRequest<'a> {
    pub store: &'a Store,
    pub environment_id: &'a str,
    pub environment: &'a EdgeEnvironment,
    /// Optional signed community/project extension packs allowed for this environment.
    pub extension_packs: &'a [PackRef],
    pub required_modules: &'a BTreeSet<String>,
    pub pack_index: Option<&'a PackIndex>,
    pub catalog: Option<&'a ModuleIndexCatalog>,
    pub policy: ArtifactFetchPolicy,
    /// Explicitly enables emitting `compile_from_source_modules` (D38).
    /// Must remain `false` for D20 relocated `.ltoc` packs until worker-side relocation,
    /// full D7 triad verification (D38 §3), and mismatch fallback-to-pack download (D38 §2)
    /// are wired (Audit HIGH #4).
    pub allow_source_compile: bool,
}

pub(super) fn read_regular_bounded(path: &Path, limit: u64) -> Result<Vec<u8>, StrategyBError> {
    let io_err = |msg: &str| StrategyBError::DependencyUnavailable(msg.to_owned());
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .map_err(|_| io_err("cannot open module index file"))?
    };
    #[cfg(not(unix))]
    let file = {
        let sym =
            fs::symlink_metadata(path).map_err(|_| io_err("cannot stat module index file"))?;
        if sym.file_type().is_symlink() || !sym.is_file() {
            return Err(io_err(
                "module index path must be a regular non-symlink file",
            ));
        }
        File::open(path).map_err(|_| io_err("cannot open module index file"))?
    };
    let meta = file
        .metadata()
        .map_err(|_| io_err("cannot inspect module index file"))?;
    if !meta.is_file() {
        return Err(io_err("module index path is not a regular file"));
    }
    let mut bytes = Vec::new();
    file.take(limit.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|_| io_err("cannot read module index file"))?;
    if bytes.len() as u64 > limit {
        return Err(io_err("module index file exceeds size limit"));
    }
    Ok(bytes)
}
