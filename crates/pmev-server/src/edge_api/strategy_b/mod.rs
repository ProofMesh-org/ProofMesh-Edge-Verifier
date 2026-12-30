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
#[cfg(test)]
mod tests;

pub use catalog::{
    import_index_into_store, IndexedModuleDoc, IndexedModuleLayout, ModuleIndexCatalog,
    ModuleSourceEntry, StrategyBIndexDoc, STRATEGY_B_INDEX_SCHEMA,
};

use crate::edge_api::{EdgeEnvironment, PackIndex};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use graph::{collect_base_pack_modules, discover_community_closure, topological_sort};
use pmev_cas::fetch_policy::{
    ArtifactFetchPolicy, CompileProfile, Decision, Delivery, FileCost, Reason,
};
use pmev_cas::packfile::{FileKind, ModuleEntry, ModuleLayout};
use pmev_contract::cache_digest::digest_key;
use pmev_contract::edge_v2::{
    module_key64, PackRef, PrecompiledModule, SourceModule, MAX_EDGE_SOURCE_BYTES, MAX_PACK_BYTES,
    MAX_PRECOMPILED_MODULES, MAX_SOURCE_MODULES,
};
use pmev_contract::lane::valid_module_name;
use pmev_contract::pm_v1::{is_valid_identifier, is_valid_sha256_hex};
use pmev_store::{ModuleArtifact, Store, StoreError};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
#[cfg(unix)]
use std::fs::OpenOptions;
#[cfg(not(unix))]
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

/// Maximum transitive dependency chain depth (number of modules along a path).
pub const MAX_DEPENDENCY_DEPTH: usize = 1_024;

/// Cumulative base64 budget for `compile_from_source_modules` inside one assignment,
/// leaving generous headroom beneath `ClaimAssignment::MAX_BYTES` (64 MiB).
const MAX_TOTAL_SOURCE_B64_BYTES: usize = 48 * 1024 * 1024;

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

/// Resolve `req.required_modules` into `precompiled_modules` and topologically ordered
/// `compile_from_source_modules` according to [`ArtifactFetchPolicy`].
///
/// `worker_has_key` reports whether the target worker's cache digest claims to hold a
/// 64-bit key (either a pack's `bao_root` key or an individual file's BLAKE3 key).
pub fn plan_dependencies(
    req: &PlanRequest<'_>,
    worker_has_key: impl Fn(u64) -> bool,
) -> Result<ResolvedDependencies, StrategyBError> {
    if req.required_modules.is_empty() {
        return Ok(ResolvedDependencies::default());
    }
    if !is_valid_identifier(req.environment_id) {
        return Err(StrategyBError::DependencyUnavailable(
            "invalid environment_id".into(),
        ));
    }
    for name in req.required_modules {
        if !valid_module_name(name) {
            return Err(StrategyBError::DependencyUnavailable(format!(
                "invalid required module name `{name}`"
            )));
        }
    }

    let allowed_packs = collect_allowed_packs(req.environment, req.extension_packs)?;
    let base_pack_modules = collect_base_pack_modules(req.environment, req.pack_index)?;

    let closure = discover_community_closure(req, &base_pack_modules)?;
    if closure.artifacts.is_empty() {
        // Every required module is already satisfied by `environment.base_packs`.
        return Ok(ResolvedDependencies::default());
    }
    let topo_order = topological_sort(&closure.artifacts, &closure.edges)?;

    let mut precompiled_modules = Vec::new();
    let mut compile_from_source_modules = Vec::new();
    let mut decisions = Vec::with_capacity(topo_order.len());
    let mut total_source_b64_bytes = 0usize;

    for module_name in topo_order {
        let artifact = &closure.artifacts[&module_name];
        let (pack_ref, manifest_entry) =
            resolve_pack_and_manifest(req, &allowed_packs, &module_name, artifact)?;
        let (files, expected_public_olean_blake3) = match manifest_entry {
            Some(entry) => {
                let expected_olean = verify_d7_manifest_entry(&entry)?;
                let pack_cached = module_key64(&pack_ref.bao_root).is_some_and(&worker_has_key);
                let files = file_costs(&entry, |key| pack_cached || worker_has_key(key));
                (files, Some(expected_olean))
            }
            None => (Vec::new(), None),
        };

        let profile = CompileProfile {
            compile_ms: artifact.median_compile_ms,
            peak_rss_mb: u64::from(artifact.median_peak_rss_mb),
        };
        let decision: Decision = req.policy.decide(&profile, &files);

        let mut fell_back_to_precompiled = false;
        match decision.delivery {
            Delivery::CompileFromSource => {
                let built = if req.allow_source_compile {
                    try_build_source_module(
                        req,
                        &module_name,
                        expected_public_olean_blake3,
                        compile_from_source_modules.len(),
                        total_source_b64_bytes,
                    )
                } else {
                    None
                };
                match built {
                    Some((source_mod, b64_len)) => {
                        total_source_b64_bytes = total_source_b64_bytes.saturating_add(b64_len);
                        compile_from_source_modules.push(source_mod);
                    }
                    None => {
                        fell_back_to_precompiled = true;
                        push_precompiled(
                            &mut precompiled_modules,
                            module_name.clone(),
                            pack_ref.clone(),
                        )?;
                    }
                }
            }
            // Note on `Delivery::AlreadyCached`:
            // Community modules outside `base_packs` MUST still be listed in
            // `precompiled_modules`. `pmev-worker`'s `LeanEngine::fetch` only links
            // files from `base_packs`, `precompiled_modules`, and
            // `compile_from_source_modules` into `workspace/lib`; `HttpFetcher::install_modules`
            // resolves already-cached files straight from `LocalStore` with 0 network bytes.
            Delivery::AlreadyCached | Delivery::Precompiled => {
                push_precompiled(
                    &mut precompiled_modules,
                    module_name.clone(),
                    pack_ref.clone(),
                )?;
            }
        }

        decisions.push(ModuleDecisionRecord {
            module: module_name,
            delivery: decision.delivery,
            reason: decision.reason,
            missing_zst_bytes: decision.missing_zst_bytes,
            missing_raw_bytes: decision.missing_raw_bytes,
            decode_raw_bytes: decision.decode_raw_bytes,
            fell_back_to_precompiled,
        });
    }

    Ok(ResolvedDependencies {
        precompiled_modules,
        compile_from_source_modules,
        decisions,
    })
}

fn push_precompiled(
    out: &mut Vec<PrecompiledModule>,
    module: String,
    pack: PackRef,
) -> Result<(), StrategyBError> {
    if out.len() >= MAX_PRECOMPILED_MODULES {
        return Err(StrategyBError::DependencyUnavailable(
            "precompiled_modules exceeds protocol limit".into(),
        ));
    }
    out.push(PrecompiledModule { module, pack });
    Ok(())
}

fn try_build_source_module(
    req: &PlanRequest<'_>,
    module_name: &str,
    expected_public_olean_blake3: Option<String>,
    existing_source_count: usize,
    total_source_b64_bytes: usize,
) -> Option<(SourceModule, usize)> {
    if existing_source_count >= MAX_SOURCE_MODULES {
        return None;
    }
    let expected_olean = expected_public_olean_blake3?;
    if !is_valid_sha256_hex(&expected_olean) {
        return None;
    }
    let source_text = req
        .catalog?
        .get(req.environment_id, module_name)?
        .source_text
        .as_deref()?;
    if source_text.is_empty()
        || source_text.len() > MAX_EDGE_SOURCE_BYTES
        || source_text.as_bytes().contains(&0)
    {
        return None;
    }
    let compressed = zstd::bulk::compress(source_text.as_bytes(), ZSTD_LEVEL).ok()?;
    if compressed.is_empty() || compressed.len() > MAX_EDGE_SOURCE_BYTES {
        return None;
    }
    let encoded = STANDARD.encode(&compressed);
    let b64_len = encoded.len();
    if total_source_b64_bytes.saturating_add(b64_len) > MAX_TOTAL_SOURCE_B64_BYTES {
        return None;
    }
    Some((
        SourceModule {
            module: module_name.to_owned(),
            source_zst_b64: encoded,
            expected_public_olean_blake3: expected_olean,
        },
        b64_len,
    ))
}

fn collect_allowed_packs<'a>(
    environment: &'a EdgeEnvironment,
    extension_packs: &'a [PackRef],
) -> Result<BTreeMap<&'a str, &'a PackRef>, StrategyBError> {
    let mut packs: BTreeMap<&'a str, &'a PackRef> = BTreeMap::new();
    for pack in environment.base_packs.iter().chain(extension_packs.iter()) {
        if !is_valid_identifier(&pack.pack_id)
            || !is_valid_sha256_hex(&pack.bao_root)
            || pack.size == 0
            || pack.size > MAX_PACK_BYTES
        {
            return Err(StrategyBError::DependencyUnavailable(format!(
                "invalid pack metadata for `{}`",
                pack.pack_id
            )));
        }
        if let Some(existing) = packs.get(pack.pack_id.as_str()) {
            if existing.bao_root != pack.bao_root || existing.size != pack.size {
                return Err(StrategyBError::DependencyUnavailable(format!(
                    "conflicting pack definition for `{}`",
                    pack.pack_id
                )));
            }
        } else {
            packs.insert(pack.pack_id.as_str(), pack);
        }
    }
    Ok(packs)
}

fn resolve_pack_and_manifest<'a>(
    req: &'a PlanRequest<'a>,
    allowed_packs: &BTreeMap<&'a str, &'a PackRef>,
    module_name: &str,
    artifact: &ModuleArtifact,
) -> Result<(&'a PackRef, Option<OwnedOrBorrowedEntry>), StrategyBError> {
    let Some((pack_id, _offset)) = &artifact.packfile else {
        return Err(StrategyBError::DependencyUnavailable(format!(
            "module `{module_name}` has no pack reference"
        )));
    };
    let Some(&pack_ref) = allowed_packs.get(pack_id.as_str()) else {
        return Err(StrategyBError::DependencyUnavailable(format!(
            "pack `{pack_id}` of module `{module_name}` is not allowed in environment `{}`",
            req.environment_id
        )));
    };
    if artifact.bao_root_hash != pack_ref.bao_root {
        return Err(StrategyBError::DependencyUnavailable(format!(
            "module `{module_name}` bao_root does not match pack `{pack_id}`"
        )));
    }

    let Some(manifest) = req
        .pack_index
        .and_then(|index| index.manifest(&pack_ref.bao_root))
    else {
        return Ok((pack_ref, None));
    };
    if manifest.pack_id != pack_ref.pack_id
        || manifest.lcas_len != pack_ref.size
        || manifest.toolchain != req.environment.toolchain
    {
        return Err(StrategyBError::DependencyUnavailable(format!(
            "signed manifest for pack `{pack_id}` does not match environment configuration"
        )));
    }
    let Some(entry) = manifest.module(module_name) else {
        return Err(StrategyBError::DependencyUnavailable(format!(
            "module `{module_name}` is absent from signed manifest of pack `{pack_id}`"
        )));
    };
    Ok((pack_ref, Some(entry.clone())))
}

type OwnedOrBorrowedEntry = ModuleEntry;

fn file_costs(entry: &ModuleEntry, cached: impl Fn(u64) -> bool) -> Vec<FileCost> {
    // Preserve signed order and zero-length followers. The policy charges
    // each physical frame once, even when its leader is cached.
    entry
        .files
        .iter()
        .map(|file| FileCost {
            zst_bytes: file.stored_len,
            raw_bytes: file.raw_len,
            cached: cached(digest_key(file.hash.as_bytes())),
        })
        .collect()
}

pub(super) fn verify_d7_manifest_entry(entry: &ModuleEntry) -> Result<String, StrategyBError> {
    let has = |kind| entry.files.iter().any(|f| f.kind == kind);
    let expected_sidecars = match entry.layout {
        ModuleLayout::Plain => (false, false),
        ModuleLayout::WithSidecars => (true, true),
    };
    if (has(FileKind::OleanServer), has(FileKind::OleanPrivate)) != expected_sidecars {
        return Err(StrategyBError::DependencyUnavailable(format!(
            "module `{}` violates D7 sidecar invariant",
            entry.name
        )));
    }
    let Some(olean) = entry.files.iter().find(|f| f.kind == FileKind::Olean) else {
        return Err(StrategyBError::DependencyUnavailable(format!(
            "module `{}` lacks .olean entry in signed manifest",
            entry.name
        )));
    };
    Ok(olean.hash.to_hex().to_string())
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
