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

use crate::edge_api::{EdgeEnvironment, PackIndex};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use pmev_cas::fetch_policy::{
    ArtifactFetchPolicy, CompileProfile, Decision, Delivery, FileCost, Reason,
};
use pmev_cas::packfile::{FileKind, ModuleEntry, ModuleLayout, VerifiedManifest};
use pmev_contract::cache_digest::digest_key;
use pmev_contract::edge_v2::{
    module_key64, PackRef, PrecompiledModule, SourceModule, MAX_EDGE_SOURCE_BYTES, MAX_PACK_BYTES,
    MAX_PRECOMPILED_MODULES, MAX_SOURCE_MODULES,
};
use pmev_contract::lane::valid_module_name;
use pmev_contract::pm_v1::{is_valid_identifier, is_valid_lean_toolchain, is_valid_sha256_hex};
use pmev_store::{ManifestModuleDigests, ModuleArtifact, ModuleIndexEntry, Store, StoreError};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
#[cfg(unix)]
use std::fs::OpenOptions;
#[cfg(not(unix))]
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

/// Schema version tag shared with `xtask index-modules`.
pub const STRATEGY_B_INDEX_SCHEMA: &str = "pmev-module-index-v1";

/// Maximum transitive dependency chain depth (number of modules along a path).
pub const MAX_DEPENDENCY_DEPTH: usize = 1_024;

/// Maximum community modules allowed in one dependency closure.
const MAX_CLOSURE_MODULES: usize = MAX_PRECOMPILED_MODULES + MAX_SOURCE_MODULES;

/// Batch size matching `pmev_store::module_repo::MAX_BATCH_LOOKUP_NAMES`.
const STORE_LOOKUP_BATCH: usize = 4_096;

/// Maximum size of an offline Strategy-B index JSON file loaded by the server.
const MAX_INDEX_JSON_BYTES: u64 = 64 * 1024 * 1024;

/// Maximum modules permitted in a single offline index document.
const MAX_INDEX_MODULES: usize = 65_536;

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

// ------------------------------------------------------------------ Offline index JSON

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IndexedModuleLayout {
    Plain,
    WithSidecars,
}

impl IndexedModuleLayout {
    fn matches_manifest(self, layout: ModuleLayout) -> bool {
        matches!(
            (self, layout),
            (Self::Plain, ModuleLayout::Plain) | (Self::WithSidecars, ModuleLayout::WithSidecars)
        )
    }
}

/// Portable, signed-manifest-verified module index document written by
/// `xtask index-modules --out <path.json>` (D38).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StrategyBIndexDoc {
    pub schema: String,
    pub environment_id: String,
    pub pack_id: String,
    pub toolchain: String,
    pub epoch: u64,
    pub bao_root_hash: String,
    pub lcas_len: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub r2_object_url: Option<String>,
    pub modules: Vec<IndexedModuleDoc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IndexedModuleDoc {
    pub module_key: String,
    pub module_name: String,
    pub layout: IndexedModuleLayout,
    pub packfile_offset: u64,
    pub public_olean_bytes: u64,
    #[serde(default)]
    pub source_bytes: u64,
    pub median_compile_ms: u64,
    pub median_peak_rss_mb: u32,
    pub expected_file_digests: BTreeMap<String, String>,
    #[serde(default)]
    pub depends_on: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_text: Option<String>,
}

/// Source text and import graph metadata for one indexed community module.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleSourceEntry {
    pub depends_on: Vec<String>,
    pub source_text: Option<String>,
    pub source_sha256: Option<String>,
}

/// In-memory catalog of optional module import edges and `.lean` sources loaded from
/// offline `xtask index-modules` JSON documents.
///
/// The server remains fully functional when this catalog is absent or omits a module:
/// `plan_dependencies` simply falls back to `PrecompiledModule` whenever source text is
/// unavailable.
#[derive(Debug, Clone, Default)]
pub struct ModuleIndexCatalog {
    entries: BTreeMap<String, BTreeMap<String, ModuleSourceEntry>>,
}

impl ModuleIndexCatalog {
    pub fn new() -> Self {
        Self::default()
    }

    /// Parse and structurally validate a [`StrategyBIndexDoc`] JSON payload.
    pub fn parse_index_json(bytes: &[u8]) -> Result<StrategyBIndexDoc, StrategyBError> {
        if bytes.len() as u64 > MAX_INDEX_JSON_BYTES {
            return Err(StrategyBError::DependencyUnavailable(
                "module index JSON exceeds size limit".into(),
            ));
        }
        let doc: StrategyBIndexDoc = serde_json::from_slice(bytes).map_err(|_| {
            StrategyBError::DependencyUnavailable("module index JSON is malformed".into())
        })?;
        validate_index_doc(&doc)?;
        Ok(doc)
    }

    /// Safely open and parse a [`StrategyBIndexDoc`] from disk (refusing symlinks and
    /// non-regular files; uses `O_NOFOLLOW | O_NONBLOCK` on Unix).
    pub fn load_index_file(path: &Path) -> Result<StrategyBIndexDoc, StrategyBError> {
        let bytes = read_regular_bounded(path, MAX_INDEX_JSON_BYTES)?;
        Self::parse_index_json(&bytes)
    }

    /// Build a catalog directly from a validated [`StrategyBIndexDoc`] JSON slice.
    pub fn from_json(bytes: &[u8]) -> Result<Self, StrategyBError> {
        let doc = Self::parse_index_json(bytes)?;
        let mut catalog = Self::new();
        catalog.register_doc(&doc)?;
        Ok(catalog)
    }

    /// Register all module source and dependency entries from `doc`.
    /// Rejects conflicting duplicate definitions for the same `(environment_id, module_name)`.
    pub fn register_doc(&mut self, doc: &StrategyBIndexDoc) -> Result<(), StrategyBError> {
        validate_index_doc(doc)?;
        let env_map = self.entries.entry(doc.environment_id.clone()).or_default();
        for module in &doc.modules {
            let entry = ModuleSourceEntry {
                depends_on: module.depends_on.clone(),
                source_text: module.source_text.clone(),
                source_sha256: module.source_sha256.clone(),
            };
            if let Some(existing) = env_map.get(&module.module_name) {
                if existing != &entry {
                    return Err(StrategyBError::DependencyUnavailable(format!(
                        "conflicting catalog entry for module `{}` in environment `{}`",
                        module.module_name, doc.environment_id
                    )));
                }
            } else {
                env_map.insert(module.module_name.clone(), entry);
            }
        }
        Ok(())
    }

    pub fn insert(
        &mut self,
        environment_id: impl Into<String>,
        module_name: impl Into<String>,
        entry: ModuleSourceEntry,
    ) {
        self.entries
            .entry(environment_id.into())
            .or_default()
            .insert(module_name.into(), entry);
    }

    pub fn get(&self, environment_id: &str, module_name: &str) -> Option<&ModuleSourceEntry> {
        self.entries.get(environment_id)?.get(module_name)
    }
}

fn validate_index_doc(doc: &StrategyBIndexDoc) -> Result<(), StrategyBError> {
    let invalid = |msg: &str| StrategyBError::DependencyUnavailable(msg.to_owned());
    if doc.schema != STRATEGY_B_INDEX_SCHEMA {
        return Err(invalid("unsupported module index schema"));
    }
    if !is_valid_identifier(&doc.environment_id) {
        return Err(invalid("invalid environment_id in module index"));
    }
    if !is_valid_identifier(&doc.pack_id) {
        return Err(invalid("invalid pack_id in module index"));
    }
    if !is_valid_lean_toolchain(&doc.toolchain) {
        return Err(invalid("invalid toolchain in module index"));
    }
    if !is_valid_sha256_hex(&doc.bao_root_hash) {
        return Err(invalid("invalid bao_root_hash in module index"));
    }
    if doc.lcas_len == 0 || doc.lcas_len > MAX_PACK_BYTES {
        return Err(invalid("invalid lcas_len in module index"));
    }
    if doc.modules.is_empty() || doc.modules.len() > MAX_INDEX_MODULES {
        return Err(invalid("module index module count out of range"));
    }
    let mut seen_names = BTreeSet::new();
    let mut seen_keys = BTreeSet::new();
    for m in &doc.modules {
        if !is_valid_sha256_hex(&m.module_key) {
            return Err(invalid("invalid module_key in module index"));
        }
        if !valid_module_name(&m.module_name) {
            return Err(invalid("invalid module_name in module index"));
        }
        if !seen_names.insert(m.module_name.as_str()) {
            return Err(invalid("duplicate module_name in module index"));
        }
        if !seen_keys.insert(m.module_key.as_str()) {
            return Err(invalid("duplicate module_key in module index"));
        }
        if m.median_compile_ms > i64::MAX as u64 {
            return Err(invalid(
                "median_compile_ms exceeds i64::MAX in module index",
            ));
        }
        for dep in &m.depends_on {
            if !valid_module_name(dep) {
                return Err(invalid("invalid dependency module name in module index"));
            }
        }
        validate_d7_file_digests(m.layout, &m.expected_file_digests)?;
        if let Some(sha) = &m.source_sha256 {
            if !is_valid_sha256_hex(sha) {
                return Err(invalid("invalid source_sha256 in module index"));
            }
        }
        if let Some(src) = &m.source_text {
            if src.is_empty() || src.len() > MAX_EDGE_SOURCE_BYTES || src.as_bytes().contains(&0) {
                return Err(invalid("invalid source_text in module index"));
            }
            if m.source_bytes != 0 && m.source_bytes != src.len() as u64 {
                return Err(invalid("source_bytes does not match source_text length"));
            }
            if let Some(expected_sha) = &m.source_sha256 {
                let actual = hex::encode(Sha256::digest(src.as_bytes()));
                if &actual != expected_sha {
                    return Err(invalid("source_sha256 does not match source_text"));
                }
            }
        }
    }
    Ok(())
}

fn validate_d7_file_digests(
    layout: IndexedModuleLayout,
    digests: &BTreeMap<String, String>,
) -> Result<(), StrategyBError> {
    let invalid = |msg: &str| StrategyBError::DependencyUnavailable(msg.to_owned());
    if digests.is_empty() {
        return Err(invalid("empty expected_file_digests"));
    }
    for (ext, digest) in digests {
        if !FileKind::ALL.iter().any(|kind| kind.extension() == ext) {
            return Err(invalid("unknown file extension in expected_file_digests"));
        }
        if !is_valid_sha256_hex(digest) {
            return Err(invalid("invalid file digest in expected_file_digests"));
        }
    }
    let has_olean = digests.contains_key(FileKind::Olean.extension());
    let has_server = digests.contains_key(FileKind::OleanServer.extension());
    let has_private = digests.contains_key(FileKind::OleanPrivate.extension());
    let expected_sidecars = match layout {
        IndexedModuleLayout::Plain => (false, false),
        IndexedModuleLayout::WithSidecars => (true, true),
    };
    if !has_olean || (has_server, has_private) != expected_sidecars {
        return Err(invalid("expected_file_digests violates D7 module layout"));
    }
    Ok(())
}

/// Verify a [`StrategyBIndexDoc`] against a signature-verified `.ltoc` [`VerifiedManifest`]
/// (D7, D13, D38) and atomically import its rows into `store` via
/// [`Store::import_verified_modules`].
pub fn import_index_into_store(
    store: &Store,
    doc: &StrategyBIndexDoc,
    manifest: &VerifiedManifest,
    fallback_r2_url: Option<&str>,
    replace_environment: bool,
) -> Result<usize, StrategyBError> {
    validate_index_doc(doc)?;
    let invalid = |msg: &str| StrategyBError::DependencyUnavailable(msg.to_owned());
    if doc.pack_id != manifest.pack_id {
        return Err(invalid(
            "module index pack_id does not match signed manifest",
        ));
    }
    if doc.toolchain != manifest.toolchain {
        return Err(invalid(
            "module index toolchain does not match signed manifest",
        ));
    }
    if doc.epoch != manifest.epoch {
        return Err(invalid("module index epoch does not match signed manifest"));
    }
    if doc.lcas_len != manifest.lcas_len {
        return Err(invalid(
            "module index lcas_len does not match signed manifest",
        ));
    }
    let manifest_bao_hex = manifest.lcas_root.to_hex().to_string();
    if doc.bao_root_hash != manifest_bao_hex {
        return Err(invalid(
            "module index bao_root_hash does not match signed manifest",
        ));
    }
    let r2_url = doc
        .r2_object_url
        .as_deref()
        .or(fallback_r2_url)
        .ok_or_else(|| invalid("module index missing r2_object_url"))?;

    let mut manifest_digests = BTreeMap::new();
    for entry in &manifest.modules {
        let file_digests: BTreeMap<String, String> = entry
            .files
            .iter()
            .map(|f| (f.kind.extension().to_owned(), f.hash.to_hex().to_string()))
            .collect();
        manifest_digests.insert(
            entry.name.clone(),
            ManifestModuleDigests {
                bao_root_hash: manifest_bao_hex.clone(),
                file_digests,
            },
        );
    }

    let mut entries = Vec::with_capacity(doc.modules.len());
    for m in &doc.modules {
        let Some(manifest_mod) = manifest.module(&m.module_name) else {
            return Err(invalid("indexed module absent from signed manifest"));
        };
        if !m.layout.matches_manifest(manifest_mod.layout) {
            return Err(invalid(
                "indexed module layout does not match signed manifest",
            ));
        }
        let Some(olean) = manifest_mod
            .files
            .iter()
            .find(|f| f.kind == FileKind::Olean)
        else {
            return Err(invalid("signed manifest module lacks .olean"));
        };
        if m.packfile_offset != olean.offset {
            return Err(invalid(
                "indexed packfile_offset does not match signed manifest",
            ));
        }
        if m.public_olean_bytes != olean.raw_len {
            return Err(invalid(
                "indexed public_olean_bytes does not match signed manifest",
            ));
        }
        let source_zst_bytes = match &m.source_text {
            Some(src) => zstd::bulk::compress(src.as_bytes(), ZSTD_LEVEL)
                .map_err(|_| invalid("failed to compress indexed module source"))?
                .len() as u64,
            None => m.source_bytes,
        };
        entries.push(ModuleIndexEntry {
            artifact: ModuleArtifact {
                module_key: m.module_key.clone(),
                module_name: m.module_name.clone(),
                environment_id: doc.environment_id.clone(),
                source_zst_bytes,
                public_olean_bytes: m.public_olean_bytes,
                bao_root_hash: doc.bao_root_hash.clone(),
                packfile: Some((doc.pack_id.clone(), m.packfile_offset)),
                r2_object_url: r2_url.to_owned(),
                median_compile_ms: m.median_compile_ms,
                median_peak_rss_mb: m.median_peak_rss_mb,
            },
            expected_file_digests: m.expected_file_digests.clone(),
        });
    }

    let imported = store.import_verified_modules(
        &doc.environment_id,
        &entries,
        &manifest_digests,
        replace_environment,
    )?;
    Ok(imported)
}

// ------------------------------------------------------------------ Planner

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

/// Lean toolchain root namespaces shipped inside every Lean installation (`lib/lean`).
/// `xtask index-modules` extracts `import Init` / `Std` / `Lean` / `Lake` into `depends_on`;
/// skipping them when not indexed as community `module_artifacts` avoids false
/// `dependency_unavailable` failures (Audit HIGH #5).
const TOOLCHAIN_NAMESPACES: [&str; 4] = ["Init", "Std", "Lean", "Lake"];

fn is_toolchain_module(module_name: &str) -> bool {
    let root = module_name.split('.').next().unwrap_or(module_name);
    TOOLCHAIN_NAMESPACES.contains(&root)
}

fn collect_base_pack_modules(
    environment: &EdgeEnvironment,
    pack_index: Option<&PackIndex>,
) -> Result<BTreeSet<String>, StrategyBError> {
    let mut modules = BTreeSet::new();
    let Some(index) = pack_index else {
        return Ok(modules);
    };
    for pack in &environment.base_packs {
        let Some(manifest) = index.manifest(&pack.bao_root) else {
            // Audit HIGH #5: do NOT silently skip unloaded base pack manifests; return
            // `ManifestsPending` so the caller postpones/retries rather than permanently
            // abandoning the job as `dependency_unavailable`.
            return Err(StrategyBError::ManifestsPending(format!(
                "base pack manifest `{}` is not loaded yet",
                pack.pack_id
            )));
        };
        if manifest.pack_id != pack.pack_id
            || manifest.lcas_len != pack.size
            || manifest.toolchain != environment.toolchain
        {
            return Err(StrategyBError::DependencyUnavailable(format!(
                "base pack manifest mismatch for `{}`",
                pack.pack_id
            )));
        }
        for module in &manifest.modules {
            modules.insert(module.name.clone());
        }
    }
    Ok(modules)
}

struct CommunityClosure {
    artifacts: BTreeMap<String, ModuleArtifact>,
    edges: BTreeMap<String, Vec<String>>,
}

fn discover_community_closure(
    req: &PlanRequest<'_>,
    base_pack_modules: &BTreeSet<String>,
) -> Result<CommunityClosure, StrategyBError> {
    let mut discovered: BTreeSet<String> = BTreeSet::new();
    let mut queue: VecDeque<String> = VecDeque::new();
    for name in req.required_modules {
        if base_pack_modules.contains(name) {
            continue;
        }
        if discovered.insert(name.clone()) {
            queue.push_back(name.clone());
        }
    }
    if discovered.len() > MAX_CLOSURE_MODULES {
        return Err(StrategyBError::DependencyUnavailable(
            "required module closure exceeds limit".into(),
        ));
    }

    let mut artifacts: BTreeMap<String, ModuleArtifact> = BTreeMap::new();
    let mut edges: BTreeMap<String, Vec<String>> = BTreeMap::new();

    while !queue.is_empty() {
        let mut batch = Vec::with_capacity(queue.len().min(STORE_LOOKUP_BATCH));
        while batch.len() < STORE_LOOKUP_BATCH {
            let Some(name) = queue.pop_front() else {
                break;
            };
            batch.push(name);
        }
        let found = req.store.modules_for_names(req.environment_id, &batch)?;
        for name in batch {
            let Some(artifact) = found.get(&name) else {
                if req.pack_index.is_some()
                    && req
                        .catalog
                        .and_then(|c| c.get(req.environment_id, &name))
                        .is_some()
                {
                    return Err(StrategyBError::ManifestsPending(format!(
                        "module `{name}` index import for environment `{}` is still pending",
                        req.environment_id
                    )));
                }
                return Err(StrategyBError::DependencyUnavailable(format!(
                    "module `{name}` is not available in environment `{}`",
                    req.environment_id
                )));
            };
            artifacts.insert(name.clone(), artifact.clone());

            let mut deps = BTreeSet::new();
            if let Some(entry) = req.catalog.and_then(|c| c.get(req.environment_id, &name)) {
                for dep in &entry.depends_on {
                    if !valid_module_name(dep) {
                        return Err(StrategyBError::DependencyUnavailable(format!(
                            "invalid dependency `{dep}` of module `{name}`"
                        )));
                    }
                    if base_pack_modules.contains(dep) || is_toolchain_module(dep) {
                        continue;
                    }
                    deps.insert(dep.clone());
                    if discovered.insert(dep.clone()) {
                        if discovered.len() > MAX_CLOSURE_MODULES {
                            return Err(StrategyBError::DependencyUnavailable(
                                "transitive dependency closure exceeds limit".into(),
                            ));
                        }
                        queue.push_back(dep.clone());
                    }
                }
            }
            edges.insert(name, deps.into_iter().collect());
        }
    }

    Ok(CommunityClosure { artifacts, edges })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum VisitState {
    Visiting,
    Visited,
}

/// Iterative deterministic topological sort (dependencies before dependents).
/// Rejects any cycle and any dependency chain deeper than [`MAX_DEPENDENCY_DEPTH`].
fn topological_sort(
    artifacts: &BTreeMap<String, ModuleArtifact>,
    edges: &BTreeMap<String, Vec<String>>,
) -> Result<Vec<String>, StrategyBError> {
    let mut state: BTreeMap<&str, VisitState> = BTreeMap::new();
    let mut depths: BTreeMap<&str, usize> = BTreeMap::new();
    let mut order: Vec<String> = Vec::with_capacity(artifacts.len());

    for root in artifacts.keys() {
        if state.get(root.as_str()) == Some(&VisitState::Visited) {
            continue;
        }
        state.insert(root.as_str(), VisitState::Visiting);
        let mut stack: Vec<(&str, usize)> = vec![(root.as_str(), 0)];
        while let Some((node, next_idx)) = stack.last_mut() {
            let node = *node;
            let deps = edges.get(node).map(Vec::as_slice).unwrap_or(&[]);
            if *next_idx < deps.len() {
                let dep = deps[*next_idx].as_str();
                *next_idx += 1;
                match state.get(dep) {
                    Some(VisitState::Visiting) => {
                        return Err(StrategyBError::DependencyUnavailable(format!(
                            "dependency cycle detected involving `{dep}`"
                        )));
                    }
                    Some(VisitState::Visited) => {}
                    None => {
                        if stack.len() >= MAX_DEPENDENCY_DEPTH {
                            return Err(StrategyBError::DependencyUnavailable(format!(
                                "dependency depth exceeds {MAX_DEPENDENCY_DEPTH}"
                            )));
                        }
                        state.insert(dep, VisitState::Visiting);
                        stack.push((dep, 0));
                    }
                }
            } else {
                stack.pop();
                let child_max = deps
                    .iter()
                    .filter_map(|d| depths.get(d.as_str()).copied())
                    .max()
                    .unwrap_or(0);
                let node_depth = child_max + 1;
                if node_depth > MAX_DEPENDENCY_DEPTH {
                    return Err(StrategyBError::DependencyUnavailable(format!(
                        "dependency depth exceeds {MAX_DEPENDENCY_DEPTH}"
                    )));
                }
                depths.insert(node, node_depth);
                state.insert(node, VisitState::Visited);
                order.push(node.to_owned());
            }
        }
    }

    Ok(order)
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

// ------------------------------------------------------------------ Tests

#[cfg(test)]
mod tests {
    use super::*;
    use crate::edge_api::assign::{assemble_with_dependencies, Refusal};
    use crate::scheduling::Scheduler;
    use ed25519_dalek::SigningKey;
    use pmev_cas::packfile::{
        build_pack, sign_manifest, BuiltPack, FileInput, FileKind, ModuleInput, ModuleLayout,
        PackSpec, TrustRoot, TrustRootSpec, TrustStore, BASE_NAMESPACES, BASE_WINDOW,
    };
    use pmev_cas::r2_fetcher::{FetchConfig, HttpFetcher};
    use pmev_contract::cache_digest::BaselineFilter;
    use pmev_contract::edge_v2::{
        BaselineDigest, CacheReport, ClaimAssignment, EdgeMessage, HeartbeatRequest, NatType,
        NodeProfile, P2pStatus, EDGE_PROTOCOL_VERSION,
    };
    use pmev_contract::pm_v1::{LeanPayload, Request, SCHEMA_VERSION};
    use pmev_contract::tier::MemoryTier;
    use pmev_store::{ClaimFilter, JobSchedule, NewJob, StoreOptions, WorkerProfile};
    use std::io::Write as _;
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::time::Duration;
    use tempfile::TempDir;

    const TOOLCHAIN: &str = "leanprover/lean4:v4.36.0";
    const ENV_ID: &str = "lean436-community";
    const WORKER_ID: &str = "draft-0123456789ab";

    fn signing_key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn fake_olean(base_offset: u64, raw_len: usize, seed: u8) -> Vec<u8> {
        let mut data = b"olean\x02\x01".to_vec();
        data.resize(80, seed);
        let addr = BASE_WINDOW.start + base_offset;
        data.extend_from_slice(&addr.to_le_bytes());
        // Mix deterministic non-repeating pattern so zstd compressed stored_len stays substantial
        // (and strictly < raw_len) for ArtifactFetchPolicy threshold testing.
        let mut state = u64::from(seed).wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ base_offset;
        while data.len() < raw_len {
            // Compressible runs interspersed with pseudo-random bytes -> ~50% compression ratio.
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            let bytes = state.to_le_bytes();
            let remain = raw_len - data.len();
            let take = remain.min(bytes.len());
            data.extend_from_slice(&bytes[..take]);
            let zeros = (raw_len - data.len()).min(8);
            data.resize(data.len() + zeros, seed);
        }
        data
    }

    fn serve_bytes(document: Vec<u8>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/pack.ltoc", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let mut stream = stream;
                let mut req_buf = Vec::new();
                let mut chunk = [0u8; 1024];
                while !req_buf.ends_with(b"\r\n\r\n") {
                    match stream.read(&mut chunk) {
                        Ok(n @ 1..) => req_buf.extend_from_slice(&chunk[..n]),
                        _ => break,
                    }
                }
                let head = format!(
                    "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                    document.len()
                );
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(&document);
            }
        });
        url
    }

    fn pack_ref(pack: &BuiltPack, manifest_url: String, manifest_size: u32) -> PackRef {
        PackRef {
            pack_id: pack.manifest.pack_id.clone(),
            bao_root: pack.manifest.lcas_root.to_hex().to_string(),
            size: pack.manifest.lcas_len,
            r2_url: format!("https://packs.example.org/{}.lcas", pack.manifest.pack_id),
            manifest_url,
            manifest_size,
            outboard_url: format!("https://packs.example.org/{}.obao", pack.manifest.pack_id),
            dictionary_url: None,
            p2p_peers: Vec::new(),
        }
    }

    fn trust_store(base: &SigningKey, ext: &SigningKey) -> TrustStore {
        let root = TrustRoot::new(TrustRootSpec {
            version: 1,
            base_keys: vec![base.verifying_key().to_bytes()],
            base_threshold: 1,
            extension_keys: vec![ext.verifying_key().to_bytes()],
            extension_threshold: 1,
            reserved_namespaces: BASE_NAMESPACES.map(str::to_owned).to_vec(),
        })
        .unwrap();
        TrustStore::new(root)
    }

    fn make_pack_index(trust: TrustStore) -> PackIndex {
        let cfg = FetchConfig {
            allow_loopback_http: true,
            max_attempts: 1,
            backoff_base: Duration::from_millis(1),
            ..FetchConfig::default()
        };
        PackIndex::new(trust, HttpFetcher::new(cfg))
    }

    fn make_index_doc(
        pack: &BuiltPack,
        env_id: &str,
        profiles: &BTreeMap<&str, (u64, u32)>,
        sources: &BTreeMap<&str, (&str, Vec<&str>)>,
    ) -> StrategyBIndexDoc {
        let bao_root = pack.manifest.lcas_root.to_hex().to_string();
        let mut modules = Vec::new();
        for m in &pack.manifest.modules {
            let olean = m.files.iter().find(|f| f.kind == FileKind::Olean).unwrap();
            let digests: BTreeMap<String, String> = m
                .files
                .iter()
                .map(|f| (f.kind.extension().to_owned(), f.hash.to_hex().to_string()))
                .collect();
            let (compile_ms, peak_rss_mb) =
                profiles.get(m.name.as_str()).copied().unwrap_or((0, 0));
            let (source_text, source_sha256, source_bytes, depends_on) =
                match sources.get(m.name.as_str()) {
                    Some((src, deps)) => (
                        Some((*src).to_owned()),
                        Some(hex::encode(Sha256::digest(src.as_bytes()))),
                        src.len() as u64,
                        deps.iter().map(|d| (*d).to_owned()).collect(),
                    ),
                    None => (None, None, 0, Vec::new()),
                };
            let key_input = format!("{env_id}:{}:{}:{}", pack.manifest.pack_id, m.name, bao_root);
            modules.push(IndexedModuleDoc {
                module_key: hex::encode(Sha256::digest(key_input.as_bytes())),
                module_name: m.name.clone(),
                layout: match m.layout {
                    ModuleLayout::Plain => IndexedModuleLayout::Plain,
                    ModuleLayout::WithSidecars => IndexedModuleLayout::WithSidecars,
                },
                packfile_offset: olean.offset,
                public_olean_bytes: olean.raw_len,
                source_bytes,
                median_compile_ms: compile_ms,
                median_peak_rss_mb: peak_rss_mb,
                expected_file_digests: digests,
                depends_on,
                source_sha256,
                source_text,
            });
        }
        StrategyBIndexDoc {
            schema: STRATEGY_B_INDEX_SCHEMA.to_owned(),
            environment_id: env_id.to_owned(),
            pack_id: pack.manifest.pack_id.clone(),
            toolchain: pack.manifest.toolchain.clone(),
            epoch: pack.manifest.epoch,
            bao_root_hash: bao_root,
            lcas_len: pack.manifest.lcas_len,
            r2_object_url: Some(format!(
                "https://packs.example.org/{}.lcas",
                pack.manifest.pack_id
            )),
            modules,
        }
    }

    fn sample_payload(
        required_modules: BTreeSet<String>,
        allowed_imports: BTreeSet<String>,
    ) -> LeanPayload {
        let mut imports = String::new();
        for m in &required_modules {
            imports.push_str(&format!("import {m}\n"));
        }
        let source = format!("{imports}theorem goal : True := trivial\n");
        let content_sha256 = hex::encode(Sha256::digest(source.as_bytes()));
        LeanPayload {
            request: Request {
                schema_version: SCHEMA_VERSION,
                request_id: "req-strategy-b-01".into(),
                project_id: "goldbach".into(),
                bench_id: "lean4".into(),
                manifest_version: "0.1.0".into(),
                work_id: "node-1".into(),
                work_version: 1,
                delivery_id: "del-1".into(),
                capability: "lean4:l1".into(),
                environment_id: ENV_ID.into(),
                content_sha256,
            },
            source,
            signatures: vec!["theorem goal : True".into()],
            allowed_imports: Some(allowed_imports),
            required_modules,
            target_module: None,
            allow_sorry: false,
            submitter_member_id: Some("submitter-a".into()),
        }
    }

    fn worker_profile() -> WorkerProfile {
        WorkerProfile {
            worker_id: WORKER_ID.into(),
            member_id: "worker-member-b".into(),
            display_name: Some("home-node".into()),
            memory_tier: MemoryTier::T2_32G,
            total_ram_mb: 32_768,
            sandbox_cap_ram_mb: 16_384,
            zram_cap_mb: 8_192,
            cpu_logical_cores: 8,
            nat_type: NatType::Cone,
            uplink_kbps: 30_000,
            isp_region_tag: "CN-East".into(),
            iroh_node_id: None,
        }
    }

    /// End-to-end integration test covering:
    /// - Real signed base & extension `.ltoc` packs (`pmev-cas::packfile::build_pack` + `sign_manifest`)
    /// - `StrategyBIndexDoc` JSON round-trip + `import_index_into_store` (`Store::import_verified_modules`)
    /// - `PackIndex::refresh` loading real signed manifests over loopback HTTP
    /// - `Scheduler::heartbeat` + `Scheduler::worker_has_key` reporting cached community files
    /// - `plan_dependencies` deciding:
    ///   - Base pack module (`Mathlib.Base`) skipped (satisfied by `base_packs`)
    ///   - Cheap-to-compile chain (`Community.LeafA` -> `Community.MidB`) emitted in topological order
    ///     in `compile_from_source_modules` with verified `.olean` BLAKE3 from `.ltoc`
    ///   - Slow (`Community.Slow`), heavy-RAM (`Community.Heavy`), and unmeasured (`Community.Unmeasured`)
    ///     emitted in `precompiled_modules`
    ///   - Already-cached (`Community.Cached`) STILL emitted in `precompiled_modules` with `Delivery::AlreadyCached`
    ///     so `LeanEngine::fetch` resolves it from local CAS without downloading
    /// - `assemble_with_dependencies` producing a wire JSON accepted by `ClaimAssignment::decode`!
    #[test]
    fn end_to_end_signed_ltoc_store_pack_index_scheduler_and_claim_assignment() {
        let dir = TempDir::new().unwrap();
        let store = Store::open(dir.path(), StoreOptions::default()).unwrap();

        let base_key = signing_key(1);
        let ext_key = signing_key(2);

        // 1. Build a signed base pack (`Mathlib.Base`).
        let base_olean = fake_olean(0, 64 * 1024, 1);
        let base_built = build_pack(
            &PackSpec {
                pack_id: "base-e1-0000",
                toolchain: TOOLCHAIN,
                epoch: 1,
                zstd_level: 3,
            },
            &[ModuleInput {
                name: "Mathlib.Base",
                layout: ModuleLayout::Plain,
                files: vec![FileInput {
                    kind: FileKind::Olean,
                    data: &base_olean,
                }],
            }],
            None,
        )
        .unwrap();
        let base_ltoc =
            sign_manifest(&base_built.manifest, std::slice::from_ref(&base_key)).unwrap();
        let base_url = serve_bytes(base_ltoc.clone());
        let base_ref = pack_ref(&base_built, base_url, base_ltoc.len() as u32);

        // 2. Build a signed extension pack containing 6 community modules (D7 sidecars included!).
        // Large enough (~3 MiB raw -> ~1.5 MiB zstd) so 1s compile exceeds 512 KiB/s threshold.
        let mut stride = 0u64;
        let mut next_blob = |len: usize, seed: u8| -> Vec<u8> {
            let blob = fake_olean(stride, len, seed);
            stride += (len as u64).next_multiple_of(64 * 1024) + 64 * 1024;
            blob
        };

        let leaf_a_o = next_blob(2 * 1024 * 1024, 11);
        let leaf_a_s = next_blob(128 * 1024, 12);
        let leaf_a_p = next_blob(512 * 1024, 13);

        let mid_b_o = next_blob(2 * 1024 * 1024, 21);
        let mid_b_s = next_blob(128 * 1024, 22);
        let mid_b_p = next_blob(512 * 1024, 23);

        let slow_o = next_blob(2 * 1024 * 1024, 31);
        let heavy_o = next_blob(2 * 1024 * 1024, 41);
        let unmeasured_o = next_blob(2 * 1024 * 1024, 51);
        let cached_o = next_blob(2 * 1024 * 1024, 61);
        let cached_s = next_blob(128 * 1024, 62);
        let cached_p = next_blob(256 * 1024, 63);

        let ext_built = build_pack(
            &PackSpec {
                pack_id: "community-e1-0000",
                toolchain: TOOLCHAIN,
                epoch: 1,
                zstd_level: 3,
            },
            &[
                ModuleInput {
                    name: "Community.LeafA",
                    layout: ModuleLayout::WithSidecars,
                    files: vec![
                        FileInput {
                            kind: FileKind::Olean,
                            data: &leaf_a_o,
                        },
                        FileInput {
                            kind: FileKind::OleanServer,
                            data: &leaf_a_s,
                        },
                        FileInput {
                            kind: FileKind::OleanPrivate,
                            data: &leaf_a_p,
                        },
                    ],
                },
                ModuleInput {
                    name: "Community.MidB",
                    layout: ModuleLayout::WithSidecars,
                    files: vec![
                        FileInput {
                            kind: FileKind::Olean,
                            data: &mid_b_o,
                        },
                        FileInput {
                            kind: FileKind::OleanServer,
                            data: &mid_b_s,
                        },
                        FileInput {
                            kind: FileKind::OleanPrivate,
                            data: &mid_b_p,
                        },
                    ],
                },
                ModuleInput {
                    name: "Community.Slow",
                    layout: ModuleLayout::Plain,
                    files: vec![FileInput {
                        kind: FileKind::Olean,
                        data: &slow_o,
                    }],
                },
                ModuleInput {
                    name: "Community.Heavy",
                    layout: ModuleLayout::Plain,
                    files: vec![FileInput {
                        kind: FileKind::Olean,
                        data: &heavy_o,
                    }],
                },
                ModuleInput {
                    name: "Community.Unmeasured",
                    layout: ModuleLayout::Plain,
                    files: vec![FileInput {
                        kind: FileKind::Olean,
                        data: &unmeasured_o,
                    }],
                },
                ModuleInput {
                    name: "Community.Cached",
                    layout: ModuleLayout::WithSidecars,
                    files: vec![
                        FileInput {
                            kind: FileKind::Olean,
                            data: &cached_o,
                        },
                        FileInput {
                            kind: FileKind::OleanServer,
                            data: &cached_s,
                        },
                        FileInput {
                            kind: FileKind::OleanPrivate,
                            data: &cached_p,
                        },
                    ],
                },
            ],
            None,
        )
        .unwrap();
        // Signed by extension key (allowed because none of Community.* is in BASE_NAMESPACES).
        let ext_ltoc = sign_manifest(&ext_built.manifest, std::slice::from_ref(&ext_key)).unwrap();
        let ext_url = serve_bytes(ext_ltoc.clone());
        let ext_ref = pack_ref(&ext_built, ext_url, ext_ltoc.len() as u32);

        // 3. Load both manifests into PackIndex.
        let trust = trust_store(&base_key, &ext_key);
        let pack_index = make_pack_index(trust);
        let refresh_envs = BTreeMap::from([(
            ENV_ID.to_owned(),
            EdgeEnvironment {
                toolchain: TOOLCHAIN.into(),
                base_packs: vec![base_ref.clone(), ext_ref.clone()],
                extension_packs: Vec::new(),
            },
        )]);
        assert_eq!(pack_index.refresh(&refresh_envs), 0);
        let verified_ext_manifest = pack_index.manifest(&ext_ref.bao_root).unwrap();

        // 4. Build offline Strategy-B index JSON, parse via ModuleIndexCatalog, and import into Store.
        let profiles = BTreeMap::from([
            ("Community.LeafA", (1_000, 512)), // fast & light -> CompileFromSource
            ("Community.MidB", (1_500, 768)),  // fast & light, depends on LeafA + Mathlib.Base
            ("Community.Slow", (20_000, 512)), // > 15s -> Precompiled (CompileTooSlow)
            ("Community.Heavy", (1_000, 8_192)), // > 4096 MB -> Precompiled (TooMuchMemory)
            ("Community.Unmeasured", (0, 0)),  // unmeasured -> Precompiled (Unmeasured)
            ("Community.Cached", (1_000, 512)), // all 3 D7 files cached -> AlreadyCached -> Precompiled
        ]);
        let sources = BTreeMap::from([
            (
                "Community.LeafA",
                (
                    "import Mathlib.Base\ntheorem leafA : True := trivial\n",
                    vec!["Mathlib.Base"],
                ),
            ),
            (
                "Community.MidB",
                (
                    "import Community.LeafA\nimport Mathlib.Base\ntheorem midB : True := leafA\n",
                    vec!["Community.LeafA", "Mathlib.Base"],
                ),
            ),
            (
                "Community.Slow",
                ("theorem slow : True := trivial\n", vec![]),
            ),
            (
                "Community.Heavy",
                ("theorem heavy : True := trivial\n", vec![]),
            ),
            (
                "Community.Unmeasured",
                ("theorem unmeasured : True := trivial\n", vec![]),
            ),
            (
                "Community.Cached",
                ("theorem cached : True := trivial\n", vec![]),
            ),
        ]);
        let index_doc = make_index_doc(&ext_built, ENV_ID, &profiles, &sources);
        let index_json = serde_json::to_vec_pretty(&index_doc).unwrap();
        let parsed_doc = ModuleIndexCatalog::parse_index_json(&index_json).unwrap();
        assert_eq!(
            import_index_into_store(&store, &parsed_doc, &verified_ext_manifest, None, true)
                .unwrap(),
            6
        );
        let catalog = ModuleIndexCatalog::from_json(&index_json).unwrap();

        // 5. Register worker in Store + Scheduler and report `Community.Cached`'s 3 D7 file keys via heartbeat.
        let environment = EdgeEnvironment {
            toolchain: TOOLCHAIN.into(),
            base_packs: vec![base_ref.clone()],
            extension_packs: Vec::new(),
        };
        let scheduler = Scheduler::new(
            store.clone(),
            &BTreeMap::from([(ENV_ID.to_owned(), environment.clone())]),
            Arc::new(|| 1_000),
            Arc::new(|buf| {
                buf.fill(7);
                true
            }),
        );
        let profile = worker_profile();
        store.register_worker(profile.clone(), 1_000).unwrap();

        let cached_entry = verified_ext_manifest.module("Community.Cached").unwrap();
        let cached_keys: Vec<u64> = cached_entry
            .files
            .iter()
            .map(|f| digest_key(f.hash.as_bytes()))
            .collect();
        assert_eq!(cached_keys.len(), 3);

        let baseline_filter = BaselineFilter::build(&cached_keys).unwrap();
        let hb = HeartbeatRequest {
            protocol_version: EDGE_PROTOCOL_VERSION,
            worker_id: WORKER_ID.into(),
            free_ram_mb: 24_000,
            sandbox_slots_free: 4,
            p2p: P2pStatus {
                iroh_node_id: None,
                listen_port: None,
                nat_type: NatType::Cone,
                uplink_kbps: 30_000,
                upload_limit_kbps: 0,
            },
            cache: CacheReport {
                incarnation: 1,
                delta_seq: 0,
                delta_added: Vec::new(),
                delta_evicted: Vec::new(),
                baseline: Some(BaselineDigest {
                    generation: 1,
                    covers_seq: 0,
                    filter_b64: STANDARD.encode(baseline_filter.encode()),
                }),
            },
            profile: Some(NodeProfile {
                display_name: Some("home-node".into()),
                client_version: "0.1.0".into(),
                memory_tier: MemoryTier::T2_32G,
                total_ram_mb: 32_768,
                sandbox_cap_ram_mb: 16_384,
                zram_cap_mb: 8_192,
                cpu_logical_cores: 8,
                isp_region_tag: "CN-East".into(),
            }),
            custody_response: None,
            trust_root_version: Some(1),
        };
        scheduler.heartbeat(false, &hb).unwrap();
        for &k in &cached_keys {
            assert!(scheduler.worker_has_key(WORKER_ID, k));
        }

        // 6. Plan dependencies for a job requiring MidB (which pulls LeafA + Mathlib.Base),
        //    Slow, Heavy, Unmeasured, Cached, and Mathlib.Base directly.
        let required: BTreeSet<String> = [
            "Mathlib.Base",
            "Community.MidB",
            "Community.Slow",
            "Community.Heavy",
            "Community.Unmeasured",
            "Community.Cached",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        let req = PlanRequest {
            store: &store,
            environment_id: ENV_ID,
            environment: &environment,
            extension_packs: std::slice::from_ref(&ext_ref),
            required_modules: &required,
            pack_index: Some(&pack_index),
            catalog: Some(&catalog),
            policy: ArtifactFetchPolicy::default(),
            allow_source_compile: true,
        };
        let resolved =
            plan_dependencies(&req, |key| scheduler.worker_has_key(WORKER_ID, key)).unwrap();

        // Check `compile_from_source_modules` topological order: LeafA MUST come before MidB!
        let source_names: Vec<&str> = resolved
            .compile_from_source_modules
            .iter()
            .map(|m| m.module.as_str())
            .collect();
        assert_eq!(source_names, vec!["Community.LeafA", "Community.MidB"]);
        // Verify expected_public_olean_blake3 matches signed `.ltoc` exactly.
        let leaf_expected = verified_ext_manifest
            .module("Community.LeafA")
            .unwrap()
            .files
            .iter()
            .find(|f| f.kind == FileKind::Olean)
            .unwrap()
            .hash
            .to_hex()
            .to_string();
        assert_eq!(
            resolved.compile_from_source_modules[0].expected_public_olean_blake3,
            leaf_expected
        );

        // Check `precompiled_modules` contains Slow, Heavy, Unmeasured, AND Cached (NOT Mathlib.Base!).
        let precompiled_names: BTreeSet<&str> = resolved
            .precompiled_modules
            .iter()
            .map(|m| m.module.as_str())
            .collect();
        assert_eq!(
            precompiled_names,
            BTreeSet::from([
                "Community.Slow",
                "Community.Heavy",
                "Community.Unmeasured",
                "Community.Cached",
            ])
        );

        // Check exact `ArtifactFetchPolicy` reasons recorded.
        let by_mod: BTreeMap<&str, &ModuleDecisionRecord> = resolved
            .decisions
            .iter()
            .map(|d| (d.module.as_str(), d))
            .collect();
        assert_eq!(
            by_mod["Community.LeafA"].delivery,
            Delivery::CompileFromSource
        );
        assert_eq!(
            by_mod["Community.MidB"].delivery,
            Delivery::CompileFromSource
        );
        assert_eq!(by_mod["Community.Slow"].reason, Reason::CompileTooSlow);
        assert_eq!(by_mod["Community.Heavy"].reason, Reason::TooMuchMemory);
        assert_eq!(by_mod["Community.Unmeasured"].reason, Reason::Unmeasured);
        assert_eq!(by_mod["Community.Cached"].delivery, Delivery::AlreadyCached);
        assert_eq!(by_mod["Community.Cached"].reason, Reason::Complete);
        assert_eq!(by_mod["Community.Cached"].missing_zst_bytes, 0);

        // 7. Enqueue + claim a real job and verify `assemble_with_dependencies` produces
        //    a valid `ClaimAssignment` accepted by `ClaimAssignment::decode`!
        let allowed_imports = required.clone();
        let payload = sample_payload(required, allowed_imports);
        store
            .enqueue(
                NewJob {
                    lane_id: "lane-l1".into(),
                    payload: payload.clone(),
                    request_envelope: None,
                    schedule: JobSchedule::default(),
                },
                1_000,
            )
            .unwrap();
        let claimed = store
            .claim(
                ClaimFilter {
                    lane_id: "lane-l1".into(),
                    worker_id: WORKER_ID.into(),
                    capabilities: vec!["lean4:l1".into()],
                    ip_prefix_16: "198.51".into(),
                    environment_ids: vec![ENV_ID.into()],
                    start_ttl_ms: 120_000,
                    trusted: false,
                    memory_cap_mb: 16_384,
                    request_id: None,
                },
                1_000,
            )
            .unwrap()
            .expect("job should be claimed");

        let handle = format!("job-{}", "a".repeat(48));
        // Without a resolved plan, non-empty required_modules is still refused!
        assert_eq!(
            assemble_with_dependencies(
                &claimed,
                handle.clone(),
                &payload,
                &environment,
                &profile,
                16_384,
                None,
            ),
            Err(Refusal::Fault("dependency_unavailable".into()))
        );

        // With the Strategy-B plan, `ClaimAssignment::decode` succeeds and preserves order!
        let wire = assemble_with_dependencies(
            &claimed,
            handle,
            &payload,
            &environment,
            &profile,
            16_384,
            Some(resolved),
        )
        .unwrap();
        let decoded = ClaimAssignment::decode(&wire).unwrap();
        assert_eq!(decoded.dependency_plan.base_packs.len(), 1);
        assert_eq!(decoded.dependency_plan.precompiled_modules.len(), 4);
        assert_eq!(decoded.dependency_plan.compile_from_source_modules.len(), 2);
        assert_eq!(
            decoded.dependency_plan.compile_from_source_modules[0].module,
            "Community.LeafA"
        );
        assert_eq!(
            decoded.dependency_plan.compile_from_source_modules[1].module,
            "Community.MidB"
        );
    }

    #[test]
    fn missing_module_cycle_and_excessive_depth_fail_closed() {
        let dir = TempDir::new().unwrap();
        let store = Store::open(dir.path(), StoreOptions::default()).unwrap();

        let base_key = signing_key(1);
        let ext_key = signing_key(2);
        let blob_a = fake_olean(0, 64 * 1024, 3);
        let blob_b = fake_olean(128 * 1024, 64 * 1024, 4);
        let ext_built = build_pack(
            &PackSpec {
                pack_id: "comm-0001",
                toolchain: TOOLCHAIN,
                epoch: 1,
                zstd_level: 3,
            },
            &[
                ModuleInput {
                    name: "Community.A",
                    layout: ModuleLayout::Plain,
                    files: vec![FileInput {
                        kind: FileKind::Olean,
                        data: &blob_a,
                    }],
                },
                ModuleInput {
                    name: "Community.B",
                    layout: ModuleLayout::Plain,
                    files: vec![FileInput {
                        kind: FileKind::Olean,
                        data: &blob_b,
                    }],
                },
            ],
            None,
        )
        .unwrap();
        let ext_ltoc = sign_manifest(&ext_built.manifest, std::slice::from_ref(&ext_key)).unwrap();
        let ext_url = serve_bytes(ext_ltoc.clone());
        let ext_ref = pack_ref(&ext_built, ext_url, ext_ltoc.len() as u32);

        let pack_index = make_pack_index(trust_store(&base_key, &ext_key));
        let environment = EdgeEnvironment {
            toolchain: TOOLCHAIN.into(),
            base_packs: vec![ext_ref.clone()],
            extension_packs: Vec::new(),
        };
        assert_eq!(
            pack_index.refresh(&BTreeMap::from([(ENV_ID.to_owned(), environment.clone())])),
            0
        );
        let manifest = pack_index.manifest(&ext_ref.bao_root).unwrap();

        // Import Community.A and Community.B with a cycle A -> B -> A.
        let doc = make_index_doc(
            &ext_built,
            ENV_ID,
            &BTreeMap::from([("Community.A", (1_000, 512)), ("Community.B", (1_000, 512))]),
            &BTreeMap::from([
                ("Community.A", ("import Community.B\n", vec!["Community.B"])),
                ("Community.B", ("import Community.A\n", vec!["Community.A"])),
            ]),
        );
        import_index_into_store(&store, &doc, &manifest, None, true).unwrap();
        let mut catalog = ModuleIndexCatalog::new();
        catalog.register_doc(&doc).unwrap();

        // Use an environment whose base_packs does NOT carry Community.* so they are resolved as community modules.
        let empty_base_env = EdgeEnvironment {
            toolchain: TOOLCHAIN.into(),
            base_packs: Vec::new(),
            extension_packs: Vec::new(),
        };

        // 1. Missing module -> DependencyUnavailable.
        let missing_req = PlanRequest {
            store: &store,
            environment_id: ENV_ID,
            environment: &empty_base_env,
            extension_packs: std::slice::from_ref(&ext_ref),
            required_modules: &BTreeSet::from(["Community.DoesNotExist".to_owned()]),
            pack_index: Some(&pack_index),
            catalog: Some(&catalog),
            policy: ArtifactFetchPolicy::default(),
            allow_source_compile: true,
        };
        assert!(matches!(
            plan_dependencies(&missing_req, |_| false),
            Err(StrategyBError::DependencyUnavailable(_))
        ));

        // 2. Cycle A -> B -> A -> DependencyUnavailable.
        let cycle_req = PlanRequest {
            required_modules: &BTreeSet::from(["Community.A".to_owned()]),
            ..missing_req
        };
        let err = plan_dependencies(&cycle_req, |_| false).unwrap_err();
        assert!(
            err.to_string().contains("cycle"),
            "expected cycle error, got: {err}"
        );

        // 3. Depth > MAX_DEPENDENCY_DEPTH (1025-node chain) -> DependencyUnavailable.
        let mut deep_artifacts = BTreeMap::new();
        let mut deep_edges = BTreeMap::new();
        let count = MAX_DEPENDENCY_DEPTH + 1;
        for i in 0..count {
            let name = format!("Chain.M{i}");
            let deps = if i + 1 < count {
                vec![format!("Chain.M{}", i + 1)]
            } else {
                Vec::new()
            };
            deep_artifacts.insert(
                name.clone(),
                ModuleArtifact {
                    module_key: format!("{i:064x}"),
                    module_name: name.clone(),
                    environment_id: ENV_ID.into(),
                    source_zst_bytes: 100,
                    public_olean_bytes: 1000,
                    bao_root_hash: "a".repeat(64),
                    packfile: Some(("comm-0001".into(), 0)),
                    r2_object_url: "https://packs.example.org/comm-0001.lcas".into(),
                    median_compile_ms: 100,
                    median_peak_rss_mb: 128,
                },
            );
            deep_edges.insert(name, deps);
        }
        let err = topological_sort(&deep_artifacts, &deep_edges).unwrap_err();
        assert!(
            err.to_string().contains("depth"),
            "expected depth error, got: {err}"
        );

        // Exact boundary (MAX_DEPENDENCY_DEPTH nodes) succeeds and is strictly topological.
        deep_artifacts.remove(&format!("Chain.M{}", MAX_DEPENDENCY_DEPTH));
        deep_edges.insert(format!("Chain.M{}", MAX_DEPENDENCY_DEPTH - 1), Vec::new());
        deep_edges.remove(&format!("Chain.M{}", MAX_DEPENDENCY_DEPTH));
        let ok_order = topological_sort(&deep_artifacts, &deep_edges).unwrap();
        assert_eq!(ok_order.len(), MAX_DEPENDENCY_DEPTH);
        assert_eq!(
            ok_order.first().unwrap(),
            &format!("Chain.M{}", MAX_DEPENDENCY_DEPTH - 1)
        );
        assert_eq!(ok_order.last().unwrap(), "Chain.M0");
    }

    #[test]
    fn missing_source_or_unloaded_manifest_safely_falls_back_to_precompiled() {
        let dir = TempDir::new().unwrap();
        let store = Store::open(dir.path(), StoreOptions::default()).unwrap();

        let base_key = signing_key(1);
        let ext_key = signing_key(2);
        let blob = fake_olean(0, 2 * 1024 * 1024, 9);
        let ext_built = build_pack(
            &PackSpec {
                pack_id: "comm-fallback",
                toolchain: TOOLCHAIN,
                epoch: 1,
                zstd_level: 3,
            },
            &[ModuleInput {
                name: "Community.NoSource",
                layout: ModuleLayout::Plain,
                files: vec![FileInput {
                    kind: FileKind::Olean,
                    data: &blob,
                }],
            }],
            None,
        )
        .unwrap();
        let ext_ltoc = sign_manifest(&ext_built.manifest, std::slice::from_ref(&ext_key)).unwrap();
        let ext_url = serve_bytes(ext_ltoc.clone());
        let ext_ref = pack_ref(&ext_built, ext_url, ext_ltoc.len() as u32);

        let pack_index = make_pack_index(trust_store(&base_key, &ext_key));
        let refresh_env = EdgeEnvironment {
            toolchain: TOOLCHAIN.into(),
            base_packs: vec![ext_ref.clone()],
            extension_packs: Vec::new(),
        };
        assert_eq!(
            pack_index.refresh(&BTreeMap::from([(ENV_ID.to_owned(), refresh_env)])),
            0
        );
        let manifest = pack_index.manifest(&ext_ref.bao_root).unwrap();

        // Cheap compile profile, but NO source_text supplied in catalog.
        let doc = make_index_doc(
            &ext_built,
            ENV_ID,
            &BTreeMap::from([("Community.NoSource", (1_000, 512))]),
            &BTreeMap::new(),
        );
        import_index_into_store(&store, &doc, &manifest, None, true).unwrap();

        let env = EdgeEnvironment {
            toolchain: TOOLCHAIN.into(),
            base_packs: Vec::new(),
            extension_packs: Vec::new(),
        };
        let req = PlanRequest {
            store: &store,
            environment_id: ENV_ID,
            environment: &env,
            extension_packs: std::slice::from_ref(&ext_ref),
            required_modules: &BTreeSet::from(["Community.NoSource".to_owned()]),
            pack_index: Some(&pack_index),
            catalog: None,
            policy: ArtifactFetchPolicy::default(),
            allow_source_compile: true,
        };
        let resolved = plan_dependencies(&req, |_| false).unwrap();
        assert!(resolved.compile_from_source_modules.is_empty());
        assert_eq!(resolved.precompiled_modules.len(), 1);
        assert_eq!(resolved.precompiled_modules[0].module, "Community.NoSource");
        assert!(resolved.decisions[0].fell_back_to_precompiled);

        // Also with `pack_index: None` -> Unmeasured -> safely Precompiled.
        let req_no_index = PlanRequest {
            pack_index: None,
            ..req
        };
        let resolved_no_index = plan_dependencies(&req_no_index, |_| false).unwrap();
        assert!(resolved_no_index.compile_from_source_modules.is_empty());
        assert_eq!(resolved_no_index.precompiled_modules.len(), 1);
        assert_eq!(resolved_no_index.decisions[0].reason, Reason::Unmeasured);
    }

    #[test]
    fn pack_not_in_allowed_environment_packs_is_rejected() {
        let dir = TempDir::new().unwrap();
        let store = Store::open(dir.path(), StoreOptions::default()).unwrap();
        let base_key = signing_key(1);
        let ext_key = signing_key(2);
        let blob = fake_olean(0, 64 * 1024, 5);
        let ext_built = build_pack(
            &PackSpec {
                pack_id: "unlisted-pack",
                toolchain: TOOLCHAIN,
                epoch: 1,
                zstd_level: 3,
            },
            &[ModuleInput {
                name: "Community.Secret",
                layout: ModuleLayout::Plain,
                files: vec![FileInput {
                    kind: FileKind::Olean,
                    data: &blob,
                }],
            }],
            None,
        )
        .unwrap();
        let ext_ltoc = sign_manifest(&ext_built.manifest, std::slice::from_ref(&ext_key)).unwrap();
        let ext_url = serve_bytes(ext_ltoc.clone());
        let ext_ref = pack_ref(&ext_built, ext_url, ext_ltoc.len() as u32);
        let pack_index = make_pack_index(trust_store(&base_key, &ext_key));
        assert_eq!(
            pack_index.refresh(&BTreeMap::from([(
                ENV_ID.to_owned(),
                EdgeEnvironment {
                    toolchain: TOOLCHAIN.into(),
                    base_packs: vec![ext_ref.clone()],
                    extension_packs: Vec::new(),
                },
            )])),
            0
        );
        let manifest = pack_index.manifest(&ext_ref.bao_root).unwrap();
        let doc = make_index_doc(&ext_built, ENV_ID, &BTreeMap::new(), &BTreeMap::new());
        import_index_into_store(&store, &doc, &manifest, None, true).unwrap();

        let env = EdgeEnvironment {
            toolchain: TOOLCHAIN.into(),
            base_packs: Vec::new(),
            extension_packs: Vec::new(),
        };
        let req = PlanRequest {
            store: &store,
            environment_id: ENV_ID,
            environment: &env,
            extension_packs: &[], // NOT allowed!
            required_modules: &BTreeSet::from(["Community.Secret".to_owned()]),
            pack_index: Some(&pack_index),
            catalog: None,
            policy: ArtifactFetchPolicy::default(),
            allow_source_compile: true,
        };
        assert!(matches!(
            plan_dependencies(&req, |_| false),
            Err(StrategyBError::DependencyUnavailable(_))
        ));
    }

    #[test]
    fn import_rejects_tampered_file_digests_and_mismatched_source_sha256() {
        let dir = TempDir::new().unwrap();
        let store = Store::open(dir.path(), StoreOptions::default()).unwrap();
        let base_key = signing_key(1);
        let ext_key = signing_key(2);
        let olean = fake_olean(0, 64 * 1024, 7);
        let server = fake_olean(128 * 1024, 64 * 1024, 8);
        let private = fake_olean(256 * 1024, 64 * 1024, 9);
        let ext_built = build_pack(
            &PackSpec {
                pack_id: "comm-d7",
                toolchain: TOOLCHAIN,
                epoch: 1,
                zstd_level: 3,
            },
            &[ModuleInput {
                name: "Community.SidecarMod",
                layout: ModuleLayout::WithSidecars,
                files: vec![
                    FileInput {
                        kind: FileKind::Olean,
                        data: &olean,
                    },
                    FileInput {
                        kind: FileKind::OleanServer,
                        data: &server,
                    },
                    FileInput {
                        kind: FileKind::OleanPrivate,
                        data: &private,
                    },
                ],
            }],
            None,
        )
        .unwrap();
        let ext_ltoc = sign_manifest(&ext_built.manifest, std::slice::from_ref(&ext_key)).unwrap();
        let ext_url = serve_bytes(ext_ltoc.clone());
        let ext_ref = pack_ref(&ext_built, ext_url, ext_ltoc.len() as u32);
        let pack_index = make_pack_index(trust_store(&base_key, &ext_key));
        assert_eq!(
            pack_index.refresh(&BTreeMap::from([(
                ENV_ID.to_owned(),
                EdgeEnvironment {
                    toolchain: TOOLCHAIN.into(),
                    base_packs: vec![ext_ref.clone()],
                    extension_packs: Vec::new(),
                },
            )])),
            0
        );
        let manifest = pack_index.manifest(&ext_ref.bao_root).unwrap();

        // 1. Tampered `.olean.private` hash rejected by D38 store check.
        let mut bad_private =
            make_index_doc(&ext_built, ENV_ID, &BTreeMap::new(), &BTreeMap::new());
        bad_private.modules[0]
            .expected_file_digests
            .insert(".olean.private".into(), "0".repeat(64));
        assert!(import_index_into_store(&store, &bad_private, &manifest, None, true).is_err());

        // 2. Omitting `.olean.private` on a `WithSidecars` module rejected by D7 check.
        let mut missing_private =
            make_index_doc(&ext_built, ENV_ID, &BTreeMap::new(), &BTreeMap::new());
        missing_private.modules[0]
            .expected_file_digests
            .remove(".olean.private");
        assert!(import_index_into_store(&store, &missing_private, &manifest, None, true).is_err());

        // 3. Mismatched `source_sha256` rejected during JSON parse.
        let mut bad_sha = make_index_doc(
            &ext_built,
            ENV_ID,
            &BTreeMap::new(),
            &BTreeMap::from([(
                "Community.SidecarMod",
                ("theorem x : True := trivial\n", vec![]),
            )]),
        );
        bad_sha.modules[0].source_sha256 = Some("f".repeat(64));
        let bad_json = serde_json::to_vec(&bad_sha).unwrap();
        assert!(ModuleIndexCatalog::parse_index_json(&bad_json).is_err());
    }

    #[test]
    fn grouped_d7_keeps_private_sidecar_and_bills_a_missing_follower_once() {
        use pmev_cas::packfile::{Codec, FileEntry, BASE_ALIGN};
        let mut entry = ModuleEntry {
            name: "Community.Group".into(),
            layout: ModuleLayout::WithSidecars,
            files: FileKind::ALL[..3]
                .iter()
                .enumerate()
                .map(|(i, &kind)| FileEntry {
                    kind,
                    codec: if i == 0 {
                        Codec::OleanzS11
                    } else {
                        Codec::OleanzGroupMember
                    },
                    offset: 0,
                    stored_len: if i == 0 { 2048 } else { 0 },
                    raw_len: 4096,
                    hash: pmev_cas::Hash::from_bytes([i as u8; 32]),
                    target_base_addr: BASE_WINDOW.start + i as u64 * BASE_ALIGN,
                })
                .collect(),
        };
        assert_eq!(
            verify_d7_manifest_entry(&entry).unwrap(),
            entry.files[0].hash.to_hex().to_string()
        );
        let missing = digest_key(entry.files[2].hash.as_bytes());
        let costs = file_costs(&entry, |key| key != missing);
        let decision = ArtifactFetchPolicy::default().decide(
            &CompileProfile {
                compile_ms: 1_000,
                peak_rss_mb: 512,
            },
            &costs,
        );
        assert_eq!(decision.missing_zst_bytes, 2048);
        assert_eq!(decision.missing_raw_bytes, 4096);
        assert_eq!(decision.decode_raw_bytes, 3 * 4096);
        entry.files.pop();
        assert!(verify_d7_manifest_entry(&entry).is_err());
    }

    #[test]
    fn whole_pack_bao_root_key_marks_all_module_files_already_cached() {
        let dir = TempDir::new().unwrap();
        let store = Store::open(dir.path(), StoreOptions::default()).unwrap();
        let base_key = signing_key(1);
        let ext_key = signing_key(2);
        let olean = fake_olean(0, 2 * 1024 * 1024, 15);
        let server = fake_olean(2 * 1024 * 1024 + 64 * 1024, 128 * 1024, 16);
        let private = fake_olean(3 * 1024 * 1024, 256 * 1024, 17);
        let ext_built = build_pack(
            &PackSpec {
                pack_id: "comm-whole-pack",
                toolchain: TOOLCHAIN,
                epoch: 1,
                zstd_level: 3,
            },
            &[ModuleInput {
                name: "Community.InWholePack",
                layout: ModuleLayout::WithSidecars,
                files: vec![
                    FileInput {
                        kind: FileKind::Olean,
                        data: &olean,
                    },
                    FileInput {
                        kind: FileKind::OleanServer,
                        data: &server,
                    },
                    FileInput {
                        kind: FileKind::OleanPrivate,
                        data: &private,
                    },
                ],
            }],
            None,
        )
        .unwrap();
        let ext_ltoc = sign_manifest(&ext_built.manifest, std::slice::from_ref(&ext_key)).unwrap();
        let ext_url = serve_bytes(ext_ltoc.clone());
        let ext_ref = pack_ref(&ext_built, ext_url, ext_ltoc.len() as u32);

        let pack_index = make_pack_index(trust_store(&base_key, &ext_key));
        assert_eq!(
            pack_index.refresh(&BTreeMap::from([(
                ENV_ID.to_owned(),
                EdgeEnvironment {
                    toolchain: TOOLCHAIN.into(),
                    base_packs: vec![ext_ref.clone()],
                    extension_packs: Vec::new(),
                },
            )])),
            0
        );
        let manifest = pack_index.manifest(&ext_ref.bao_root).unwrap();
        let doc = make_index_doc(
            &ext_built,
            ENV_ID,
            &BTreeMap::from([("Community.InWholePack", (1_000, 512))]),
            &BTreeMap::from([(
                "Community.InWholePack",
                ("theorem wp : True := trivial\n", vec![]),
            )]),
        );
        let index_path = dir.path().join("index.json");
        std::fs::write(&index_path, serde_json::to_vec_pretty(&doc).unwrap()).unwrap();
        let loaded = ModuleIndexCatalog::load_index_file(&index_path).unwrap();
        import_index_into_store(&store, &loaded, &manifest, None, true).unwrap();
        let mut catalog = ModuleIndexCatalog::new();
        catalog.register_doc(&loaded).unwrap();

        let pack_key = module_key64(&ext_ref.bao_root).unwrap();
        let env = EdgeEnvironment {
            toolchain: TOOLCHAIN.into(),
            base_packs: Vec::new(),
            extension_packs: Vec::new(),
        };
        let req = PlanRequest {
            store: &store,
            environment_id: ENV_ID,
            environment: &env,
            extension_packs: std::slice::from_ref(&ext_ref),
            required_modules: &BTreeSet::from(["Community.InWholePack".to_owned()]),
            pack_index: Some(&pack_index),
            catalog: Some(&catalog),
            policy: ArtifactFetchPolicy::default(),
            allow_source_compile: true,
        };
        // Worker only reported the whole pack's bao_root key (not individual file keys).
        let resolved = plan_dependencies(&req, |k| k == pack_key).unwrap();
        assert!(resolved.compile_from_source_modules.is_empty());
        assert_eq!(resolved.precompiled_modules.len(), 1);
        assert_eq!(resolved.decisions[0].delivery, Delivery::AlreadyCached);
        assert_eq!(resolved.decisions[0].reason, Reason::Complete);
        assert_eq!(resolved.decisions[0].missing_zst_bytes, 0);
    }

    #[test]
    fn required_modules_all_in_base_packs_resolve_empty_and_encode_cleanly() {
        let dir = TempDir::new().unwrap();
        let store = Store::open(dir.path(), StoreOptions::default()).unwrap();
        let base_key = signing_key(1);
        let ext_key = signing_key(2);
        let base_olean = fake_olean(0, 64 * 1024, 2);
        let base_built = build_pack(
            &PackSpec {
                pack_id: "base-only-0000",
                toolchain: TOOLCHAIN,
                epoch: 1,
                zstd_level: 3,
            },
            &[ModuleInput {
                name: "Mathlib.OnlyBase",
                layout: ModuleLayout::Plain,
                files: vec![FileInput {
                    kind: FileKind::Olean,
                    data: &base_olean,
                }],
            }],
            None,
        )
        .unwrap();
        let base_ltoc =
            sign_manifest(&base_built.manifest, std::slice::from_ref(&base_key)).unwrap();
        let base_url = serve_bytes(base_ltoc.clone());
        let base_ref = pack_ref(&base_built, base_url, base_ltoc.len() as u32);
        let environment = EdgeEnvironment {
            toolchain: TOOLCHAIN.into(),
            base_packs: vec![base_ref],
            extension_packs: Vec::new(),
        };
        let pack_index = make_pack_index(trust_store(&base_key, &ext_key));
        assert_eq!(
            pack_index.refresh(&BTreeMap::from([(ENV_ID.to_owned(), environment.clone())])),
            0
        );

        let required = BTreeSet::from(["Mathlib.OnlyBase".to_owned()]);
        let req = PlanRequest {
            store: &store,
            environment_id: ENV_ID,
            environment: &environment,
            extension_packs: &[],
            required_modules: &required,
            pack_index: Some(&pack_index),
            catalog: None,
            policy: ArtifactFetchPolicy::default(),
            allow_source_compile: true,
        };
        let resolved = plan_dependencies(&req, |_| false).unwrap();
        assert!(resolved.precompiled_modules.is_empty());
        assert!(resolved.compile_from_source_modules.is_empty());
        assert!(resolved.decisions.is_empty());

        let profile = worker_profile();
        store.register_worker(profile.clone(), 1_000).unwrap();
        let payload = sample_payload(required.clone(), required);
        store
            .enqueue(
                NewJob {
                    lane_id: "lane-l1".into(),
                    payload: payload.clone(),
                    request_envelope: None,
                    schedule: JobSchedule::default(),
                },
                1_000,
            )
            .unwrap();
        let claimed = store
            .claim(
                ClaimFilter {
                    lane_id: "lane-l1".into(),
                    worker_id: WORKER_ID.into(),
                    capabilities: vec!["lean4:l1".into()],
                    ip_prefix_16: "198.51".into(),
                    environment_ids: vec![ENV_ID.into()],
                    start_ttl_ms: 120_000,
                    trusted: false,
                    memory_cap_mb: 16_384,
                    request_id: None,
                },
                1_000,
            )
            .unwrap()
            .unwrap();
        let wire = assemble_with_dependencies(
            &claimed,
            format!("job-{}", "b".repeat(48)),
            &payload,
            &environment,
            &profile,
            16_384,
            Some(resolved),
        )
        .unwrap();
        let decoded = ClaimAssignment::decode(&wire).unwrap();
        assert_eq!(decoded.dependency_plan.base_packs.len(), 1);
        assert!(decoded.dependency_plan.precompiled_modules.is_empty());
        assert!(decoded
            .dependency_plan
            .compile_from_source_modules
            .is_empty());
    }

    #[test]
    fn pending_catalog_module_returns_manifests_pending_until_synced_across_multipack() {
        let dir = TempDir::new().unwrap();
        let store = Store::open(&dir.path().join("store"), StoreOptions::default()).unwrap();
        let base_key = signing_key(41);
        let ext_key = signing_key(42);

        let base_olean = fake_olean(0, 64 * 1024, 10);
        let base_built = build_pack(
            &PackSpec {
                pack_id: "base-0000",
                toolchain: TOOLCHAIN,
                epoch: 1,
                zstd_level: 3,
            },
            &[ModuleInput {
                name: "Mathlib.Base",
                layout: ModuleLayout::Plain,
                files: vec![FileInput {
                    kind: FileKind::Olean,
                    data: &base_olean,
                }],
            }],
            None,
        )
        .unwrap();
        let base_ltoc =
            sign_manifest(&base_built.manifest, std::slice::from_ref(&base_key)).unwrap();
        let base_url = serve_bytes(base_ltoc.clone());
        let base_ref = pack_ref(&base_built, base_url, base_ltoc.len() as u32);

        let dep_olean = fake_olean(64 * 1024, 64 * 1024, 20);
        let ext0_built = build_pack(
            &PackSpec {
                pack_id: "ext-0000",
                toolchain: TOOLCHAIN,
                epoch: 2,
                zstd_level: 3,
            },
            &[ModuleInput {
                name: "Conjectures.Bsd.Dep",
                layout: ModuleLayout::Plain,
                files: vec![FileInput {
                    kind: FileKind::Olean,
                    data: &dep_olean,
                }],
            }],
            None,
        )
        .unwrap();
        let ext0_ltoc =
            sign_manifest(&ext0_built.manifest, std::slice::from_ref(&ext_key)).unwrap();
        let ext0_url = serve_bytes(ext0_ltoc.clone());
        let ext0_ref = pack_ref(&ext0_built, ext0_url, ext0_ltoc.len() as u32);

        let top_olean = fake_olean(128 * 1024, 64 * 1024, 30);
        let ext1_built = build_pack(
            &PackSpec {
                pack_id: "ext-0001",
                toolchain: TOOLCHAIN,
                epoch: 2,
                zstd_level: 3,
            },
            &[ModuleInput {
                name: "Conjectures.Bsd.Top",
                layout: ModuleLayout::Plain,
                files: vec![FileInput {
                    kind: FileKind::Olean,
                    data: &top_olean,
                }],
            }],
            None,
        )
        .unwrap();
        let ext1_ltoc =
            sign_manifest(&ext1_built.manifest, std::slice::from_ref(&ext_key)).unwrap();
        let ext1_url = serve_bytes(ext1_ltoc.clone());
        let ext1_ref = pack_ref(&ext1_built, ext1_url, ext1_ltoc.len() as u32);

        let environment = EdgeEnvironment {
            toolchain: TOOLCHAIN.into(),
            base_packs: vec![base_ref],
            extension_packs: vec![ext0_ref.clone(), ext1_ref.clone()],
        };
        let envs = BTreeMap::from([(ENV_ID.to_owned(), environment.clone())]);

        let doc0 = make_index_doc(&ext0_built, ENV_ID, &BTreeMap::new(), &BTreeMap::new());
        let doc1 = make_index_doc(
            &ext1_built,
            ENV_ID,
            &BTreeMap::new(),
            &BTreeMap::from([(
                "Conjectures.Bsd.Top",
                (
                    "import Conjectures.Bsd.Dep\nimport Mathlib.Base\n",
                    vec!["Conjectures.Bsd.Dep", "Mathlib.Base"],
                ),
            )]),
        );
        let mut catalog = ModuleIndexCatalog::new();
        catalog.register_doc(&doc0).unwrap();
        catalog.register_doc(&doc1).unwrap();

        let pack_index = make_pack_index(trust_store(&base_key, &ext_key));
        assert_eq!(pack_index.refresh(&envs), 0);

        // Before `sync_module_indexes` imports into store, a known catalog module returns
        // `ManifestsPending` instead of permanently failing with `DependencyUnavailable`.
        let req = PlanRequest {
            store: &store,
            environment_id: ENV_ID,
            environment: &environment,
            extension_packs: &environment.extension_packs,
            required_modules: &BTreeSet::from(["Conjectures.Bsd.Top".to_owned()]),
            pack_index: Some(&pack_index),
            catalog: Some(&catalog),
            policy: ArtifactFetchPolicy::default(),
            allow_source_compile: false,
        };
        assert!(matches!(
            plan_dependencies(&req, |_| false),
            Err(StrategyBError::ManifestsPending(_))
        ));

        // After `sync_module_indexes` reconciles both packs, transitive closure resolves
        // across both extension packs in topological order (`Dep` then `Top`).
        let mut synced = std::collections::HashSet::new();
        let mut reconciled = std::collections::HashSet::new();
        let (imported, pending) = crate::edge_api::sync_module_indexes(
            &pack_index,
            &store,
            &envs,
            &[doc0, doc1],
            &mut synced,
            &mut reconciled,
        );
        assert_eq!(imported, 2);
        assert_eq!(pending, 0);
        assert!(reconciled.contains(ENV_ID));

        let resolved = plan_dependencies(&req, |_| false).unwrap();
        let mods: Vec<(&str, &str)> = resolved
            .precompiled_modules
            .iter()
            .map(|m| (m.module.as_str(), m.pack.pack_id.as_str()))
            .collect();
        assert_eq!(
            mods,
            vec![
                ("Conjectures.Bsd.Dep", "ext-0000"),
                ("Conjectures.Bsd.Top", "ext-0001"),
            ]
        );
    }

    #[cfg(unix)]
    #[test]
    fn load_index_file_refuses_symlinks() {
        let dir = TempDir::new().unwrap();
        let real = dir.path().join("real.json");
        let link = dir.path().join("link.json");
        std::fs::write(&real, b"{}").unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(matches!(
            ModuleIndexCatalog::load_index_file(&link),
            Err(StrategyBError::DependencyUnavailable(_))
        ));
    }
}
