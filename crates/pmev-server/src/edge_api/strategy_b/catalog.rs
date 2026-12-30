//! Offline module index validation, source catalog and verified store import.

use super::{read_regular_bounded, StrategyBError, ZSTD_LEVEL};
use pmev_cas::packfile::{FileKind, ModuleLayout, VerifiedManifest};
use pmev_contract::edge_v2::{MAX_EDGE_SOURCE_BYTES, MAX_PACK_BYTES};
use pmev_contract::lane::valid_module_name;
use pmev_contract::pm_v1::{is_valid_identifier, is_valid_lean_toolchain, is_valid_sha256_hex};
use pmev_store::{ManifestModuleDigests, ModuleArtifact, ModuleIndexEntry, Store};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// Schema version tag shared with `xtask index-modules`.
pub const STRATEGY_B_INDEX_SCHEMA: &str = "pmev-module-index-v1";

/// Maximum size of an offline Strategy-B index JSON file loaded by the server.
const MAX_INDEX_JSON_BYTES: u64 = 64 * 1024 * 1024;

/// Maximum modules permitted in a single offline index document.
const MAX_INDEX_MODULES: usize = 65_536;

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
