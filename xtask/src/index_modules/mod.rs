//! Offline Strategy-B module indexer (decisions D7, D13, D20, D38):
//!
//! ```text
//! cargo run -p xtask -- index-modules \
//!   --environment <id> \
//!   --pack-id <id> \
//!   --manifest <path/to/pack.ltoc> \
//!   --trust-root <path/to/trust_root.json> \
//!   --out <path/to/index.json> \
//!   [--source-dir <dir>] \
//!   [--profiles <path.tsv>] \
//!   [--r2-url <url> | --base-url <url>]
//! ```
//!
//! Verifies the signed `.ltoc` pack manifest against `--trust-root` (Ed25519
//! signatures, base/extension thresholds, reserved namespaces, D7 layout, and
//! contiguous/non-overlapping pack invariants) without depending on any internal
//! workspace crate (preserving `xtask check-layers`), extracts optional `.lean`
//! sources & `import` edges and offline compile profiles, and atomically writes
//! a portable `pmev-module-index-v1` JSON document for server import into
//! `pmev-store::Store::import_verified_modules`.

mod cli;
mod files;
mod inputs;
mod manifest;
#[cfg(test)]
mod tests;
mod trust;

pub use cli::main;
pub use inputs::{extract_lean_imports, parse_profiles_tsv};

use files::{read_regular_no_symlink, write_atomic_no_symlink};
use inputs::read_module_source;
use manifest::{FileKind, ModuleLayout};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use trust::read_trust_root;
use url::Url;

pub const STRATEGY_B_INDEX_SCHEMA: &str = "pmev-module-index-v1";

const MAX_KEYS: usize = 16;
const MAX_TOC_LEN: usize = 8 * 1024 * 1024;
const MAX_IDENTIFIER_LEN: usize = 128;
const MAX_MODULE_NAME: usize = 256;
const MAX_URL_BYTES: usize = 2_048;
const MAX_OUT_JSON_BYTES: u64 = 64 * 1024 * 1024;

type Result<T> = std::result::Result<T, String>;

// ----------------------------------------------------------------- JSON output model

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IndexedModuleLayout {
    Plain,
    WithSidecars,
}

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

pub struct IndexConfig<'a> {
    pub environment_id: &'a str,
    pub pack_id: &'a str,
    pub manifest_path: &'a Path,
    pub trust_root_path: &'a Path,
    pub source_dir: Option<&'a Path>,
    pub omit_source_text: bool,
    pub profiles_path: Option<&'a Path>,
    pub r2_object_url: Option<&'a str>,
}

/// Verify the signed `.ltoc` manifest against `trust_root_path`, merge optional
/// `.lean` sources and compile profiles, and build the verified [`StrategyBIndexDoc`].
pub fn build_module_index(cfg: &IndexConfig<'_>) -> Result<StrategyBIndexDoc> {
    if !is_valid_identifier(cfg.environment_id) {
        return Err(format!("invalid --environment `{}`", cfg.environment_id));
    }
    if !is_valid_identifier(cfg.pack_id) {
        return Err(format!("invalid --pack-id `{}`", cfg.pack_id));
    }
    if let Some(url) = cfg.r2_object_url {
        if !is_valid_artifact_url(url) {
            return Err(format!("invalid artifact URL `{url}`"));
        }
    }

    let trust = read_trust_root(cfg.trust_root_path)?;
    let ltoc_bytes = read_regular_no_symlink(cfg.manifest_path, MAX_TOC_LEN as u64)?;
    let manifest = trust.open_manifest(&ltoc_bytes)?;

    if manifest.pack_id != cfg.pack_id {
        return Err(format!(
            "signed manifest pack_id `{}` does not match --pack-id `{}`",
            manifest.pack_id, cfg.pack_id
        ));
    }
    if !is_valid_lean_toolchain(&manifest.toolchain) {
        return Err(format!(
            "signed manifest toolchain `{}` is not a valid Lean toolchain",
            manifest.toolchain
        ));
    }

    let profiles = match cfg.profiles_path {
        Some(path) => parse_profiles_tsv(path)?,
        None => BTreeMap::new(),
    };
    if let Some(dir) = cfg.source_dir {
        let meta = fs::symlink_metadata(dir)
            .map_err(|e| format!("--source-dir `{}`: {e}", dir.display()))?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(format!(
                "--source-dir `{}` must be a real directory (not a symlink)",
                dir.display()
            ));
        }
    }

    let bao_root_hex = hex::encode(manifest.lcas_root);
    let mut modules = Vec::with_capacity(manifest.modules.len());

    for entry in &manifest.modules {
        if !is_valid_module_name(&entry.name) {
            return Err(format!(
                "manifest module `{}` is not a valid Lean module name for Strategy-B indexing",
                entry.name
            ));
        }
        let olean = entry
            .files
            .iter()
            .find(|f| f.kind == FileKind::Olean)
            .ok_or_else(|| format!("module `{}` has no .olean file", entry.name))?;

        let mut expected_file_digests = BTreeMap::new();
        for file in &entry.files {
            expected_file_digests.insert(file.kind.extension().to_owned(), hex::encode(file.hash));
        }

        let (source_text, source_sha256, source_bytes, depends_on) = match cfg.source_dir {
            Some(dir) => match read_module_source(dir, &entry.name)? {
                Some(src) => {
                    let sha = hex::encode(Sha256::digest(src.as_bytes()));
                    let deps = extract_lean_imports(&src).map_err(|err| {
                        format!("module `{}` source import parse error: {err}", entry.name)
                    })?;
                    let len = src.len() as u64;
                    let text = (!cfg.omit_source_text).then_some(src);
                    (text, Some(sha), len, deps)
                }
                None => (None, None, 0, Vec::new()),
            },
            None => (None, None, 0, Vec::new()),
        };

        let (median_compile_ms, median_peak_rss_mb) =
            profiles.get(&entry.name).copied().unwrap_or((0, 0));

        let module_key = compute_module_key(
            cfg.environment_id,
            &manifest.toolchain,
            &manifest.pack_id,
            &bao_root_hex,
            &entry.name,
            &expected_file_digests,
            source_sha256.as_deref(),
        );

        modules.push(IndexedModuleDoc {
            module_key,
            module_name: entry.name.clone(),
            layout: match entry.layout {
                ModuleLayout::Plain => IndexedModuleLayout::Plain,
                ModuleLayout::WithSidecars => IndexedModuleLayout::WithSidecars,
            },
            packfile_offset: olean.offset,
            public_olean_bytes: olean.raw_len,
            source_bytes,
            median_compile_ms,
            median_peak_rss_mb,
            expected_file_digests,
            depends_on,
            source_sha256,
            source_text,
        });
    }

    // Deterministic output order by module_name.
    modules.sort_by(|a, b| a.module_name.cmp(&b.module_name));

    Ok(StrategyBIndexDoc {
        schema: STRATEGY_B_INDEX_SCHEMA.to_owned(),
        environment_id: cfg.environment_id.to_owned(),
        pack_id: manifest.pack_id,
        toolchain: manifest.toolchain,
        epoch: manifest.epoch,
        bao_root_hash: bao_root_hex,
        lcas_len: manifest.lcas_len,
        r2_object_url: cfg.r2_object_url.map(str::to_owned),
        modules,
    })
}

fn compute_module_key(
    environment_id: &str,
    toolchain: &str,
    pack_id: &str,
    bao_root_hex: &str,
    module_name: &str,
    file_digests: &BTreeMap<String, String>,
    source_sha256: Option<&str>,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"pmev-module-key-v1\n");
    for field in [
        environment_id,
        toolchain,
        pack_id,
        bao_root_hex,
        module_name,
    ] {
        hasher.update(field.as_bytes());
        hasher.update(b"\0");
    }
    for (ext, digest) in file_digests {
        hasher.update(ext.as_bytes());
        hasher.update(b"=");
        hasher.update(digest.as_bytes());
        hasher.update(b"\n");
    }
    hasher.update(b"\0");
    if let Some(sha) = source_sha256 {
        hasher.update(sha.as_bytes());
    }
    hex::encode(hasher.finalize())
}

pub fn write_index_json(path: &Path, doc: &StrategyBIndexDoc) -> Result<()> {
    let mut bytes = serde_json::to_vec_pretty(doc).map_err(|e| e.to_string())?;
    bytes.push(b'\n');
    if bytes.len() as u64 > MAX_OUT_JSON_BYTES {
        return Err(format!(
            "generated index JSON exceeds limit of {MAX_OUT_JSON_BYTES} bytes"
        ));
    }
    write_atomic_no_symlink(path, &bytes)
}

fn is_valid_identifier(value: &str) -> bool {
    (1..=MAX_IDENTIFIER_LEN).contains(&value.len())
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_:.".contains(&c))
}

fn is_valid_lean_toolchain(value: &str) -> bool {
    let number =
        |part: &str| (1..=6).contains(&part.len()) && part.bytes().all(|b| b.is_ascii_digit());
    let Some(version) = value.strip_prefix("leanprover/lean4:v") else {
        return false;
    };
    let (core, rc) = match version.split_once("-rc") {
        Some((core, rc)) => (core, Some(rc)),
        None => (version, None),
    };
    core.split('.').count() == 3 && core.split('.').all(number) && rc.is_none_or(number)
}

fn is_valid_module_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_MODULE_NAME
        && name.split('.').all(|part| {
            let mut bytes = part.bytes();
            bytes.next().is_some_and(|b| b.is_ascii_alphabetic())
                && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
        })
}

fn is_valid_artifact_url(value: &str) -> bool {
    if value.is_empty()
        || value.len() > MAX_URL_BYTES
        || !value.bytes().all(|b| b.is_ascii_graphic())
    {
        return false;
    }
    let (rest, needs_loopback) = match (
        value.strip_prefix("https://"),
        value.strip_prefix("http://"),
    ) {
        (Some(rest), _) => (rest, false),
        (_, Some(rest)) => (rest, true),
        _ => return false,
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.is_empty() || authority.contains(['@', '\\']) {
        return false;
    }
    let loopback = ["127.0.0.1", "[::1]"].into_iter().any(|host| {
        authority
            .strip_prefix(host)
            .is_some_and(|port| port.is_empty() || port.starts_with(':'))
    });
    if needs_loopback && !loopback {
        return false;
    }
    let Ok(parsed) = Url::parse(value) else {
        return false;
    };
    parsed.username().is_empty() && parsed.password().is_none() && parsed.host_str().is_some()
}
