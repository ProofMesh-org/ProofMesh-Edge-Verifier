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

use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashSet};
#[cfg(unix)]
use std::fs::File;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};
use url::Url;

pub const STRATEGY_B_INDEX_SCHEMA: &str = "pmev-module-index-v1";

const TOC_MAGIC: [u8; 8] = *b"PMLTOC\0\x01";
const TOC_MAGIC_V2: [u8; 8] = *b"PMLTOC\0\x02";
const TOC_DOMAIN: &[u8] = b"pmev-ltoc-v1\n";
const TOC_DOMAIN_V2: &[u8] = b"pmev-ltoc-v2\n";
const MAX_KEYS: usize = 16;
const MAX_NAMESPACES: usize = 32;
const BASE_NAMESPACES: [&str; 5] = ["Init", "Std", "Lean", "Lake", "Mathlib"];

const PAGE: u64 = 4096;
const MAX_TOC_LEN: usize = 8 * 1024 * 1024;
const MAX_TRUST_FILE_BYTES: u64 = 256 * 1024;
const MAX_DICTIONARY_LEN: usize = 1024 * 1024;
const MAX_LCAS_LEN: u64 = 512 * 1024 * 1024;
const MAX_FILE_LEN: u64 = 256 * 1024 * 1024;
const MAX_GROUP_RAW_LEN: u64 = MAX_FILE_LEN;
const MAX_PACK_RAW_LEN: u64 = 2 * 1024 * 1024 * 1024;
const MAX_OLEANZ_GROUP_SEGS: usize = 3;
const BASE_WINDOW: Range<u64> = 0x10_0000_0000..0x70_0000_0000;
const BASE_ALIGN: u64 = 64 * 1024;
const FILE_RECORD: usize = 1 + 1 + 8 + 8 + 8 + 32 + 8;
const MIN_MODULE_RECORD: usize = 2 + 1 + 1 + 1 + FILE_RECORD;

const MAX_IDENTIFIER_LEN: usize = 128;
const MAX_MODULE_NAME: usize = 256;
const MAX_URL_BYTES: usize = 2_048;
const MAX_PROFILES_BYTES: u64 = 16 * 1024 * 1024;
const MAX_EDGE_SOURCE_BYTES: usize = 8 * 1024 * 1024;
const MAX_OUT_JSON_BYTES: u64 = 64 * 1024 * 1024;

const USAGE: &str = "\
usage: xtask index-modules [options]

  --environment <id>          Target environment id (required)
  --pack-id <id>              Expected pack_id matching the signed manifest (required)
  --manifest <path.ltoc>      Signed .ltoc pack manifest to verify (required)
  --trust-root <path.json>    Pack trust root JSON for Ed25519 verification (required)
  --out <path.json>           Output path for atomic verified JSON index (required)
  --source-dir <dir>          Optional directory of .lean sources for import edges & Strategy B
  --no-source-text            With --source-dir, record depends_on/source_sha256 without embedding source_text
  --profiles <path.tsv>       Optional TSV: module\\tcompile_ms\\tpeak_rss_mb
  --r2-url <url>              Optional .lcas object URL (mutually exclusive with --base-url)
  --base-url <url>            Optional base URL; derives <base-url>/<pack-id>.lcas";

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

// ----------------------------------------------------------------- CLI entry

pub fn main(args: Vec<String>) -> ExitCode {
    match run(args) {
        Ok(summary) => {
            println!("{summary}");
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("index-modules: {message}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: Vec<String>) -> Result<String> {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        return Err(USAGE.into());
    }
    let mut options = Options::parse(args.into_iter())?;
    if options.maybe("store-dir")?.is_some() {
        return Err(
            "--store-dir is not supported directly in xtask (xtask check-layers forbids workspace crate deps); write --out <path.json> and import it into pmev-store via pmev-server's strategy_b::import_index_into_store"
                .into(),
        );
    }
    let environment_id = options.one("environment")?;
    let pack_id = options.one("pack-id")?;
    let manifest_path = PathBuf::from(options.one("manifest")?);
    let trust_root_path = PathBuf::from(options.one("trust-root")?);
    let source_dir = options.maybe("source-dir")?.map(PathBuf::from);
    let omit_source_text = options.flag("no-source-text")?;
    let profiles_path = options.maybe("profiles")?.map(PathBuf::from);
    let r2_url = options.maybe("r2-url")?;
    let base_url = options.maybe("base-url")?;
    let out_path = options.maybe("out")?.map(PathBuf::from);
    options.finish()?;

    if omit_source_text && source_dir.is_none() {
        return Err("--no-source-text requires --source-dir".into());
    }

    let out_path = out_path.ok_or_else(|| format!("missing required option --out\n\n{USAGE}"))?;
    let resolved_r2_url = resolve_r2_url(r2_url.as_deref(), base_url.as_deref(), &pack_id)?;

    let doc = build_module_index(&IndexConfig {
        environment_id: &environment_id,
        pack_id: &pack_id,
        manifest_path: &manifest_path,
        trust_root_path: &trust_root_path,
        source_dir: source_dir.as_deref(),
        omit_source_text,
        profiles_path: profiles_path.as_deref(),
        r2_object_url: resolved_r2_url.as_deref(),
    })?;

    write_index_json(&out_path, &doc)?;
    Ok(format!(
        "index-modules: indexed {} modules from pack `{}` for `{}` -> {}",
        doc.modules.len(),
        doc.pack_id,
        doc.environment_id,
        out_path.display()
    ))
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

// ----------------------------------------------------------------- CLI options

struct Options(BTreeMap<String, Vec<String>>);

impl Options {
    fn parse(args: impl Iterator<Item = String>) -> Result<Self> {
        let mut options: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut args = args.peekable();
        while let Some(arg) = args.next() {
            let rest = arg
                .strip_prefix("--")
                .ok_or_else(|| format!("unexpected positional argument `{arg}`\n\n{USAGE}"))?;
            if let Some((name, value)) = rest.split_once('=') {
                if name.is_empty() {
                    return Err(format!("invalid option `{arg}`\n\n{USAGE}"));
                }
                options
                    .entry(name.to_owned())
                    .or_default()
                    .push(value.to_owned());
            } else {
                let values = options.entry(rest.to_owned()).or_default();
                if let Some(value) = args.next_if(|next| !next.starts_with("--")) {
                    values.push(value);
                }
            }
        }
        Ok(Self(options))
    }

    fn flag(&mut self, name: &str) -> Result<bool> {
        match self.0.remove(name) {
            None => Ok(false),
            Some(values) if values.is_empty() => Ok(true),
            Some(_) => Err(format!("--{name} does not take a value")),
        }
    }

    fn maybe(&mut self, name: &str) -> Result<Option<String>> {
        match self.0.remove(name) {
            None => Ok(None),
            Some(values) => match <[String; 1]>::try_from(values) {
                Ok([value]) => Ok(Some(value)),
                Err(_) => Err(format!("--{name} requires exactly one value")),
            },
        }
    }

    fn one(&mut self, name: &str) -> Result<String> {
        self.maybe(name)?
            .ok_or_else(|| format!("missing required option --{name}\n\n{USAGE}"))
    }

    fn finish(&self) -> Result<()> {
        match self.0.keys().next() {
            None => Ok(()),
            Some(name) => Err(format!("unknown option --{name}\n\n{USAGE}")),
        }
    }
}

fn resolve_r2_url(
    r2_url: Option<&str>,
    base_url: Option<&str>,
    pack_id: &str,
) -> Result<Option<String>> {
    match (r2_url, base_url) {
        (Some(_), Some(_)) => Err("--r2-url and --base-url are mutually exclusive".into()),
        (Some(url), None) => {
            if !is_valid_artifact_url(url) {
                return Err(format!("invalid --r2-url `{url}`"));
            }
            Ok(Some(url.to_owned()))
        }
        (None, Some(base)) => {
            if !is_valid_artifact_url(base) {
                return Err(format!("invalid --base-url `{base}`"));
            }
            let parsed = Url::parse(base).map_err(|e| format!("invalid --base-url: {e}"))?;
            if parsed.query().is_some() || parsed.fragment().is_some() {
                return Err("--base-url must not contain query or fragment components".into());
            }
            let full = format!("{}/{pack_id}.lcas", base.trim_end_matches('/'));
            if !is_valid_artifact_url(&full) {
                return Err(format!("derived r2_object_url `{full}` is invalid"));
            }
            Ok(Some(full))
        }
        (None, None) => Ok(None),
    }
}

// ----------------------------------------------------------------- TrustRoot & .ltoc verifier
// Byte-exact mirror of `crates/pmev-cas/src/packfile.rs` and
// `crates/pmev-server/src/edge_api/packs.rs::read_trust_root`.

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TrustFile {
    version: u64,
    base_keys: Vec<String>,
    base_threshold: u8,
    #[serde(default)]
    extension_keys: Vec<String>,
    extension_threshold: u8,
    #[serde(default)]
    reserved_namespaces: Vec<String>,
}

struct VerifiedTrustRoot {
    base: Vec<VerifyingKey>,
    base_threshold: u8,
    extension: Vec<VerifyingKey>,
    extension_threshold: u8,
    reserved_namespaces: Vec<String>,
}

fn decode_key_hex(text: &str) -> Result<[u8; 32]> {
    if text.len() != 64 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("trust root contains an invalid public key".into());
    }
    let mut key = [0u8; 32];
    hex::decode_to_slice(text, &mut key)
        .map_err(|_| "trust root contains an invalid public key".to_owned())?;
    Ok(key)
}

fn fold(text: &str) -> String {
    text.chars()
        .flat_map(char::to_uppercase)
        .flat_map(char::to_lowercase)
        .collect()
}

fn read_trust_root(path: &Path) -> Result<VerifiedTrustRoot> {
    let bytes = read_regular_no_symlink(path, MAX_TRUST_FILE_BYTES)?;
    let file: TrustFile = serde_json::from_slice(&bytes)
        .map_err(|_| format!("{}: invalid trust root JSON", path.display()))?;
    if file.version == 0 {
        return Err("trust root version must be >= 1".into());
    }
    let total = file.base_keys.len() + file.extension_keys.len();
    if file.base_keys.is_empty() || total > MAX_KEYS {
        return Err("trust root has invalid key count".into());
    }
    if !(1..=file.base_keys.len()).contains(&usize::from(file.base_threshold))
        || !(1..=total).contains(&usize::from(file.extension_threshold))
    {
        return Err("trust root has invalid threshold".into());
    }
    let mut keys: Vec<VerifyingKey> = Vec::with_capacity(total);
    for hex_key in file.base_keys.iter().chain(&file.extension_keys) {
        let raw = decode_key_hex(hex_key)?;
        let key = VerifyingKey::from_bytes(&raw)
            .ok()
            .filter(|k| !k.is_weak())
            .ok_or_else(|| "trust root contains a weak or invalid Ed25519 key".to_owned())?;
        if keys.contains(&key) {
            return Err("trust root contains duplicate public keys".into());
        }
        keys.push(key);
    }
    let mut reserved: BTreeSet<String> = BASE_NAMESPACES.iter().map(|n| (*n).to_owned()).collect();
    reserved.extend(file.reserved_namespaces);
    let reserved_namespaces: Vec<String> = reserved.into_iter().collect();
    let names_ok = reserved_namespaces.len() <= MAX_NAMESPACES
        && reserved_namespaces.iter().all(|name| {
            (1..=64).contains(&name.len())
                && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        });
    if !names_ok {
        return Err("trust root has invalid reserved_namespaces".into());
    }
    let extension = keys.split_off(file.base_keys.len());
    Ok(VerifiedTrustRoot {
        base: keys,
        base_threshold: file.base_threshold,
        extension,
        extension_threshold: file.extension_threshold,
        reserved_namespaces,
    })
}

type SignatureRecord = ([u8; 32], [u8; 64]);

fn count_valid(keys: &[VerifyingKey], message: &[u8], signatures: &[SignatureRecord]) -> usize {
    keys.iter()
        .filter(|key| {
            signatures.iter().any(|(signer, sig)| {
                signer == key.as_bytes()
                    && key
                        .verify_strict(message, &Signature::from_bytes(sig))
                        .is_ok()
            })
        })
        .count()
}

impl VerifiedTrustRoot {
    fn is_reserved(&self, module: &str) -> bool {
        let first = fold(module.split('.').next().unwrap_or_default());
        self.reserved_namespaces
            .iter()
            .any(|name| fold(name) == first)
    }

    /// Verify Ed25519 signatures, threshold, key scope (D13), and full `.ltoc` invariants (D7).
    fn open_manifest(&self, signed: &[u8]) -> Result<ParsedManifest> {
        let (signatures, body, domain, is_v2) = open_toc_envelope(signed)?;
        let message = [domain, body].concat();
        let base_valid = count_valid(&self.base, &message, &signatures);
        let is_base = base_valid >= usize::from(self.base_threshold);
        if !is_base {
            let ext_valid = count_valid(&self.extension, &message, &signatures);
            let total_valid = base_valid + ext_valid;
            let needed = usize::from(self.extension_threshold);
            if total_valid < needed {
                return Err(format!(
                    "untrusted manifest: {total_valid} valid trusted signatures, {needed} required"
                ));
            }
        }
        let manifest = ParsedManifest::decode(body, is_v2)?;
        if !is_base {
            if manifest.epoch == 0 {
                return Err("malformed .ltoc: extension epoch must be positive".into());
            }
            if let Some(m) = manifest.modules.iter().find(|m| self.is_reserved(&m.name)) {
                return Err(format!(
                    "extension signing keys are not allowed to issue reserved namespace module `{}`",
                    m.name
                ));
            }
        }
        Ok(manifest)
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        let (head, rest) = self
            .0
            .split_at_checked(len)
            .ok_or_else(|| "malformed .ltoc: unexpected end".to_owned())?;
        self.0 = rest;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    fn u8(&mut self) -> Result<u8> {
        Ok(self.array::<1>()?[0])
    }

    fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_le_bytes(self.array()?))
    }

    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.array()?))
    }

    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.array()?))
    }

    fn text(&mut self, len: usize) -> Result<String> {
        std::str::from_utf8(self.take(len)?)
            .map(str::to_owned)
            .map_err(|_| "malformed .ltoc: text is not UTF-8".to_owned())
    }

    fn end(&self) -> Result<()> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err("malformed .ltoc: trailing bytes".into())
        }
    }
}

type TocEnvelope<'a> = (Vec<SignatureRecord>, &'a [u8], &'static [u8], bool);

fn open_toc_envelope(bytes: &[u8]) -> Result<TocEnvelope<'_>> {
    if bytes.len() > MAX_TOC_LEN {
        return Err("malformed .ltoc: document too large".into());
    }
    let mut reader = Reader(bytes);
    let magic = reader.array::<8>()?;
    let (domain, is_v2) = if magic == TOC_MAGIC {
        (TOC_DOMAIN, false)
    } else if magic == TOC_MAGIC_V2 {
        (TOC_DOMAIN_V2, true)
    } else {
        return Err("malformed .ltoc: unknown magic or version".into());
    };
    let count = usize::from(reader.u16()?);
    if count > MAX_KEYS {
        return Err("malformed .ltoc: too many signatures".into());
    }
    let body_len = reader.u32()? as usize;
    let mut signatures = Vec::with_capacity(count);
    for _ in 0..count {
        signatures.push((reader.array::<32>()?, reader.array::<64>()?));
    }
    let body = reader.take(body_len)?;
    reader.end()?;
    Ok((signatures, body, domain, is_v2))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum FileKind {
    Olean,
    OleanServer,
    OleanPrivate,
    Ir,
    IrSig,
}

impl FileKind {
    const ALL: [Self; 5] = [
        Self::Olean,
        Self::OleanServer,
        Self::OleanPrivate,
        Self::Ir,
        Self::IrSig,
    ];

    fn extension(self) -> &'static str {
        match self {
            Self::Olean => ".olean",
            Self::OleanServer => ".olean.server",
            Self::OleanPrivate => ".olean.private",
            Self::Ir => ".ir",
            Self::IrSig => ".ir.sig",
        }
    }

    fn family(self) -> u8 {
        match self {
            Self::Olean | Self::OleanServer | Self::OleanPrivate => 0,
            Self::Ir | Self::IrSig => 1,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ModuleLayout {
    Plain,
    WithSidecars,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Codec {
    Raw,
    Zstd,
    ZstdDictionary,
    OleanzS11,
    OleanzS4,
    OleanzGroupMember,
}

impl Codec {
    fn is_oleanz_leader(self) -> bool {
        matches!(self, Self::OleanzS11 | Self::OleanzS4)
    }
}

struct FileEntry {
    kind: FileKind,
    codec: Codec,
    offset: u64,
    stored_len: u64,
    raw_len: u64,
    hash: [u8; 32],
    target_base_addr: u64,
}

struct ModuleEntry {
    name: String,
    layout: ModuleLayout,
    files: Vec<FileEntry>,
}

struct DictionaryRef {
    _hash: [u8; 32],
    len: u32,
}

struct ParsedManifest {
    pack_id: String,
    toolchain: String,
    epoch: u64,
    lcas_len: u64,
    lcas_root: [u8; 32],
    dictionary: Option<DictionaryRef>,
    modules: Vec<ModuleEntry>,
}

fn is_label(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 128
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-/:+".contains(&b))
}

fn is_pack_id(text: &str) -> bool {
    (1..=128).contains(&text.len())
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_:.-".contains(&b))
}

fn is_ltoc_module_name(name: &str) -> bool {
    name.len() <= MAX_MODULE_NAME
        && name.split('.').all(|part| {
            !part.is_empty()
                && part.trim() == part
                && !part
                    .chars()
                    .any(|c| c.is_control() || "/\\:*?\"<>|«»~".contains(c))
        })
}

impl ParsedManifest {
    fn uses_oleanz(&self) -> bool {
        self.modules
            .iter()
            .flat_map(|m| &m.files)
            .any(|f| f.codec.is_oleanz_leader())
    }

    fn decode(body: &[u8], is_v2: bool) -> Result<Self> {
        let mut reader = Reader(body);
        let len = usize::from(reader.u8()?);
        let pack_id = reader.text(len)?;
        let len = usize::from(reader.u8()?);
        let toolchain = reader.text(len)?;
        let epoch = reader.u64()?;
        let lcas_len = reader.u64()?;
        let lcas_root = reader.array::<32>()?;
        let dictionary = match reader.u8()? {
            0 => None,
            1 => Some(DictionaryRef {
                _hash: reader.array::<32>()?,
                len: reader.u32()?,
            }),
            _ => return Err("malformed .ltoc: bad dictionary flag".into()),
        };
        let count = reader.u32()? as usize;
        if count > reader.0.len() / MIN_MODULE_RECORD {
            return Err("malformed .ltoc: module count exceeds the document".into());
        }
        let mut modules = Vec::with_capacity(count);
        for _ in 0..count {
            let len = usize::from(reader.u16()?);
            let name = reader.text(len)?;
            let layout = match reader.u8()? {
                0 => ModuleLayout::Plain,
                1 => ModuleLayout::WithSidecars,
                _ => return Err("malformed .ltoc: bad module layout".into()),
            };
            let file_count = usize::from(reader.u8()?);
            if file_count > FileKind::ALL.len() {
                return Err("malformed .ltoc: too many files in a module".into());
            }
            let mut files = Vec::with_capacity(file_count);
            for _ in 0..file_count {
                files.push(FileEntry {
                    kind: *FileKind::ALL
                        .get(usize::from(reader.u8()?))
                        .ok_or_else(|| "malformed .ltoc: bad file kind".to_owned())?,
                    codec: match reader.u8()? {
                        0 => Codec::Raw,
                        1 => Codec::Zstd,
                        2 => Codec::ZstdDictionary,
                        3 => Codec::OleanzS11,
                        4 => Codec::OleanzS4,
                        5 => Codec::OleanzGroupMember,
                        _ => return Err("malformed .ltoc: bad codec".into()),
                    },
                    offset: reader.u64()?,
                    stored_len: reader.u64()?,
                    raw_len: reader.u64()?,
                    hash: reader.array::<32>()?,
                    target_base_addr: reader.u64()?,
                });
            }
            modules.push(ModuleEntry {
                name,
                layout,
                files,
            });
        }
        reader.end()?;
        let manifest = Self {
            pack_id,
            toolchain,
            epoch,
            lcas_len,
            lcas_root,
            dictionary,
            modules,
        };
        manifest.validate()?;
        if manifest.uses_oleanz() != is_v2 {
            return Err(if is_v2 {
                "malformed .ltoc: v2 manifest requires at least one oleanz frame".into()
            } else {
                "malformed .ltoc: oleanz codec requires .ltoc v2".into()
            });
        }
        Ok(manifest)
    }

    fn validate(&self) -> Result<()> {
        // v1 base snapshots may start at zero. open_manifest checks key scope.
        if (self.epoch == 0 && self.uses_oleanz())
            || !is_pack_id(&self.pack_id)
            || !is_label(&self.toolchain)
        {
            return Err("malformed .ltoc: bad epoch, pack id or toolchain".into());
        }
        if self.lcas_len == 0 || self.lcas_len > MAX_LCAS_LEN {
            return Err("malformed .ltoc: bad pack length".into());
        }
        if let Some(dict) = &self.dictionary {
            if dict.len == 0 || dict.len as usize > MAX_DICTIONARY_LEN {
                return Err("malformed .ltoc: bad dictionary length".into());
            }
        }
        if self.modules.is_empty() {
            return Err("malformed .ltoc: no modules".into());
        }
        let mut names = HashSet::with_capacity(self.modules.len());
        let mut next_offset = 0u64;
        let mut raw_total = 0u64;
        let mut slots = Vec::new();
        for module in &self.modules {
            if !is_ltoc_module_name(&module.name) {
                return Err("malformed .ltoc: bad module name".into());
            }
            if !names.insert(module.name.as_str()) {
                return Err("malformed .ltoc: duplicate module".into());
            }
            if !module.files.windows(2).all(|w| w[0].kind < w[1].kind) {
                return Err("malformed .ltoc: module files out of order".into());
            }
            let has = |kind| module.files.iter().any(|f| f.kind == kind);
            let sidecars = (has(FileKind::OleanServer), has(FileKind::OleanPrivate));
            let expected = match module.layout {
                ModuleLayout::Plain => (false, false),
                ModuleLayout::WithSidecars => (true, true),
            };
            if !has(FileKind::Olean) || sidecars != expected {
                return Err("malformed .ltoc: module files do not match its D7 layout".into());
            }
            // Validate each physical frame once. A structured frame must
            // cover its entire contiguous family in signed order.
            let mut idx = 0;
            while idx < module.files.len() {
                let leader = &module.files[idx];
                if leader.offset != next_offset || leader.stored_len == 0 {
                    return Err("malformed .ltoc: invalid frame offset or length".to_owned());
                }
                let count = if leader.codec.is_oleanz_leader() {
                    let family = leader.kind.family();
                    if idx > 0 && module.files[idx - 1].kind.family() == family {
                        return Err("malformed .ltoc: partial oleanz family group".to_owned());
                    }
                    module.files[idx..]
                        .iter()
                        .take_while(|f| f.kind.family() == family)
                        .count()
                } else {
                    1
                };
                if count > MAX_OLEANZ_GROUP_SEGS {
                    return Err("malformed .ltoc: oleanz group has too many members".to_owned());
                }
                let mut group_raw = 0u64;
                for (pos, file) in module.files[idx..idx + count].iter().enumerate() {
                    if pos > 0
                        && (file.codec != Codec::OleanzGroupMember
                            || file.offset != leader.offset
                            || file.stored_len != 0)
                    {
                        return Err("malformed .ltoc: bad oleanz group member layout".to_owned());
                    }
                    if file.raw_len == 0 || file.raw_len > MAX_FILE_LEN {
                        return Err("malformed .ltoc: bad file length".to_owned());
                    }
                    group_raw = group_raw
                        .checked_add(file.raw_len)
                        .filter(|&n| n <= MAX_GROUP_RAW_LEN)
                        .ok_or_else(|| {
                            "malformed .ltoc: group expands beyond the limit".to_owned()
                        })?;
                    let base = file.target_base_addr;
                    if !BASE_WINDOW.contains(&base)
                        || file.raw_len > BASE_WINDOW.end - base
                        || base % BASE_ALIGN != 0
                    {
                        return Err(
                            "malformed .ltoc: base address outside the shared window".to_owned()
                        );
                    }
                    slots.push((base, base + file.raw_len));
                }
                let length_ok = match leader.codec {
                    Codec::Raw => leader.stored_len == group_raw,
                    Codec::OleanzGroupMember => {
                        return Err("malformed .ltoc: orphan oleanz group member".to_owned())
                    }
                    Codec::ZstdDictionary if self.dictionary.is_none() => {
                        return Err(
                            "malformed .ltoc: file needs a dictionary the pack lacks".to_owned()
                        )
                    }
                    _ => leader.stored_len < group_raw,
                };
                if !length_ok {
                    return Err("malformed .ltoc: stored length does not fit the codec".to_owned());
                }
                raw_total = raw_total
                    .checked_add(group_raw)
                    .filter(|&n| n <= MAX_PACK_RAW_LEN)
                    .ok_or_else(|| "malformed .ltoc: pack expands beyond the limit".to_owned())?;
                let end = leader
                    .offset
                    .checked_add(leader.stored_len)
                    .filter(|&n| n <= self.lcas_len)
                    .ok_or_else(|| "malformed .ltoc: file extends past the pack".to_owned())?;
                next_offset = end.next_multiple_of(PAGE);
                idx += count;
            }
        }
        if next_offset != self.lcas_len {
            return Err("malformed .ltoc: pack length does not match its files".into());
        }
        slots.sort_unstable();
        if slots.windows(2).any(|w| w[0].1 > w[1].0) {
            return Err("malformed .ltoc: base address ranges overlap".into());
        }
        Ok(())
    }
}

// ----------------------------------------------------------------- Profiles TSV

/// Parses offline compile profiles TSV (`module\tcompile_ms\tpeak_rss_mb`).
pub fn parse_profiles_tsv(path: &Path) -> Result<BTreeMap<String, (u64, u32)>> {
    let bytes = read_regular_no_symlink(path, MAX_PROFILES_BYTES)?;
    let text =
        String::from_utf8(bytes).map_err(|_| format!("{}: not valid UTF-8", path.display()))?;
    let mut out = BTreeMap::new();
    let mut saw_data_or_header = false;
    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim_end_matches('\r');
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if !saw_data_or_header && line == "module\tcompile_ms\tpeak_rss_mb" {
            saw_data_or_header = true;
            continue;
        }
        saw_data_or_header = true;
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() != 3 {
            return Err(format!(
                "{}:{line_no}: expected 3 tab-separated columns (module, compile_ms, peak_rss_mb)",
                path.display()
            ));
        }
        let module = cols[0];
        if !is_valid_module_name(module) {
            return Err(format!(
                "{}:{line_no}: invalid module name `{module}`",
                path.display()
            ));
        }
        let compile_ms: u64 = cols[1].parse().map_err(|_| {
            format!(
                "{}:{line_no}: invalid compile_ms `{}`",
                path.display(),
                cols[1]
            )
        })?;
        if compile_ms > i64::MAX as u64 {
            return Err(format!(
                "{}:{line_no}: compile_ms `{compile_ms}` exceeds i64::MAX",
                path.display()
            ));
        }
        let peak_rss_mb: u32 = cols[2].parse().map_err(|_| {
            format!(
                "{}:{line_no}: invalid peak_rss_mb `{}`",
                path.display(),
                cols[2]
            )
        })?;
        if out
            .insert(module.to_owned(), (compile_ms, peak_rss_mb))
            .is_some()
        {
            return Err(format!(
                "{}:{line_no}: duplicate profile entry for `{module}`",
                path.display()
            ));
        }
    }
    Ok(out)
}

// ----------------------------------------------------------------- Source reader & Lean import parser

/// Safely locates `<source_dir>/<A>/<B>/<C>.lean` for `module_name = "A.B.C"`,
/// verifying no intermediate component or final file is a symlink.
fn read_module_source(source_dir: &Path, module_name: &str) -> Result<Option<String>> {
    if !is_valid_module_name(module_name) {
        return Err(format!("invalid module name `{module_name}`"));
    }
    let parts: Vec<&str> = module_name.split('.').collect();
    let mut cur = source_dir.to_path_buf();
    for dir_part in &parts[..parts.len() - 1] {
        cur.push(dir_part);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(format!(
                        "{}: symlink directory refused inside --source-dir",
                        cur.display()
                    ));
                }
                if !meta.is_dir() {
                    return Err(format!(
                        "{}: expected directory component for module `{module_name}`",
                        cur.display()
                    ));
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(format!("{}: {err}", cur.display())),
        }
    }
    cur.push(format!("{}.lean", parts[parts.len() - 1]));
    match fs::symlink_metadata(&cur) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "{}: symlinked .lean source file refused",
                    cur.display()
                ));
            }
            if !meta.is_file() {
                return Err(format!("{}: not a regular file", cur.display()));
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(format!("{}: {err}", cur.display())),
    }
    let bytes = read_regular_no_symlink(&cur, MAX_EDGE_SOURCE_BYTES as u64)?;
    if bytes.is_empty() || bytes.contains(&0) {
        return Err(format!(
            "{}: .lean source must be non-empty and contain no NUL bytes",
            cur.display()
        ));
    }
    String::from_utf8(bytes)
        .map(Some)
        .map_err(|_| format!("{}: .lean source is not valid UTF-8", cur.display()))
}

/// Extracts imported module names from a Lean 4 / Lean 4.36 file header.
///
/// Supports line comments (`--`), nested block/doc comments (`/- ... -/`),
/// optional `module` and `prelude` header directives, and
/// `[public] [meta] import [all] <ModuleName>` clauses.
pub fn extract_lean_imports(source: &str) -> Result<Vec<String>> {
    let source = source.strip_prefix('\u{FEFF}').unwrap_or(source);
    let mut lexer = HeaderLexer::new(source);
    let mut imports = BTreeSet::new();
    let mut saw_prelude = false;
    let mut saw_import = false;
    let mut saw_module = false;

    while let Some(tok) = lexer.peek_token()? {
        match tok.as_str() {
            "module" if !saw_module && !saw_prelude && !saw_import => {
                lexer.next_token()?;
                saw_module = true;
            }
            "prelude" if !saw_prelude && !saw_import => {
                lexer.next_token()?;
                saw_prelude = true;
            }
            "public" | "meta" | "import" => {
                let mut cur = lexer.next_token()?.unwrap();
                if cur == "public" {
                    let Some(next) = lexer.next_token()? else {
                        break;
                    };
                    cur = next;
                }
                if cur == "meta" {
                    let Some(next) = lexer.next_token()? else {
                        break;
                    };
                    cur = next;
                }
                if cur != "import" {
                    // Start of file body (e.g. `public theorem ...` or `meta def ...`).
                    break;
                }
                saw_import = true;
                let Some(mut target) = lexer.next_token()? else {
                    return Err("expected module name after `import`".into());
                };
                if target == "all" {
                    // Lean 4.36 `import all Foo.Bar`: consume `all` if followed by a module
                    // name on the same line (not another header keyword).
                    if let Some(next) = lexer.peek_same_line_token()? {
                        if !matches!(next.as_str(), "import" | "public" | "meta") {
                            target = lexer.next_token()?.unwrap();
                        }
                    }
                }
                if !is_valid_module_name(&target) {
                    return Err(format!("invalid imported module name `{target}`"));
                }
                imports.insert(target);
            }
            _ => break,
        }
    }

    Ok(imports.into_iter().collect())
}

struct HeaderLexer<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> HeaderLexer<'a> {
    fn new(source: &'a str) -> Self {
        Self {
            bytes: source.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws_and_comments(&mut self, stop_at_newline: bool) -> Result<()> {
        loop {
            while self.pos < self.bytes.len() {
                let b = self.bytes[self.pos];
                if stop_at_newline && (b == b'\n' || b == b'\r') {
                    return Ok(());
                }
                if b.is_ascii_whitespace() {
                    self.pos += 1;
                } else {
                    break;
                }
            }
            if self.pos + 1 < self.bytes.len()
                && self.bytes[self.pos] == b'-'
                && self.bytes[self.pos + 1] == b'-'
            {
                self.pos += 2;
                while self.pos < self.bytes.len() && self.bytes[self.pos] != b'\n' {
                    self.pos += 1;
                }
                if stop_at_newline {
                    return Ok(());
                }
                continue;
            }
            if self.pos + 1 < self.bytes.len()
                && self.bytes[self.pos] == b'/'
                && self.bytes[self.pos + 1] == b'-'
            {
                self.pos += 2;
                let mut depth = 1usize;
                while depth > 0 {
                    if self.pos + 1 >= self.bytes.len() {
                        return Err("unclosed block comment in Lean header".into());
                    }
                    if self.bytes[self.pos] == b'/' && self.bytes[self.pos + 1] == b'-' {
                        depth += 1;
                        self.pos += 2;
                    } else if self.bytes[self.pos] == b'-' && self.bytes[self.pos + 1] == b'/' {
                        depth -= 1;
                        self.pos += 2;
                    } else {
                        self.pos += 1;
                    }
                }
                continue;
            }
            break;
        }
        Ok(())
    }

    fn read_word(&mut self) -> Option<String> {
        let start = self.pos;
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b.is_ascii_whitespace() {
                break;
            }
            if self.pos + 1 < self.bytes.len()
                && ((b == b'-' && self.bytes[self.pos + 1] == b'-')
                    || (b == b'/' && self.bytes[self.pos + 1] == b'-'))
            {
                break;
            }
            self.pos += 1;
        }
        if self.pos == start {
            None
        } else {
            std::str::from_utf8(&self.bytes[start..self.pos])
                .ok()
                .map(str::to_owned)
        }
    }

    fn next_token(&mut self) -> Result<Option<String>> {
        self.skip_ws_and_comments(false)?;
        Ok(self.read_word())
    }

    fn peek_token(&mut self) -> Result<Option<String>> {
        let saved = self.pos;
        let tok = self.next_token()?;
        self.pos = saved;
        Ok(tok)
    }

    fn peek_same_line_token(&mut self) -> Result<Option<String>> {
        let saved = self.pos;
        self.skip_ws_and_comments(true)?;
        let tok = if self.pos < self.bytes.len()
            && self.bytes[self.pos] != b'\n'
            && self.bytes[self.pos] != b'\r'
        {
            self.read_word()
        } else {
            None
        };
        self.pos = saved;
        Ok(tok)
    }
}

// ----------------------------------------------------------------- Validators & safe file I/O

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

#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "riscv64",
        target_arch = "loongarch64",
        target_arch = "s390x"
    )
))]
const UNIX_SAFE_OPEN_FLAGS: Option<i32> = Some(0o400000 | 0o4000); // O_NOFOLLOW | O_NONBLOCK

#[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
const UNIX_SAFE_OPEN_FLAGS: Option<i32> = Some(0o100000 | 0o4000); // O_NOFOLLOW | O_NONBLOCK

#[cfg(target_os = "macos")]
const UNIX_SAFE_OPEN_FLAGS: Option<i32> = Some(0x0100 | 0x0004); // O_NOFOLLOW | O_NONBLOCK

#[cfg(all(
    unix,
    not(target_os = "macos"),
    not(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "riscv64",
            target_arch = "loongarch64",
            target_arch = "s390x",
            target_arch = "aarch64",
            target_arch = "arm"
        )
    ))
))]
const UNIX_SAFE_OPEN_FLAGS: Option<i32> = None;

fn read_regular_no_symlink(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let sym = fs::symlink_metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if sym.file_type().is_symlink() {
        return Err(format!("{}: symlink refused", path.display()));
    }
    if !sym.is_file() {
        return Err(format!("{}: not a regular file", path.display()));
    }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    if let Some(flags) = UNIX_SAFE_OPEN_FLAGS {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(flags);
    }
    let file = options
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("{}: not a regular file", path.display()));
    }
    let mut bytes = Vec::new();
    file.take(limit.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if bytes.len() as u64 > limit {
        return Err(format!("{}: exceeds {limit} bytes", path.display()));
    }
    Ok(bytes)
}

fn write_atomic_no_symlink(path: &Path, bytes: &[u8]) -> Result<()> {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || meta.is_dir() {
            return Err(format!(
                "{}: refusing to overwrite symlink or directory",
                path.display()
            ));
        }
    }
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("{}: invalid output file name", path.display()))?;
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".{name}.tmp.{}.{seq}", std::process::id()));
    let write_res = (|| -> io::Result<()> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o644);
            if let Some(flags) = UNIX_SAFE_OPEN_FLAGS {
                options.custom_flags(flags);
            }
        }
        let mut file = options.open(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(format!("{}: {err}", path.display()));
    }
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("{}: {err}", path.display()));
    }
    #[cfg(unix)]
    if let Ok(dir_file) = File::open(parent) {
        let _ = dir_file.sync_all();
    }
    Ok(())
}

// ----------------------------------------------------------------- Tests

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use tempfile::TempDir;

    const TC: &str = "leanprover/lean4:v4.36.0";

    fn signing_key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn pub_hex(key: &SigningKey) -> String {
        hex::encode(key.verifying_key().to_bytes())
    }

    fn write_trust_root(dir: &Path, base: &[&SigningKey], ext: &[&SigningKey]) -> PathBuf {
        let doc = serde_json::json!({
            "version": 1,
            "base_keys": base.iter().map(|k| pub_hex(k)).collect::<Vec<_>>(),
            "base_threshold": 1,
            "extension_keys": ext.iter().map(|k| pub_hex(k)).collect::<Vec<_>>(),
            "extension_threshold": 1,
        });
        let path = dir.join("trust_root.json");
        fs::write(&path, serde_json::to_vec_pretty(&doc).unwrap()).unwrap();
        path
    }

    struct TestFileSpec {
        kind: FileKind,
        raw_len: u64,
        hash: [u8; 32],
        base_addr: u64,
    }

    struct TestModSpec<'a> {
        name: &'a str,
        layout: ModuleLayout,
        files: Vec<TestFileSpec>,
    }

    fn build_signed_ltoc(
        pack_id: &str,
        toolchain: &str,
        epoch: u64,
        lcas_root: [u8; 32],
        modules: &[TestModSpec<'_>],
        signers: &[&SigningKey],
    ) -> Vec<u8> {
        let mut next_offset = 0u64;
        let mut encoded_mods = Vec::new();
        for m in modules {
            let mut m_files = Vec::new();
            for f in &m.files {
                let offset = next_offset;
                let stored_len = f.raw_len; // Codec::Raw
                next_offset = (offset + stored_len).next_multiple_of(PAGE);
                m_files.push((f, offset, stored_len));
            }
            encoded_mods.push((m, m_files));
        }
        let lcas_len = next_offset;

        let mut body = Vec::new();
        for label in [pack_id, toolchain] {
            body.push(label.len() as u8);
            body.extend_from_slice(label.as_bytes());
        }
        body.extend_from_slice(&epoch.to_le_bytes());
        body.extend_from_slice(&lcas_len.to_le_bytes());
        body.extend_from_slice(&lcas_root);
        body.push(0); // no dictionary
        body.extend_from_slice(&(encoded_mods.len() as u32).to_le_bytes());
        for (m, files) in encoded_mods {
            body.extend_from_slice(&(m.name.len() as u16).to_le_bytes());
            body.extend_from_slice(m.name.as_bytes());
            body.push(match m.layout {
                ModuleLayout::Plain => 0,
                ModuleLayout::WithSidecars => 1,
            });
            body.push(files.len() as u8);
            for (f, offset, stored_len) in files {
                body.push(match f.kind {
                    FileKind::Olean => 0,
                    FileKind::OleanServer => 1,
                    FileKind::OleanPrivate => 2,
                    FileKind::Ir => 3,
                    FileKind::IrSig => 4,
                });
                body.push(0); // Codec::Raw
                body.extend_from_slice(&offset.to_le_bytes());
                body.extend_from_slice(&stored_len.to_le_bytes());
                body.extend_from_slice(&f.raw_len.to_le_bytes());
                body.extend_from_slice(&f.hash);
                body.extend_from_slice(&f.base_addr.to_le_bytes());
            }
        }

        let message = [TOC_DOMAIN, &body].concat();
        let mut out = Vec::new();
        out.extend_from_slice(&TOC_MAGIC);
        out.extend_from_slice(&(signers.len() as u16).to_le_bytes());
        out.extend_from_slice(&(body.len() as u32).to_le_bytes());
        for key in signers {
            out.extend_from_slice(&key.verifying_key().to_bytes());
            out.extend_from_slice(&key.sign(&message).to_bytes());
        }
        out.extend_from_slice(&body);
        out
    }

    #[test]
    fn v1_snapshot_zero_requires_base_signatures() {
        let dir = TempDir::new().unwrap();
        let base = signing_key(1);
        let extension = signing_key(2);
        let trust =
            read_trust_root(&write_trust_root(dir.path(), &[&base], &[&extension])).unwrap();
        for epoch in [0, 1] {
            let sign = |name: &str, key: &SigningKey| {
                build_signed_ltoc(
                    "base",
                    TC,
                    epoch,
                    [0xAA; 32],
                    &[TestModSpec {
                        name,
                        layout: ModuleLayout::Plain,
                        files: vec![TestFileSpec {
                            kind: FileKind::Olean,
                            raw_len: PAGE,
                            hash: [0xBB; 32],
                            base_addr: BASE_WINDOW.start,
                        }],
                    }],
                    &[key],
                )
            };
            assert_eq!(
                trust
                    .open_manifest(&sign("Init.Test", &base))
                    .unwrap()
                    .epoch,
                epoch
            );
            assert_eq!(
                trust
                    .open_manifest(&sign("Community.Test", &extension))
                    .is_ok(),
                epoch != 0
            );
        }
    }

    #[test]
    fn dual_stack_golden_manifests_match_cas_and_publisher() {
        let dir = TempDir::new().unwrap();
        let trust =
            read_trust_root(&write_trust_root(dir.path(), &[&signing_key(1)], &[])).unwrap();
        // Fixed Ed25519 vectors generated independently of both Rust readers.
        let v1 = concat!(
"504d4c544f4300010100800000008a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f",
"6f5c2d524ef9dc40933fece6398b7a9d4e131d4c3c50a0967bf740c56c4889aa29cc966857d4f554f645ad3b",
"7b1edcb914da72cba162f99e027102d87e4b0e871d0301700174010000000000000000100000000000005a5a",
"5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a0001000000010041000100010000",
"000000000000000400000000000000100000000000007e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e",
"7e7e7e7e7e7e7e7e7e7e0000000010000000",
);
        let v2 = concat!(
"504d4c544f4300020100040100008a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f",
"6f5c9c22e44bb246a17f09d3ac3e744d821a07b3f4412384522e5b7fafe0f4e0c531175793ebd6f224bbee54",
"26da7bc6758e0d4407b205e6323a8398df5d7f65d00201700174010000000000000000100000000000005a5a",
"5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a0001000000010041010300040000",
"000000000000000400000000000000100000000000007e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e",
"7e7e7e7e7e7e7e7e7e7e00000000100000000105000000000000000000000000000000000010000000000000",
"7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f000001001000000002050000",
"0000000000000000000000000000001000000000000080808080808080808080808080808080808080808080",
"808080808080808080800000020010000000",
);
        for (expected, encoded) in [(1, v1), (3, v2)] {
            let mut signed = hex::decode(encoded).unwrap();
            let manifest = trust.open_manifest(&signed).unwrap();
            assert_eq!(manifest.modules[0].files.len(), expected);
            assert_eq!(manifest.uses_oleanz(), expected == 3);
            let (_, body, _, version) = open_toc_envelope(&signed).unwrap();
            assert!(ParsedManifest::decode(body, !version).is_err());
            if version {
                let mut epoch_zero = body.to_vec();
                // Both labels in this golden body are one byte plus a length byte.
                epoch_zero[4..12].fill(0);
                assert!(ParsedManifest::decode(&epoch_zero, true).is_err());
                let mut invalid = body.to_vec();
                let offset = invalid.len() - FILE_RECORD + 2;
                invalid[offset] = 1;
                assert!(ParsedManifest::decode(&invalid, true).is_err());
                for total in [
                    MAX_GROUP_RAW_LEN - 1,
                    MAX_GROUP_RAW_LEN,
                    MAX_GROUP_RAW_LEN + 1,
                ] {
                    let mut sized = body.to_vec();
                    sized[offset + 16..offset + 24]
                        .copy_from_slice(&(total - 2 * PAGE).to_le_bytes());
                    assert_eq!(
                        ParsedManifest::decode(&sized, true).is_ok(),
                        total <= MAX_GROUP_RAW_LEN
                    );
                }
            }
            signed[7] ^= 3;
            assert!(trust.open_manifest(&signed).is_err());
        }
    }

    #[test]
    fn lean_import_extractor_handles_lean436_headers_and_comments() {
        let src = "\u{FEFF}\
-- Leading line comment
/- Nested /- block -/ comment -/
module
prelude
/-- doc comment -/
import Init--tight inline comment
public import Community.Base -- inline comment
meta import Community.MetaHelper
public meta import Community.Both
import all Community.AllAccess
import Community.Base

public theorem main : True := trivial
import Ignored.InBody
";
        let deps = extract_lean_imports(src).unwrap();
        assert_eq!(
            deps,
            vec![
                "Community.AllAccess",
                "Community.Base",
                "Community.Both",
                "Community.MetaHelper",
                "Init",
            ]
        );
    }

    #[test]
    fn verifies_2_of_3_threshold_and_zstd_codec_entries() {
        let dir = TempDir::new().unwrap();
        let k1 = signing_key(1);
        let k2 = signing_key(2);
        let k3 = signing_key(3);
        let trust_doc = serde_json::json!({
            "version": 1,
            "base_keys": [pub_hex(&k1), pub_hex(&k2), pub_hex(&k3)],
            "base_threshold": 2,
            "extension_keys": [],
            "extension_threshold": 2,
        });
        let trust_path = dir.path().join("trust_2of3.json");
        fs::write(&trust_path, serde_json::to_vec_pretty(&trust_doc).unwrap()).unwrap();

        // Manually construct a Zstd-codec manifest (stored_len < raw_len).
        let pack_id = "zstd-pack-0001";
        let raw_len = 8192u64;
        let stored_len = 2048u64;
        let lcas_len = stored_len.next_multiple_of(PAGE);
        let mut body = Vec::new();
        for label in [pack_id, TC] {
            body.push(label.len() as u8);
            body.extend_from_slice(label.as_bytes());
        }
        body.extend_from_slice(&1u64.to_le_bytes());
        body.extend_from_slice(&lcas_len.to_le_bytes());
        body.extend_from_slice(&[0x5A; 32]);
        body.push(0); // no dictionary
        body.extend_from_slice(&1u32.to_le_bytes());
        let mod_name = "Community.Compressed";
        body.extend_from_slice(&(mod_name.len() as u16).to_le_bytes());
        body.extend_from_slice(mod_name.as_bytes());
        body.push(0); // Plain
        body.push(1); // 1 file
        body.push(0); // Olean
        body.push(1); // Codec::Zstd
        body.extend_from_slice(&0u64.to_le_bytes()); // offset
        body.extend_from_slice(&stored_len.to_le_bytes());
        body.extend_from_slice(&raw_len.to_le_bytes());
        body.extend_from_slice(&[0x7E; 32]);
        body.extend_from_slice(&BASE_WINDOW.start.to_le_bytes());

        let sign = |signers: &[&SigningKey]| -> Vec<u8> {
            let msg = [TOC_DOMAIN, &body].concat();
            let mut out = Vec::new();
            out.extend_from_slice(&TOC_MAGIC);
            out.extend_from_slice(&(signers.len() as u16).to_le_bytes());
            out.extend_from_slice(&(body.len() as u32).to_le_bytes());
            for key in signers {
                out.extend_from_slice(&key.verifying_key().to_bytes());
                out.extend_from_slice(&key.sign(&msg).to_bytes());
            }
            out.extend_from_slice(&body);
            out
        };

        // 1-of-3 signature (or same key repeated twice) must fail!
        let one_sig = dir.path().join("one.ltoc");
        fs::write(&one_sig, sign(&[&k1, &k1])).unwrap();
        assert!(build_module_index(&IndexConfig {
            environment_id: "env1",
            pack_id,
            manifest_path: &one_sig,
            trust_root_path: &trust_path,
            source_dir: None,
            omit_source_text: false,
            profiles_path: None,
            r2_object_url: None,
        })
        .is_err());

        // 2-of-3 distinct signatures succeed!
        let two_sig = dir.path().join("two.ltoc");
        fs::write(&two_sig, sign(&[&k1, &k3])).unwrap();
        let doc = build_module_index(&IndexConfig {
            environment_id: "env1",
            pack_id,
            manifest_path: &two_sig,
            trust_root_path: &trust_path,
            source_dir: None,
            omit_source_text: false,
            profiles_path: None,
            r2_object_url: None,
        })
        .unwrap();
        assert_eq!(doc.modules.len(), 1);
        assert_eq!(doc.modules[0].public_olean_bytes, raw_len);
    }

    #[test]
    fn lean_import_extractor_stops_at_public_declaration_and_rejects_unclosed_comment() {
        let src = "import Community.A\npublic def x : Nat := 1\n";
        assert_eq!(extract_lean_imports(src).unwrap(), vec!["Community.A"]);

        let bad = "/- unclosed comment\nimport Community.A\n";
        assert!(extract_lean_imports(bad).is_err());

        let bad_mod = "import ../Escape\n";
        assert!(extract_lean_imports(bad_mod).is_err());
    }

    #[test]
    fn indexes_verified_extension_pack_with_sources_and_profiles() {
        let dir = TempDir::new().unwrap();
        let base_key = signing_key(1);
        let ext_key = signing_key(2);
        let trust_path = write_trust_root(dir.path(), &[&base_key], &[&ext_key]);

        let ltoc = build_signed_ltoc(
            "community-e1-0000",
            TC,
            1,
            [0xAB; 32],
            &[
                TestModSpec {
                    name: "Community.Leaf",
                    layout: ModuleLayout::WithSidecars,
                    files: vec![
                        TestFileSpec {
                            kind: FileKind::Olean,
                            raw_len: 8192,
                            hash: [0x11; 32],
                            base_addr: BASE_WINDOW.start,
                        },
                        TestFileSpec {
                            kind: FileKind::OleanServer,
                            raw_len: 4096,
                            hash: [0x12; 32],
                            base_addr: BASE_WINDOW.start + 64 * 1024,
                        },
                        TestFileSpec {
                            kind: FileKind::OleanPrivate,
                            raw_len: 4096,
                            hash: [0x13; 32],
                            base_addr: BASE_WINDOW.start + 128 * 1024,
                        },
                        TestFileSpec {
                            kind: FileKind::Ir,
                            raw_len: 4096,
                            hash: [0x14; 32],
                            base_addr: BASE_WINDOW.start + 192 * 1024,
                        },
                    ],
                },
                TestModSpec {
                    name: "Community.Top",
                    layout: ModuleLayout::Plain,
                    files: vec![TestFileSpec {
                        kind: FileKind::Olean,
                        raw_len: 4096,
                        hash: [0x21; 32],
                        base_addr: BASE_WINDOW.start + 256 * 1024,
                    }],
                },
            ],
            &[&ext_key],
        );
        let manifest_path = dir.path().join("community-e1-0000.ltoc");
        fs::write(&manifest_path, &ltoc).unwrap();

        let src_dir = dir.path().join("src");
        fs::create_dir_all(src_dir.join("Community")).unwrap();
        fs::write(
            src_dir.join("Community").join("Leaf.lean"),
            "module\nimport Init\ntheorem leaf : True := trivial\n",
        )
        .unwrap();
        fs::write(
            src_dir.join("Community").join("Top.lean"),
            "import Community.Leaf\ntheorem top : True := leaf\n",
        )
        .unwrap();

        let profiles_path = dir.path().join("profiles.tsv");
        fs::write(
            &profiles_path,
            "module\tcompile_ms\tpeak_rss_mb\nCommunity.Leaf\t900\t256\nCommunity.Top\t1400\t512\n",
        )
        .unwrap();

        let out_path = dir.path().join("index.json");
        let summary = run(vec![
            "--environment".into(),
            "lean436-community".into(),
            "--pack-id".into(),
            "community-e1-0000".into(),
            "--manifest".into(),
            manifest_path.to_str().unwrap().into(),
            "--trust-root".into(),
            trust_path.to_str().unwrap().into(),
            "--source-dir".into(),
            src_dir.to_str().unwrap().into(),
            "--profiles".into(),
            profiles_path.to_str().unwrap().into(),
            "--base-url".into(),
            "https://r2.example.org/packs".into(),
            "--out".into(),
            out_path.to_str().unwrap().into(),
        ])
        .unwrap();
        assert!(summary.contains("indexed 2 modules"));

        let written: StrategyBIndexDoc =
            serde_json::from_slice(&fs::read(&out_path).unwrap()).unwrap();
        assert_eq!(written.schema, STRATEGY_B_INDEX_SCHEMA);
        assert_eq!(written.environment_id, "lean436-community");
        assert_eq!(written.pack_id, "community-e1-0000");
        assert_eq!(written.bao_root_hash, hex::encode([0xAB; 32]));
        assert_eq!(
            written.r2_object_url.as_deref(),
            Some("https://r2.example.org/packs/community-e1-0000.lcas")
        );
        assert_eq!(written.modules.len(), 2);

        let leaf = &written.modules[0];
        assert_eq!(leaf.module_name, "Community.Leaf");
        assert_eq!(leaf.layout, IndexedModuleLayout::WithSidecars);
        assert_eq!(leaf.median_compile_ms, 900);
        assert_eq!(leaf.median_peak_rss_mb, 256);
        assert_eq!(leaf.depends_on, vec!["Init"]);
        assert_eq!(leaf.expected_file_digests.len(), 4);
        assert_eq!(
            leaf.expected_file_digests[".olean"],
            hex::encode([0x11; 32])
        );
        assert_eq!(
            leaf.expected_file_digests[".olean.server"],
            hex::encode([0x12; 32])
        );
        assert_eq!(
            leaf.expected_file_digests[".olean.private"],
            hex::encode([0x13; 32])
        );
        assert_eq!(leaf.expected_file_digests[".ir"], hex::encode([0x14; 32]));
        assert!(leaf.source_text.is_some());

        let top = &written.modules[1];
        assert_eq!(top.module_name, "Community.Top");
        assert_eq!(top.layout, IndexedModuleLayout::Plain);
        assert_eq!(top.depends_on, vec!["Community.Leaf"]);

        // `--no-source-text` preserves depends_on, source_sha256, and source_bytes
        // while omitting source_text.
        let compact_out = dir.path().join("index-compact.json");
        run(vec![
            "--environment".into(),
            "lean436-community".into(),
            "--pack-id".into(),
            "community-e1-0000".into(),
            "--manifest".into(),
            manifest_path.to_str().unwrap().into(),
            "--trust-root".into(),
            trust_path.to_str().unwrap().into(),
            "--source-dir".into(),
            src_dir.to_str().unwrap().into(),
            "--no-source-text".into(),
            "--base-url".into(),
            "https://r2.example.org/packs".into(),
            "--out".into(),
            compact_out.to_str().unwrap().into(),
        ])
        .unwrap();
        let compact: StrategyBIndexDoc =
            serde_json::from_slice(&fs::read(&compact_out).unwrap()).unwrap();
        assert_eq!(compact.modules[1].depends_on, vec!["Community.Leaf"]);
        assert!(compact.modules[1].source_text.is_none());
        assert_eq!(compact.modules[1].source_sha256, top.source_sha256);
        assert_eq!(compact.modules[1].source_bytes, top.source_bytes);
        assert_eq!(compact.modules[1].module_key, top.module_key);
    }

    #[test]
    fn rejects_forged_signature_wrong_pack_id_and_extension_key_on_base_namespace() {
        let dir = TempDir::new().unwrap();
        let base_key = signing_key(1);
        let ext_key = signing_key(2);
        let attacker_key = signing_key(9);
        let trust_path = write_trust_root(dir.path(), &[&base_key], &[&ext_key]);

        // 1. Forged signature from unknown key rejected.
        let forged = build_signed_ltoc(
            "comm-0001",
            TC,
            1,
            [0x11; 32],
            &[TestModSpec {
                name: "Community.Ok",
                layout: ModuleLayout::Plain,
                files: vec![TestFileSpec {
                    kind: FileKind::Olean,
                    raw_len: 4096,
                    hash: [0x22; 32],
                    base_addr: BASE_WINDOW.start,
                }],
            }],
            &[&attacker_key],
        );
        let forged_path = dir.path().join("forged.ltoc");
        fs::write(&forged_path, &forged).unwrap();
        assert!(build_module_index(&IndexConfig {
            environment_id: "env1",
            pack_id: "comm-0001",
            manifest_path: &forged_path,
            trust_root_path: &trust_path,
            source_dir: None,
            omit_source_text: false,
            profiles_path: None,
            r2_object_url: None,
        })
        .is_err());

        // 2. Extension key signing a Mathlib (reserved namespace) module rejected (D13).
        let reserved = build_signed_ltoc(
            "comm-0002",
            TC,
            1,
            [0x33; 32],
            &[TestModSpec {
                name: "Mathlib.Forged",
                layout: ModuleLayout::Plain,
                files: vec![TestFileSpec {
                    kind: FileKind::Olean,
                    raw_len: 4096,
                    hash: [0x44; 32],
                    base_addr: BASE_WINDOW.start,
                }],
            }],
            &[&ext_key],
        );
        let reserved_path = dir.path().join("reserved.ltoc");
        fs::write(&reserved_path, &reserved).unwrap();
        let err = build_module_index(&IndexConfig {
            environment_id: "env1",
            pack_id: "comm-0002",
            manifest_path: &reserved_path,
            trust_root_path: &trust_path,
            source_dir: None,
            omit_source_text: false,
            profiles_path: None,
            r2_object_url: None,
        })
        .unwrap_err();
        assert!(err.contains("reserved namespace"), "{err}");

        // 3. Valid signature, but mismatched --pack-id rejected.
        let valid = build_signed_ltoc(
            "comm-actual",
            TC,
            1,
            [0x55; 32],
            &[TestModSpec {
                name: "Community.Good",
                layout: ModuleLayout::Plain,
                files: vec![TestFileSpec {
                    kind: FileKind::Olean,
                    raw_len: 4096,
                    hash: [0x66; 32],
                    base_addr: BASE_WINDOW.start,
                }],
            }],
            &[&ext_key],
        );
        let valid_path = dir.path().join("valid.ltoc");
        fs::write(&valid_path, &valid).unwrap();
        let err = build_module_index(&IndexConfig {
            environment_id: "env1",
            pack_id: "comm-other",
            manifest_path: &valid_path,
            trust_root_path: &trust_path,
            source_dir: None,
            omit_source_text: false,
            profiles_path: None,
            r2_object_url: None,
        })
        .unwrap_err();
        assert!(err.contains("does not match --pack-id"), "{err}");
    }

    #[test]
    fn base_key_can_sign_reserved_namespace_and_bad_profiles_or_d7_layout_fail() {
        let dir = TempDir::new().unwrap();
        let base_key = signing_key(1);
        let ext_key = signing_key(2);
        let trust_path = write_trust_root(dir.path(), &[&base_key], &[&ext_key]);

        // Base key signing Mathlib.* succeeds.
        let base_ltoc = build_signed_ltoc(
            "mathlib-e1-0000",
            TC,
            1,
            [0xAA; 32],
            &[TestModSpec {
                name: "Mathlib.Algebra.Basic",
                layout: ModuleLayout::Plain,
                files: vec![TestFileSpec {
                    kind: FileKind::Olean,
                    raw_len: 4096,
                    hash: [0xBB; 32],
                    base_addr: BASE_WINDOW.start,
                }],
            }],
            &[&base_key],
        );
        let base_path = dir.path().join("base.ltoc");
        fs::write(&base_path, &base_ltoc).unwrap();
        let doc = build_module_index(&IndexConfig {
            environment_id: "lean436-mathlib",
            pack_id: "mathlib-e1-0000",
            manifest_path: &base_path,
            trust_root_path: &trust_path,
            source_dir: None,
            omit_source_text: false,
            profiles_path: None,
            r2_object_url: Some("https://r2.example.org/mathlib-e1-0000.lcas"),
        })
        .unwrap();
        assert_eq!(doc.modules.len(), 1);
        assert_eq!(doc.modules[0].median_compile_ms, 0);
        assert_eq!(doc.modules[0].median_peak_rss_mb, 0);

        // D7 violation: WithSidecars manifest missing .olean.private rejected.
        let bad_d7 = build_signed_ltoc(
            "bad-d7",
            TC,
            1,
            [0xCC; 32],
            &[TestModSpec {
                name: "Community.Broken",
                layout: ModuleLayout::WithSidecars,
                files: vec![
                    TestFileSpec {
                        kind: FileKind::Olean,
                        raw_len: 4096,
                        hash: [0x11; 32],
                        base_addr: BASE_WINDOW.start,
                    },
                    TestFileSpec {
                        kind: FileKind::OleanServer,
                        raw_len: 4096,
                        hash: [0x12; 32],
                        base_addr: BASE_WINDOW.start + 64 * 1024,
                    },
                ],
            }],
            &[&ext_key],
        );
        let bad_d7_path = dir.path().join("bad_d7.ltoc");
        fs::write(&bad_d7_path, &bad_d7).unwrap();
        let err = build_module_index(&IndexConfig {
            environment_id: "env1",
            pack_id: "bad-d7",
            manifest_path: &bad_d7_path,
            trust_root_path: &trust_path,
            source_dir: None,
            omit_source_text: false,
            profiles_path: None,
            r2_object_url: None,
        })
        .unwrap_err();
        assert!(err.contains("D7 layout"), "{err}");

        // Malformed and duplicate profiles TSV rejected.
        let dup_tsv = dir.path().join("dup.tsv");
        fs::write(&dup_tsv, "Community.A\t100\t64\nCommunity.A\t200\t128\n").unwrap();
        assert!(parse_profiles_tsv(&dup_tsv).is_err());

        let bad_cols_tsv = dir.path().join("bad_cols.tsv");
        fs::write(&bad_cols_tsv, "Community.A\t100\n").unwrap();
        assert!(parse_profiles_tsv(&bad_cols_tsv).is_err());

        // --store-dir gives clear layer-isolation error; --r2-url + --base-url rejected.
        assert!(run(vec!["--store-dir".into(), "/tmp/store".into()])
            .unwrap_err()
            .contains("check-layers"));
        assert!(resolve_r2_url(
            Some("https://a.example/p.lcas"),
            Some("https://b.example"),
            "p"
        )
        .is_err());
    }

    #[cfg(unix)]
    #[test]
    fn refuses_symlinks_in_manifest_source_dir_and_out() {
        let dir = TempDir::new().unwrap();
        let base_key = signing_key(1);
        let ext_key = signing_key(2);
        let trust_path = write_trust_root(dir.path(), &[&base_key], &[&ext_key]);
        let ltoc = build_signed_ltoc(
            "comm-sym",
            TC,
            1,
            [0x77; 32],
            &[TestModSpec {
                name: "Community.Sym",
                layout: ModuleLayout::Plain,
                files: vec![TestFileSpec {
                    kind: FileKind::Olean,
                    raw_len: 4096,
                    hash: [0x88; 32],
                    base_addr: BASE_WINDOW.start,
                }],
            }],
            &[&ext_key],
        );
        let real_ltoc = dir.path().join("real.ltoc");
        let link_ltoc = dir.path().join("link.ltoc");
        fs::write(&real_ltoc, &ltoc).unwrap();
        std::os::unix::fs::symlink(&real_ltoc, &link_ltoc).unwrap();

        // Symlinked manifest rejected.
        assert!(build_module_index(&IndexConfig {
            environment_id: "env1",
            pack_id: "comm-sym",
            manifest_path: &link_ltoc,
            trust_root_path: &trust_path,
            source_dir: None,
            omit_source_text: false,
            profiles_path: None,
            r2_object_url: None,
        })
        .is_err());

        // Symlinked .lean source file rejected.
        let src_dir = dir.path().join("src");
        fs::create_dir_all(src_dir.join("Community")).unwrap();
        let secret = dir.path().join("outside.lean");
        fs::write(&secret, "theorem s : True := trivial\n").unwrap();
        std::os::unix::fs::symlink(&secret, src_dir.join("Community").join("Sym.lean")).unwrap();
        assert!(build_module_index(&IndexConfig {
            environment_id: "env1",
            pack_id: "comm-sym",
            manifest_path: &real_ltoc,
            trust_root_path: &trust_path,
            source_dir: Some(&src_dir),
            omit_source_text: false,
            profiles_path: None,
            r2_object_url: None,
        })
        .is_err());

        // Symlinked --out target rejected.
        let doc = build_module_index(&IndexConfig {
            environment_id: "env1",
            pack_id: "comm-sym",
            manifest_path: &real_ltoc,
            trust_root_path: &trust_path,
            source_dir: None,
            omit_source_text: false,
            profiles_path: None,
            r2_object_url: None,
        })
        .unwrap();
        let real_out = dir.path().join("target.json");
        let link_out = dir.path().join("link.json");
        fs::write(&real_out, b"{}").unwrap();
        std::os::unix::fs::symlink(&real_out, &link_out).unwrap();
        assert!(write_index_json(&link_out, &doc).is_err());
    }
}
