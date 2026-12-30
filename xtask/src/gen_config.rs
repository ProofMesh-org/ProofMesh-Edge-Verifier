//! Operator configuration generator:
//! - `cargo run -p xtask -- gen-config environments ...` -> `environments.json`
//! - `cargo run -p xtask -- gen-config central ...`      -> `central.json`
//!
//! Produces exact JSON schemas accepted by `pmev-server` (`edge_api::read_environments`
//! and `central_setup::read_config`) without depending on any internal workspace crate.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};
use url::Url;

const MAX_IDENTIFIER_LEN: usize = 128;
const MAX_URL_BYTES: usize = 2_048;
const MAX_PACKS: usize = 1_024;
const MAX_PACK_BYTES: u64 = 512 * 1024 * 1024;
const MAX_PACK_MANIFEST_BYTES: u32 = 8 * 1024 * 1024;
const MAX_TSV_BYTES: u64 = 16 * 1024 * 1024;
const MAX_ENVIRONMENT_FILE_BYTES: u64 = 8 * 1024 * 1024;
const MAX_CENTRAL_CONFIG_BYTES: u64 = 4 * 1024 * 1024;
/// Matches `statement_compiler::MAX_DEPTH`.
const MAX_DEPTH: usize = 64;

const USAGE: &str = "\
usage: xtask gen-config <subcommand> [options]

  environments --env-id <id> --toolchain <tc> --packs-tsv <path> --base-url <url>
               [--packs-dir <dir>] [--merge] [--out <file>]

  central      --env-id <id> --lean <dir> --exporter <bin> --replay <bin> [--sieve <bin>]
               --library <dir=packs.tsv> [--library <dir2=packs2.tsv> ...]
               --preload <Mod> [--preload <Mod2> ...] [--merge] [--out <file>]

Without --out, JSON is written to stdout.
With --out, an existing file is not overwritten unless --merge is also passed.";

type Result<T> = std::result::Result<T, String>;

// ----------------------------------------------------------------- JSON models

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackRefDoc {
    pub pack_id: String,
    pub bao_root: String,
    pub size: u64,
    pub r2_url: String,
    pub manifest_url: String,
    pub manifest_size: u32,
    pub outboard_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dictionary_url: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub p2p_peers: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EdgeEnvironmentDoc {
    pub toolchain: String,
    pub base_packs: Vec<PackRefDoc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProgramDoc {
    pub program: PathBuf,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestFileDoc {
    pub file: PathBuf,
    pub pack_id: String,
    pub bao_root: String,
    pub size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LibraryDirDoc {
    pub dir: PathBuf,
    pub manifests: Vec<ManifestFileDoc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourcesDoc {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workers: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel_threads: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel_memory_mb: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compiler_memory_mb: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub startup_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub check_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proofs_per_process: Option<NonZeroU32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CentralEnvironmentDoc {
    pub lean: PathBuf,
    pub native: BTreeMap<String, String>,
    pub exporter: ProgramDoc,
    pub library: Vec<LibraryDirDoc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sieve: Option<ProgramDoc>,
    pub replay: ProgramDoc,
    pub preload: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resources: Option<ResourcesDoc>,
}

// ----------------------------------------------------------------- CLI entry

pub fn main(args: Vec<String>) -> ExitCode {
    match run(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("gen-config: {message}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: Vec<String>) -> Result<()> {
    let mut args = args.into_iter();
    let command = args.next().unwrap_or_default();
    if matches!(command.as_str(), "" | "-h" | "--help" | "help") {
        return Err(USAGE.into());
    }
    let mut options = Options::parse(args)?;
    match command.as_str() {
        "environments" => {
            let env_id = options.one("env-id")?;
            let toolchain = options.one("toolchain")?;
            let packs_tsv = PathBuf::from(options.one("packs-tsv")?);
            let base_url = options.one("base-url")?;
            let packs_dir = options.maybe("packs-dir")?.map(PathBuf::from);
            let merge = options.flag("merge")?;
            let out = options.maybe("out")?.map(PathBuf::from);
            options.finish()?;
            if merge && out.is_none() {
                return Err("--merge requires --out <file>".into());
            }
            let env_doc = build_edge_environment(
                &env_id,
                &toolchain,
                &packs_tsv,
                packs_dir.as_deref(),
                &base_url,
            )?;
            emit_config_map(
                env_id,
                env_doc,
                out.as_deref(),
                merge,
                MAX_ENVIRONMENT_FILE_BYTES,
            )
        }
        "central" => {
            let env_id = options.one("env-id")?;
            let lean = PathBuf::from(options.one("lean")?);
            let exporter = PathBuf::from(options.one("exporter")?);
            let sieve = options.maybe("sieve")?.map(PathBuf::from);
            let replay = PathBuf::from(options.one("replay")?);
            let library_specs = options.many("library");
            let preloads = options.many("preload");
            let merge = options.flag("merge")?;
            let out = options.maybe("out")?.map(PathBuf::from);
            options.finish()?;
            if merge && out.is_none() {
                return Err("--merge requires --out <file>".into());
            }
            let libraries = parse_library_specs(&library_specs)?;
            let central_doc = build_central_environment(
                &env_id,
                &lean,
                &exporter,
                sieve.as_deref(),
                &replay,
                &libraries,
                &preloads,
            )?;
            emit_config_map(
                env_id,
                central_doc,
                out.as_deref(),
                merge,
                MAX_CENTRAL_CONFIG_BYTES,
            )
        }
        _ => Err(format!("unknown subcommand `{command}`\n\n{USAGE}")),
    }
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

    fn many(&mut self, name: &str) -> Vec<String> {
        self.0.remove(name).unwrap_or_default()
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

    fn flag(&mut self, name: &str) -> Result<bool> {
        match self.0.remove(name) {
            None => Ok(false),
            Some(values) if values.is_empty() => Ok(true),
            Some(_) => Err(format!("--{name} does not take a value")),
        }
    }

    fn finish(&self) -> Result<()> {
        match self.0.keys().next() {
            None => Ok(()),
            Some(name) => Err(format!("unknown option --{name}\n\n{USAGE}")),
        }
    }
}

// ----------------------------------------------------------------- validators

/// Matches `pmev_contract::pm_v1::is_valid_identifier`.
fn is_valid_identifier(value: &str) -> bool {
    (1..=MAX_IDENTIFIER_LEN).contains(&value.len())
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_:.".contains(&c))
}

/// Matches `pmev_contract::pm_v1::is_valid_lean_toolchain`.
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

/// Matches `pmev_contract::pm_v1::is_valid_sha256_hex`.
fn is_valid_hex64(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Matches `pmev_contract::lane::valid_module_name`.
fn is_valid_module_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 256
        && name.split('.').all(|part| {
            let mut bytes = part.bytes();
            bytes.next().is_some_and(|b| b.is_ascii_alphabetic())
                && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
        })
}

/// Matches `pmev_contract::edge_v2::is_valid_artifact_url` plus full URL syntax checks.
/// Permits `https://` or plain `http://` to literal loopback (`127.0.0.1` or `[::1]`).
fn is_valid_artifact_url(value: &str) -> bool {
    if value.len() > MAX_URL_BYTES || !value.bytes().all(|b| b.is_ascii_graphic()) {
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

fn validate_base_url(base_url: &str) -> Result<String> {
    if !is_valid_artifact_url(base_url) {
        return Err(format!(
            "invalid --base-url `{base_url}`: must be https:// or loopback http:// (127.0.0.1 / [::1]) without userinfo"
        ));
    }
    let parsed = Url::parse(base_url).map_err(|e| format!("invalid --base-url: {e}"))?;
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err("--base-url must not contain query or fragment components".into());
    }
    Ok(base_url.trim_end_matches('/').to_owned())
}

// ----------------------------------------------------------------- packs.tsv

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackTsvRow {
    pub pack_id: String,
    pub bao_root: String,
    pub size: u64,
    pub toolchain: String,
}

/// Parses `packs.tsv` emitted by `pmev-pack build` (`pack_id\tbao_root\tsize\ttoolchain[\t...]`).
pub fn parse_packs_tsv(path: &Path) -> Result<Vec<PackTsvRow>> {
    let bytes = read_bounded_regular(path, MAX_TSV_BYTES)?;
    let text =
        String::from_utf8(bytes).map_err(|_| format!("{}: not valid UTF-8", path.display()))?;
    let mut rows = Vec::new();
    let mut seen = BTreeSet::new();
    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim_end_matches('\r');
        if line.trim().is_empty() {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() < 4 {
            return Err(format!(
                "{}:{line_no}: expected at least 4 tab-separated columns (pack_id, bao_root, size, toolchain)",
                path.display()
            ));
        }
        let (pack_id, bao_root, size_str, toolchain) = (cols[0], cols[1], cols[2], cols[3]);
        if !is_valid_identifier(pack_id) {
            return Err(format!(
                "{}:{line_no}: invalid pack_id `{pack_id}`",
                path.display()
            ));
        }
        if !seen.insert(pack_id.to_owned()) {
            return Err(format!(
                "{}:{line_no}: duplicate pack_id `{pack_id}`",
                path.display()
            ));
        }
        if !is_valid_hex64(bao_root) {
            return Err(format!(
                "{}:{line_no}: invalid bao_root for `{pack_id}`",
                path.display()
            ));
        }
        let size: u64 = size_str.parse().map_err(|_| {
            format!(
                "{}:{line_no}: invalid pack size `{size_str}`",
                path.display()
            )
        })?;
        if !(1..=MAX_PACK_BYTES).contains(&size) {
            return Err(format!(
                "{}:{line_no}: pack `{pack_id}` size {size} out of range (1..={MAX_PACK_BYTES})",
                path.display()
            ));
        }
        if !is_valid_lean_toolchain(toolchain) {
            return Err(format!(
                "{}:{line_no}: invalid toolchain `{toolchain}` for `{pack_id}`",
                path.display()
            ));
        }
        rows.push(PackTsvRow {
            pack_id: pack_id.to_owned(),
            bao_root: bao_root.to_owned(),
            size,
            toolchain: toolchain.to_owned(),
        });
        if rows.len() > MAX_PACKS {
            return Err(format!(
                "{}: exceeds maximum of {MAX_PACKS} packs",
                path.display()
            ));
        }
    }
    if rows.is_empty() {
        return Err(format!("{}: contains no pack entries", path.display()));
    }
    Ok(rows)
}

fn default_packs_dir(packs_tsv: &Path) -> PathBuf {
    match packs_tsv.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_owned(),
        _ => PathBuf::from("."),
    }
}

fn check_ltoc_file(packs_dir: &Path, pack_id: &str) -> Result<(PathBuf, u32)> {
    let ltoc_path = packs_dir.join(format!("{pack_id}.ltoc"));
    let meta = match fs::metadata(&ltoc_path) {
        Ok(meta) => meta,
        Err(err) => {
            let draft = packs_dir.join(format!("{pack_id}.ltoc.draft"));
            if draft.exists() {
                return Err(format!(
                    "{}: missing signed manifest (found unsigned `{}`; sign and merge first)",
                    ltoc_path.display(),
                    draft.display()
                ));
            }
            return Err(format!("{}: {err}", ltoc_path.display()));
        }
    };
    if !meta.is_file() {
        return Err(format!("{}: not a regular file", ltoc_path.display()));
    }
    let len = meta.len();
    if len == 0 || len > u64::from(MAX_PACK_MANIFEST_BYTES) {
        return Err(format!(
            "{}: manifest size {len} out of range (1..={MAX_PACK_MANIFEST_BYTES})",
            ltoc_path.display()
        ));
    }
    Ok((ltoc_path, len as u32))
}

// ----------------------------------------------------------------- environments

pub fn build_edge_environment(
    env_id: &str,
    toolchain: &str,
    packs_tsv: &Path,
    packs_dir: Option<&Path>,
    base_url: &str,
) -> Result<EdgeEnvironmentDoc> {
    if !is_valid_identifier(env_id) {
        return Err(format!("invalid --env-id `{env_id}`"));
    }
    if !is_valid_lean_toolchain(toolchain) {
        return Err(format!("invalid --toolchain `{toolchain}`"));
    }
    let base = validate_base_url(base_url)?;
    let rows = parse_packs_tsv(packs_tsv)?;
    let dir = match packs_dir {
        Some(d) => d.to_owned(),
        None => default_packs_dir(packs_tsv),
    };
    if !dir.is_dir() {
        return Err(format!("{}: packs directory does not exist", dir.display()));
    }

    let mut base_packs = Vec::with_capacity(rows.len());
    for row in rows {
        if row.toolchain != toolchain {
            return Err(format!(
                "pack `{}` has toolchain `{}`, expected `{toolchain}`",
                row.pack_id, row.toolchain
            ));
        }
        let (_, manifest_size) = check_ltoc_file(&dir, &row.pack_id)?;
        let r2_url = format!("{base}/{}.lcas", row.pack_id);
        let manifest_url = format!("{base}/{}.ltoc", row.pack_id);
        let outboard_url = format!("{base}/{}.obao", row.pack_id);
        for url in [&r2_url, &manifest_url, &outboard_url] {
            if !is_valid_artifact_url(url) {
                return Err(format!("constructed pack URL is invalid: `{url}`"));
            }
        }
        base_packs.push(PackRefDoc {
            pack_id: row.pack_id,
            bao_root: row.bao_root,
            size: row.size,
            r2_url,
            manifest_url,
            manifest_size,
            outboard_url,
            dictionary_url: None,
            p2p_peers: Vec::new(),
        });
    }
    Ok(EdgeEnvironmentDoc {
        toolchain: toolchain.to_owned(),
        base_packs,
    })
}

// ----------------------------------------------------------------- central

fn parse_library_specs(specs: &[String]) -> Result<Vec<(PathBuf, PathBuf)>> {
    if specs.is_empty() {
        return Err("at least one --library <dir=packs.tsv> is required".into());
    }
    let mut out = Vec::with_capacity(specs.len());
    for spec in specs {
        let Some((dir, tsv)) = spec.split_once('=') else {
            return Err(format!(
                "invalid --library `{spec}`: expected `<dir=packs.tsv>`"
            ));
        };
        if dir.is_empty() || tsv.is_empty() {
            return Err(format!(
                "invalid --library `{spec}`: both directory and packs.tsv path must be non-empty"
            ));
        }
        out.push((PathBuf::from(dir), PathBuf::from(tsv)));
    }
    Ok(out)
}

/// Exact match to `crates/pmev-server/src/statement_compiler.rs::is_native`.
pub fn is_native(relative: &str) -> bool {
    let name = relative.to_ascii_lowercase();
    let file = name.rsplit('/').next().unwrap_or(&name);
    name.starts_with("bin/")
        || [".exe", ".dll", ".so", ".dylib"]
            .iter()
            .any(|extension| file.ends_with(extension))
        || file.contains(".so.")
}

/// Canonicalizes a path and strips the Windows `\\?\` verbatim prefix (matching
/// `statement_compiler::resolved`), since Lean does not understand verbatim paths.
fn resolved(path: &Path) -> Result<PathBuf> {
    let real = fs::canonicalize(path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(
        match real.to_str().and_then(|text| text.strip_prefix(r"\\?\")) {
            Some(rest) if !rest.starts_with("UNC") => PathBuf::from(rest),
            _ => real,
        },
    )
}

/// Recursively walks `dir` calling `visit` with `/`-separated relative paths for non-directories.
/// Rejects symlinked directories, matching `statement_compiler::walk`.
fn walk(
    dir: &Path,
    prefix: &str,
    depth: usize,
    visit: &mut dyn FnMut(&str, &Path) -> Result<()>,
) -> Result<()> {
    if depth > MAX_DEPTH {
        return Err(format!("{prefix} is nested too deep"));
    }
    let mut entries: Vec<_> = fs::read_dir(dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?
        .collect::<io::Result<Vec<_>>>()
        .map_err(|e| format!("{}: {e}", dir.display()))?;
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let path = entry.path();
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            return Err(format!("{}: non-UTF-8 file name", path.display()));
        };
        let relative = format!("{prefix}{name}");
        let kind = entry
            .file_type()
            .map_err(|e| format!("{}: {e}", path.display()))?;
        if kind.is_symlink() && path.is_dir() {
            return Err(format!("{relative} is a linked directory"));
        }
        if kind.is_dir() {
            walk(&path, &format!("{relative}/"), depth + 1, visit)?;
        } else {
            visit(&relative, &path)?;
        }
    }
    Ok(())
}

fn sha256_file(path: &Path) -> Result<String> {
    let mut file = File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("{}: not a regular file", path.display()));
    }
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn describe_program(label: &str, path: &Path) -> Result<ProgramDoc> {
    let abs = resolved(path).map_err(|e| format!("--{label}: {e}"))?;
    let digest = sha256_file(&abs).map_err(|e| format!("--{label}: {e}"))?;
    Ok(ProgramDoc {
        program: abs,
        sha256: digest,
    })
}

pub fn build_central_environment(
    env_id: &str,
    lean_dir: &Path,
    exporter: &Path,
    sieve: Option<&Path>,
    replay: &Path,
    libraries: &[(PathBuf, PathBuf)],
    preloads: &[String],
) -> Result<CentralEnvironmentDoc> {
    if !is_valid_identifier(env_id) {
        return Err(format!("invalid --env-id `{env_id}`"));
    }
    if libraries.is_empty() {
        return Err("at least one --library <dir=packs.tsv> is required".into());
    }
    if preloads.is_empty() {
        return Err("at least one --preload <Mod> is required".into());
    }
    let mut preload_seen = BTreeSet::new();
    for module in preloads {
        if !is_valid_module_name(module) {
            return Err(format!("invalid --preload module `{module}`"));
        }
        if !preload_seen.insert(module.as_str()) {
            return Err(format!("duplicate --preload module `{module}`"));
        }
    }

    let lean_abs = resolved(lean_dir).map_err(|e| format!("--lean: {e}"))?;
    if !lean_abs.is_dir() {
        return Err(format!(
            "--lean `{}` is not a directory",
            lean_abs.display()
        ));
    }
    let lean_bin = lean_abs
        .join("bin")
        .join(format!("lean{}", std::env::consts::EXE_SUFFIX));
    if !lean_bin.is_file() {
        return Err(format!(
            "--lean `{}` is missing `{}`",
            lean_abs.display(),
            lean_bin.display()
        ));
    }
    let mut native = BTreeMap::new();
    walk(&lean_abs, "", 0, &mut |relative, path| {
        if is_native(relative) {
            let digest = sha256_file(path)?;
            native.insert(relative.to_owned(), digest);
        }
        Ok(())
    })?;
    if native.is_empty() {
        return Err(format!(
            "--lean `{}` contains no native binaries or shared libraries",
            lean_abs.display()
        ));
    }

    let exporter_doc = describe_program("exporter", exporter)?;
    if let Some(exporter_dir) = exporter_doc.program.parent() {
        let neighbours = fs::read_dir(exporter_dir)
            .map_err(|e| format!("--exporter directory `{}`: {e}", exporter_dir.display()))?
            .count();
        if neighbours != 1 {
            return Err(format!(
                "--exporter `{}` must be alone in its directory `{}` (found {neighbours} entries)",
                exporter_doc.program.display(),
                exporter_dir.display()
            ));
        }
    }
    let sieve_doc = sieve
        .map(|path| describe_program("sieve", path))
        .transpose()?;
    let replay_doc = describe_program("replay", replay)?;

    let expected_lean_lib = lean_abs.join("lib").join("lean");
    let mut seen_packs = BTreeSet::new();
    let mut expected_toolchain: Option<String> = None;
    let mut library_docs = Vec::with_capacity(libraries.len());
    for (lib_dir, packs_tsv) in libraries {
        let dir_abs = resolved(lib_dir).map_err(|e| format!("--library dir: {e}"))?;
        if !dir_abs.is_dir() {
            return Err(format!(
                "--library dir `{}` is not a directory",
                dir_abs.display()
            ));
        }
        let rows = parse_packs_tsv(packs_tsv)?;
        let packs_dir = default_packs_dir(packs_tsv);
        let mut manifests = Vec::with_capacity(rows.len());
        for row in rows {
            if let Some(prev) = &expected_toolchain {
                if *prev != row.toolchain {
                    return Err(format!(
                        "library pack `{}` has toolchain `{}`, expected `{prev}`",
                        row.pack_id, row.toolchain
                    ));
                }
            } else {
                expected_toolchain = Some(row.toolchain.clone());
            }
            if !seen_packs.insert(row.pack_id.clone()) {
                return Err(format!(
                    "duplicate pack_id `{}` across libraries",
                    row.pack_id
                ));
            }
            let (ltoc_path, _) = check_ltoc_file(&packs_dir, &row.pack_id)?;
            let ltoc_abs = resolved(&ltoc_path)?;
            manifests.push(ManifestFileDoc {
                file: ltoc_abs,
                pack_id: row.pack_id,
                bao_root: row.bao_root,
                size: row.size,
            });
        }
        library_docs.push(LibraryDirDoc {
            dir: dir_abs,
            manifests,
        });
    }
    if !library_docs.iter().any(|lib| lib.dir == expected_lean_lib) {
        return Err(format!(
            "--library must include the toolchain library directory `{}`",
            expected_lean_lib.display()
        ));
    }

    Ok(CentralEnvironmentDoc {
        lean: lean_abs,
        native,
        exporter: exporter_doc,
        library: library_docs,
        sieve: sieve_doc,
        replay: replay_doc,
        preload: preloads.to_vec(),
        resources: None,
    })
}

// ----------------------------------------------------------------- I/O helpers

fn read_bounded_regular(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let file = File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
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

fn emit_config_map<T>(
    env_id: String,
    entry: T,
    out: Option<&Path>,
    merge: bool,
    max_bytes: u64,
) -> Result<()>
where
    T: Serialize + for<'de> Deserialize<'de>,
{
    let mut map: BTreeMap<String, T> = if merge {
        let path = out.ok_or("--merge requires --out <file>")?;
        if path.exists() {
            let existing = read_bounded_regular(path, max_bytes)?;
            serde_json::from_slice(&existing)
                .map_err(|e| format!("{}: existing JSON is invalid: {e}", path.display()))?
        } else {
            BTreeMap::new()
        }
    } else {
        BTreeMap::new()
    };
    map.insert(env_id, entry);

    let mut bytes = serde_json::to_vec_pretty(&map).map_err(|e| e.to_string())?;
    bytes.push(b'\n');
    if bytes.len() as u64 > max_bytes {
        return Err(format!("generated JSON exceeds limit of {max_bytes} bytes"));
    }

    match out {
        None => {
            io::stdout()
                .write_all(&bytes)
                .map_err(|e| format!("stdout: {e}"))?;
            Ok(())
        }
        Some(path) if merge => write_atomic(path, &bytes),
        Some(path) => write_new(path, &bytes),
    }
}

fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o644);
    options
        .open(path)
        .and_then(|mut file| file.write_all(bytes).and_then(|()| file.sync_all()))
        .map_err(|e| {
            if e.kind() == io::ErrorKind::AlreadyExists {
                format!(
                    "{}: already exists (pass --merge to update an existing file)",
                    path.display()
                )
            } else {
                format!("{}: {e}", path.display())
            }
        })
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    static SEQ: AtomicU64 = AtomicU64::new(0);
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
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o644);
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
    Ok(())
}

// ----------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    type EnvironmentsConfigDoc = BTreeMap<String, EdgeEnvironmentDoc>;
    type CentralConfigDoc = BTreeMap<String, CentralEnvironmentDoc>;

    const TC: &str = "leanprover/lean4:v4.36.0";

    fn sha(bytes: &[u8]) -> String {
        hex::encode(Sha256::digest(bytes))
    }

    fn write_file(path: &Path, data: &[u8]) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, data).unwrap();
    }

    fn fake_packs(dir: &Path, packs: &[(&str, u64, &[u8])]) -> PathBuf {
        fs::create_dir_all(dir).unwrap();
        let mut tsv = String::new();
        for (pack_id, size, ltoc_bytes) in packs {
            let bao_root = sha(pack_id.as_bytes());
            tsv.push_str(&format!("{pack_id}\t{bao_root}\t{size}\t{TC}\t12\t9999\n"));
            write_file(&dir.join(format!("{pack_id}.ltoc")), ltoc_bytes);
        }
        let tsv_path = dir.join("packs.tsv");
        fs::write(&tsv_path, tsv).unwrap();
        tsv_path
    }

    #[test]
    fn environments_json_generation_and_merge_round_trip() {
        let tmp = TempDir::new().unwrap();
        let packs_dir = tmp.path().join("packs");
        let tsv = fake_packs(
            &packs_dir,
            &[
                ("base-e7-0000", 123_456, b"signed-ltoc-0"),
                ("base-e7-0001", 654_321, b"signed-ltoc-1-longer"),
            ],
        );
        let out = tmp.path().join("environments.json");

        run(vec![
            "environments".into(),
            "--env-id".into(),
            "lean436".into(),
            "--toolchain".into(),
            TC.into(),
            "--packs-tsv".into(),
            tsv.to_str().unwrap().into(),
            "--base-url".into(),
            "https://packs.example.org/mathlib/".into(),
            "--out".into(),
            out.to_str().unwrap().into(),
        ])
        .unwrap();

        let parsed: EnvironmentsConfigDoc =
            serde_json::from_slice(&fs::read(&out).unwrap()).unwrap();
        assert_eq!(parsed.len(), 1);
        let env = &parsed["lean436"];
        assert_eq!(env.toolchain, TC);
        assert_eq!(env.base_packs.len(), 2);
        assert_eq!(env.base_packs[0].pack_id, "base-e7-0000");
        assert_eq!(env.base_packs[0].bao_root, sha(b"base-e7-0000"));
        assert_eq!(env.base_packs[0].size, 123_456);
        assert_eq!(
            env.base_packs[0].r2_url,
            "https://packs.example.org/mathlib/base-e7-0000.lcas"
        );
        assert_eq!(
            env.base_packs[0].manifest_url,
            "https://packs.example.org/mathlib/base-e7-0000.ltoc"
        );
        assert_eq!(
            env.base_packs[0].manifest_size,
            b"signed-ltoc-0".len() as u32
        );
        assert_eq!(
            env.base_packs[0].outboard_url,
            "https://packs.example.org/mathlib/base-e7-0000.obao"
        );
        assert_eq!(
            env.base_packs[1].manifest_size,
            b"signed-ltoc-1-longer".len() as u32
        );

        // Overwriting without --merge is refused.
        let overwrite_err = run(vec![
            "environments".into(),
            "--env-id".into(),
            "lean436-dev".into(),
            "--toolchain".into(),
            TC.into(),
            "--packs-tsv".into(),
            tsv.to_str().unwrap().into(),
            "--base-url".into(),
            "http://127.0.0.1:8080/packs".into(),
            "--out".into(),
            out.to_str().unwrap().into(),
        ])
        .unwrap_err();
        assert!(overwrite_err.contains("--merge"), "{overwrite_err}");

        // Merging adds a second environment with loopback HTTP while keeping the first.
        run(vec![
            "environments".into(),
            "--env-id".into(),
            "lean436-dev".into(),
            "--toolchain".into(),
            TC.into(),
            "--packs-tsv".into(),
            tsv.to_str().unwrap().into(),
            "--base-url".into(),
            "http://127.0.0.1:8080/packs".into(),
            "--merge".into(),
            "--out".into(),
            out.to_str().unwrap().into(),
        ])
        .unwrap();

        let merged: EnvironmentsConfigDoc =
            serde_json::from_slice(&fs::read(&out).unwrap()).unwrap();
        assert_eq!(merged.len(), 2);
        assert_eq!(merged["lean436"], *env);
        assert_eq!(
            merged["lean436-dev"].base_packs[0].r2_url,
            "http://127.0.0.1:8080/packs/base-e7-0000.lcas"
        );
    }

    #[test]
    fn environments_rejects_bad_urls_missing_ltoc_and_mismatched_toolchain() {
        let tmp = TempDir::new().unwrap();
        let packs_dir = tmp.path().join("packs");
        let tsv = fake_packs(&packs_dir, &[("p0", 100, b"ltoc")]);

        for bad_url in [
            "http://packs.example.org/p",
            "http://localhost:8080/p",
            "https://user:pass@packs.example.org/p",
            "ftp://packs.example.org/p",
            "https://packs.example.org/p?token=1",
            "https://packs.example.org/p#frag",
            "https://packs.example.org/has space",
        ] {
            let err = build_edge_environment("env1", TC, &tsv, None, bad_url).unwrap_err();
            assert!(err.contains("base-url"), "{bad_url}: {err}");
        }

        // Loopback IPv6 is accepted.
        assert!(build_edge_environment("env1", TC, &tsv, None, "http://[::1]:9000/packs").is_ok());

        // Mismatched toolchain is refused.
        let err = build_edge_environment(
            "env1",
            "leanprover/lean4:v4.37.0",
            &tsv,
            None,
            "https://packs.example.org",
        )
        .unwrap_err();
        assert!(err.contains("toolchain"), "{err}");

        // Missing .ltoc (with .ltoc.draft hint) is refused.
        fs::remove_file(packs_dir.join("p0.ltoc")).unwrap();
        write_file(&packs_dir.join("p0.ltoc.draft"), b"draft");
        let err = build_edge_environment("env1", TC, &tsv, None, "https://packs.example.org")
            .unwrap_err();
        assert!(err.contains("ltoc.draft"), "{err}");
    }

    fn lean_executable() -> String {
        format!("bin/lean{}", std::env::consts::EXE_SUFFIX)
    }

    #[test]
    fn central_json_hashes_all_native_files_and_libraries() {
        let tmp = TempDir::new().unwrap();
        let lean = tmp.path().join("lean");
        write_file(&lean.join(lean_executable()), b"lean-binary");
        write_file(&lean.join("bin/leanc"), b"leanc-binary");
        write_file(&lean.join("lib/lean/libleanshared.so"), b"shared-so");
        write_file(&lean.join("lib/lean/libfoo.so.1.2"), b"versioned-so");
        write_file(&lean.join("lib/lean/helper.DLL"), b"windows-dll");
        write_file(&lean.join("lib/lean/mac.dylib"), b"mac-dylib");
        write_file(&lean.join("lib/lean/tool.exe"), b"win-exe");
        // Non-native files must be ignored in `native`.
        write_file(&lean.join("lib/lean/Init.olean"), b"olean-bytes");
        write_file(&lean.join("share/lean/README.md"), b"readme");

        let exporter = tmp.path().join("exporter/kproof-export");
        let sieve = tmp.path().join("bins/fast-lean-kernel");
        let replay = tmp.path().join("bins/kproof-replay");
        write_file(&exporter, b"exporter-bin");
        write_file(&sieve, b"sieve-bin");
        write_file(&replay, b"replay-bin");

        let lib_lean = lean.join("lib/lean");
        let lib_math = tmp.path().join("mathlib");
        fs::create_dir_all(&lib_math).unwrap();
        let tsv_lean = fake_packs(
            &tmp.path().join("packs-lean"),
            &[("lean-0", 1000, b"ltoc0")],
        );
        let tsv_math = fake_packs(
            &tmp.path().join("packs-math"),
            &[("math-0", 2000, b"ltoc1"), ("math-1", 3000, b"ltoc2")],
        );

        let out = tmp.path().join("central.json");
        run(vec![
            "central".into(),
            "--env-id".into(),
            "lean436".into(),
            "--lean".into(),
            lean.to_str().unwrap().into(),
            "--exporter".into(),
            exporter.to_str().unwrap().into(),
            "--sieve".into(),
            sieve.to_str().unwrap().into(),
            "--replay".into(),
            replay.to_str().unwrap().into(),
            "--library".into(),
            format!("{}={}", lib_lean.display(), tsv_lean.display()),
            "--library".into(),
            format!("{}={}", lib_math.display(), tsv_math.display()),
            "--preload".into(),
            "Init".into(),
            "--preload".into(),
            "Mathlib".into(),
            "--out".into(),
            out.to_str().unwrap().into(),
        ])
        .unwrap();

        let config: CentralConfigDoc = serde_json::from_slice(&fs::read(&out).unwrap()).unwrap();
        let env = &config["lean436"];
        assert!(env.lean.is_absolute());
        assert_eq!(env.exporter.sha256, sha(b"exporter-bin"));
        assert_eq!(env.sieve.as_ref().unwrap().sha256, sha(b"sieve-bin"));
        assert_eq!(env.replay.sha256, sha(b"replay-bin"));
        assert_eq!(env.preload, ["Init", "Mathlib"]);
        assert_eq!(env.resources, None);

        // D46: omitting --sieve produces a valid official-only central.json with no `sieve` field.
        let out_official = tmp.path().join("central-official-only.json");
        run(vec![
            "central".into(),
            "--env-id".into(),
            "lean436".into(),
            "--lean".into(),
            lean.to_str().unwrap().into(),
            "--exporter".into(),
            exporter.to_str().unwrap().into(),
            "--replay".into(),
            replay.to_str().unwrap().into(),
            "--library".into(),
            format!("{}={}", lib_lean.display(), tsv_lean.display()),
            "--preload".into(),
            "Init".into(),
            "--out".into(),
            out_official.to_str().unwrap().into(),
        ])
        .unwrap();
        let raw_official = fs::read_to_string(&out_official).unwrap();
        assert!(!raw_official.contains("\"sieve\""));
        let official_cfg: CentralConfigDoc = serde_json::from_str(&raw_official).unwrap();
        assert_eq!(official_cfg["lean436"].sieve, None);
        assert_eq!(official_cfg["lean436"].replay.sha256, sha(b"replay-bin"));

        let expected_native = BTreeMap::from([
            (lean_executable(), sha(b"lean-binary")),
            ("bin/leanc".to_owned(), sha(b"leanc-binary")),
            ("lib/lean/helper.DLL".to_owned(), sha(b"windows-dll")),
            ("lib/lean/libfoo.so.1.2".to_owned(), sha(b"versioned-so")),
            ("lib/lean/libleanshared.so".to_owned(), sha(b"shared-so")),
            ("lib/lean/mac.dylib".to_owned(), sha(b"mac-dylib")),
            ("lib/lean/tool.exe".to_owned(), sha(b"win-exe")),
        ]);
        assert_eq!(env.native, expected_native);
        assert_eq!(env.library.len(), 2);
        assert_eq!(env.library[0].manifests.len(), 1);
        assert_eq!(env.library[0].manifests[0].pack_id, "lean-0");
        assert!(env.library[0].manifests[0].file.is_absolute());
        assert_eq!(env.library[1].manifests.len(), 2);
        assert_eq!(env.library[1].manifests[1].size, 3000);
    }

    #[test]
    fn central_rejects_missing_files_and_bad_options() {
        let tmp = TempDir::new().unwrap();
        let lean = tmp.path().join("lean");
        write_file(&lean.join(lean_executable()), b"lean");
        let exporter = tmp.path().join("exporter/kproof-export");
        write_file(&exporter, b"exp");
        let ok_bin = tmp.path().join("bins/ok-bin");
        write_file(&ok_bin, b"bin");
        let missing = tmp.path().join("does-not-exist");
        let lib = lean.join("lib/lean");
        fs::create_dir_all(&lib).unwrap();
        let tsv = fake_packs(&tmp.path().join("packs"), &[("p0", 100, b"ltoc")]);

        // Missing replay binary.
        let err = build_central_environment(
            "env1",
            &lean,
            &exporter,
            Some(&ok_bin),
            &missing,
            &[(lib.clone(), tsv.clone())],
            &["Init".into()],
        )
        .unwrap_err();
        assert!(err.contains("--replay"), "{err}");

        // Invalid preload module name.
        let err = build_central_environment(
            "env1",
            &lean,
            &exporter,
            Some(&ok_bin),
            &ok_bin,
            &[(lib.clone(), tsv.clone())],
            &["../Evil".into()],
        )
        .unwrap_err();
        assert!(err.contains("preload"), "{err}");

        // Exporter not alone in its directory.
        write_file(&tmp.path().join("exporter/neighbor.dll"), b"bad");
        let err = build_central_environment(
            "env1",
            &lean,
            &exporter,
            None,
            &ok_bin,
            &[(lib, tsv.clone())],
            &["Init".into()],
        )
        .unwrap_err();
        assert!(err.contains("must be alone"), "{err}");
        fs::remove_file(tmp.path().join("exporter/neighbor.dll")).unwrap();

        // Missing toolchain `lib/lean` among `--library` entries.
        let other_lib = tmp.path().join("other-lib");
        fs::create_dir_all(&other_lib).unwrap();
        let err = build_central_environment(
            "env1",
            &lean,
            &exporter,
            None,
            &ok_bin,
            &[(other_lib, tsv)],
            &["Init".into()],
        )
        .unwrap_err();
        assert!(err.contains("toolchain library directory"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn central_rejects_symlinked_directories_under_lean() {
        use std::os::unix::fs::symlink;

        let tmp = TempDir::new().unwrap();
        let lean = tmp.path().join("lean");
        write_file(&lean.join("bin/lean"), b"lean");
        let outside = tmp.path().join("outside");
        write_file(&outside.join("evil.so"), b"evil");
        symlink(&outside, lean.join("lib")).unwrap();

        let bin = tmp.path().join("bin");
        write_file(&bin, b"bin");
        let lib = tmp.path().join("lib");
        fs::create_dir_all(&lib).unwrap();
        let tsv = fake_packs(&tmp.path().join("packs"), &[("p0", 100, b"ltoc")]);

        let err = build_central_environment(
            "env1",
            &lean,
            &bin,
            Some(&bin),
            &bin,
            &[(lib, tsv)],
            &["Init".into()],
        )
        .unwrap_err();
        assert!(err.contains("linked directory"), "{err}");
    }

    #[test]
    fn is_native_matches_statement_compiler_rules() {
        for native in [
            "bin/lean",
            "bin/anything",
            "lib/libleanshared.so",
            "lib/libleanshared.so.4",
            "lib/foo.dll",
            "lib/foo.DLL",
            "lib/bar.dylib",
            "tools/sub/helper.exe",
        ] {
            assert!(is_native(native), "expected native: {native}");
        }
        for not_native in [
            "lib/lean/Init.olean",
            "lib/lean/Init.olean.private",
            "lib/lean/Init.ir",
            "share/lean/file.txt",
            "sbin/not-bin",
            "lib/also_not_so",
        ] {
            assert!(!is_native(not_native), "expected non-native: {not_native}");
        }
    }

    #[test]
    fn packs_dir_override_crlf_tsv_and_duplicate_pack_rejection() {
        let tmp = TempDir::new().unwrap();
        let tsv_dir = tmp.path().join("meta");
        let ltoc_dir = tmp.path().join("signed-ltocs");
        fs::create_dir_all(&tsv_dir).unwrap();
        fs::create_dir_all(&ltoc_dir).unwrap();
        let root = sha(b"p0");
        let tsv = tsv_dir.join("packs.tsv");
        fs::write(&tsv, format!("p0\t{root}\t4096\t{TC}\t1\t8192\r\n\r\n")).unwrap();
        write_file(&ltoc_dir.join("p0.ltoc"), b"signed-bytes");

        let env = build_edge_environment(
            "env1",
            TC,
            &tsv,
            Some(&ltoc_dir),
            "https://packs.example.org/r",
        )
        .unwrap();
        assert_eq!(env.base_packs.len(), 1);
        assert_eq!(
            env.base_packs[0].manifest_size,
            b"signed-bytes".len() as u32
        );

        // Duplicate pack_id in packs.tsv is refused.
        let dup_tsv = tsv_dir.join("dup.tsv");
        fs::write(
            &dup_tsv,
            format!("p0\t{root}\t4096\t{TC}\n\np0\t{root}\t4096\t{TC}\n"),
        )
        .unwrap();
        let err = parse_packs_tsv(&dup_tsv).unwrap_err();
        assert!(err.contains("duplicate pack_id"), "{err}");

        // Malformed row (<4 columns) is refused.
        let bad_tsv = tsv_dir.join("bad.tsv");
        fs::write(&bad_tsv, format!("p0\t{root}\t4096\n")).unwrap();
        assert!(parse_packs_tsv(&bad_tsv).is_err());

        // --merge without --out is refused.
        let err = run(vec![
            "environments".into(),
            "--env-id".into(),
            "env1".into(),
            "--toolchain".into(),
            TC.into(),
            "--packs-tsv".into(),
            tsv.to_str().unwrap().into(),
            "--packs-dir".into(),
            ltoc_dir.to_str().unwrap().into(),
            "--base-url".into(),
            "https://packs.example.org".into(),
            "--merge".into(),
        ])
        .unwrap_err();
        assert!(err.contains("--merge requires --out"), "{err}");
    }

    #[test]
    fn central_merge_preserves_existing_environment_resources() {
        let tmp = TempDir::new().unwrap();
        let lean = tmp.path().join("lean");
        write_file(&lean.join(lean_executable()), b"lean");
        let exporter = tmp.path().join("exporter/kproof-export");
        write_file(&exporter, b"exp");
        let bin = tmp.path().join("bins/bin");
        write_file(&bin, b"bin");
        let lib = lean.join("lib/lean");
        fs::create_dir_all(&lib).unwrap();
        let tsv = fake_packs(&tmp.path().join("packs"), &[("p0", 100, b"ltoc")]);
        let out = tmp.path().join("central.json");

        // Pre-populate an existing environment with custom `resources`.
        let existing = serde_json::json!({
            "existing-env": {
                "lean": resolved(&lean).unwrap(),
                "native": { (lean_executable()): sha(b"lean") },
                "exporter": { "program": resolved(&exporter).unwrap(), "sha256": sha(b"exp") },
                "library": [{ "dir": resolved(&lib).unwrap(), "manifests": [] }],
                "sieve": { "program": resolved(&bin).unwrap(), "sha256": sha(b"bin") },
                "replay": { "program": resolved(&bin).unwrap(), "sha256": sha(b"bin") },
                "preload": ["Init"],
                "resources": { "workers": 2, "kernel_memory_mb": 8192 }
            }
        });
        fs::write(&out, serde_json::to_vec_pretty(&existing).unwrap()).unwrap();

        run(vec![
            "central".into(),
            "--env-id".into(),
            "new-env".into(),
            "--lean".into(),
            lean.to_str().unwrap().into(),
            "--exporter".into(),
            exporter.to_str().unwrap().into(),
            "--sieve".into(),
            bin.to_str().unwrap().into(),
            "--replay".into(),
            bin.to_str().unwrap().into(),
            "--library".into(),
            format!("{}={}", lib.display(), tsv.display()),
            "--preload".into(),
            "Init".into(),
            "--merge".into(),
            "--out".into(),
            out.to_str().unwrap().into(),
        ])
        .unwrap();

        let merged: CentralConfigDoc = serde_json::from_slice(&fs::read(&out).unwrap()).unwrap();
        assert_eq!(merged.len(), 2);
        assert_eq!(
            merged["existing-env"].resources.as_ref().unwrap().workers,
            Some(2)
        );
        assert_eq!(
            merged["existing-env"]
                .resources
                .as_ref()
                .unwrap()
                .kernel_memory_mb,
            Some(8192)
        );
        assert_eq!(merged["new-env"].preload, ["Init"]);
    }
}
