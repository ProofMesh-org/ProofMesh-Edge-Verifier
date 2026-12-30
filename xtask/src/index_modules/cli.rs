use super::{build_module_index, is_valid_artifact_url, write_index_json, IndexConfig, Result};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::ExitCode;
use url::Url;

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

pub(super) fn run(args: Vec<String>) -> Result<String> {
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

pub(super) fn resolve_r2_url(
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
