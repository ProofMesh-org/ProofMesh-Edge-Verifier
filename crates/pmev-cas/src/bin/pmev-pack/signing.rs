use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::Path;

use blake3::Hash;
use pmev_cas::packfile::signing::{Content, Document};
use pmev_cas::packfile::{TrustRoot, TrustRootSpec, BASE_NAMESPACES, MAX_TOC_LEN};

use super::{key_bytes, read_bounded, signing_key, write_new, Result, DRAFT, PART, USAGE};

/// `NAME`, `NAME.draft` and `NAME.part` are stages of the same document.
fn stem(path: &Path) -> Result<String> {
    let name = path.file_name().and_then(|name| name.to_str());
    let name = name.ok_or_else(|| format!("{}: bad file name", path.display()))?;
    let stem = [DRAFT, PART].iter().find_map(|end| name.strip_suffix(end));
    Ok(stem.unwrap_or(name).to_owned())
}

pub(super) fn load_document(path: &Path) -> Result<(String, Document)> {
    let context = |e: &dyn std::fmt::Display| format!("{}: {e}", path.display());
    let document =
        Document::decode(&read_bounded(path, MAX_TOC_LEN as u64)?).map_err(|e| context(&e))?;
    let name = stem(path)?;
    if let Content::Manifest(manifest) = document.content() {
        if name != format!("{}.ltoc", manifest.pack_id) {
            return Err(context(&format!("contains pack {}", manifest.pack_id)).into());
        }
    }
    Ok((name, document))
}

/// One document, or all documents with this suffix in a directory, sorted by name.
pub(super) fn load_documents(path: &Path, suffix: &str) -> Result<BTreeMap<String, Document>> {
    if !path.is_dir() {
        return Ok(BTreeMap::from([load_document(path)?]));
    }
    let mut documents = BTreeMap::new();
    for entry in fs::read_dir(path)? {
        let path = entry?.path();
        if path.to_string_lossy().ends_with(suffix) {
            let (name, document) = load_document(&path)?;
            documents.insert(name, document);
        }
    }
    if documents.is_empty() {
        return Err(format!("{}: no {suffix} files", path.display()).into());
    }
    Ok(documents)
}

/// What a key holder has to check. The last line covers all documents and is the value to compare
/// with the other holders; it does not depend on signatures.
pub(super) fn describe(documents: &BTreeMap<String, Document>) -> String {
    let mut out = String::new();
    let mut all = blake3::Hasher::new();
    let list = |keys: &[[u8; 32]]| {
        let keys = keys.iter().map(|key| format!("\"{}\"", Hash::from(*key)));
        keys.collect::<Vec<_>>().join(", ")
    };
    for (name, document) in documents {
        let hash = document.content_hash();
        all.update(format!("{hash}  {name}\n").as_bytes());
        out += &format!("{}\n", name.escape_default());
        match document.content() {
            Content::Manifest(manifest) => {
                let mut names: BTreeMap<&str, usize> = BTreeMap::new();
                for module in &manifest.modules {
                    *names
                        .entry(module.name.split('.').next().unwrap_or_default())
                        .or_default() += 1;
                }
                // Module names may hold any Unicode text; do not let it disturb the terminal.
                let names: Vec<String> = names
                    .iter()
                    .map(|(name, count)| format!("{} {count}", name.escape_default()))
                    .collect();
                out += &format!(
                    "  toolchain  {}\n  epoch      {}\n  modules    {} ({})\n  lcas       {} bytes, bao root {}\n",
                    manifest.toolchain,
                    manifest.epoch,
                    manifest.modules.len(),
                    names.join(", "),
                    manifest.lcas_len,
                    manifest.lcas_root,
                );
            }
            Content::TrustRoot(root) => {
                let spec = root.spec();
                // The shape of `pack_trust_root` in the worker and server configuration.
                out += &format!(
                    "  {{\"version\": {}, \"base_keys\": [{}], \"base_threshold\": {}, \
                     \"extension_keys\": [{}], \"extension_threshold\": {}, \
                     \"reserved_namespaces\": [\"{}\"]}}\n",
                    spec.version,
                    list(&spec.base_keys),
                    spec.base_threshold,
                    list(&spec.extension_keys),
                    spec.extension_threshold,
                    spec.reserved_namespaces.join("\", \""),
                );
            }
        }
        out += &format!("  content    {hash}\n  signed by  ");
        let signers: Vec<String> = document
            .signers()
            .map(|key| Hash::from(*key).to_string())
            .collect();
        out += &if signers.is_empty() {
            "nobody\n".to_owned()
        } else {
            signers.join(", ") + "\n"
        };
    }
    out + &format!(
        "{} documents, combined BLAKE3 {}\n",
        documents.len(),
        all.finalize()
    )
}

pub(super) fn write_all(
    out: &Path,
    suffix: &str,
    documents: &BTreeMap<String, Document>,
) -> Result<()> {
    fs::create_dir_all(out)?;
    for (name, document) in documents {
        write_new(&out.join(format!("{name}{suffix}")), &document.encode()?)?;
    }
    Ok(())
}

pub(super) fn draft_root(args: &[String]) -> Result<()> {
    let [out, version, base_threshold, extension_threshold, rest @ ..] = args else {
        return Err(USAGE.into());
    };
    if !out.ends_with(DRAFT) {
        return Err(format!("the output name must end in {DRAFT}").into());
    }
    let mut spec = TrustRootSpec {
        version: version.parse()?,
        base_threshold: base_threshold.parse()?,
        extension_threshold: extension_threshold.parse()?,
        reserved_namespaces: BASE_NAMESPACES.map(str::to_owned).to_vec(),
        ..TrustRootSpec::default()
    };
    if spec.base_threshold < 2 {
        return Err("the base threshold must be at least 2: one lost key must not matter".into());
    }
    for item in rest {
        match item.split_once('=') {
            Some(("base", key)) => spec.base_keys.push(key_bytes(key)?),
            Some(("extension", key)) => spec.extension_keys.push(key_bytes(key)?),
            Some(("reserve", name)) => spec.reserved_namespaces.push(name.to_owned()),
            _ => return Err(USAGE.into()),
        }
    }
    // Base keys count towards the extension threshold too.
    if spec.extension_keys.is_empty() && spec.extension_threshold < spec.base_threshold {
        return Err("without extension keys both thresholds must be equal: \
                    otherwise fewer base keys could sign extension packs"
            .into());
    }
    let document = Document::draft(Content::TrustRoot(TrustRoot::new(spec)?))?;
    let out = Path::new(out);
    write_new(out, &document.encode()?)?;
    print!("{}", describe(&BTreeMap::from([(stem(out)?, document)])));
    Ok(())
}

pub(super) fn sign(args: &[String]) -> Result<()> {
    let (confirmed, args) = match args {
        [flag, rest @ ..] if flag == "--yes" => (true, rest),
        _ => (false, args),
    };
    let [key, out, path] = args else {
        return Err(USAGE.into());
    };
    let key = signing_key(key)?;
    let public = key.verifying_key().to_bytes();
    let mut documents = load_documents(Path::new(path), DRAFT)?;
    print!("{}", describe(&documents));
    if !confirmed {
        println!(
            "Compare the combined hash with the other key holders over another channel.\n\
             Sign all of the above with key {}? Type yes:",
            Hash::from(public)
        );
        let mut answer = String::new();
        io::stdin().read_line(&mut answer)?;
        if answer.trim() != "yes" {
            return Err("nothing was signed".into());
        }
    }
    for (name, document) in &mut documents {
        document.sign(&key).map_err(|e| format!("{name}: {e}"))?;
    }
    write_all(Path::new(out), PART, &documents)
}

pub(super) fn attach(args: &[String]) -> Result<()> {
    let [out, draft, public, signature] = args else {
        return Err(USAGE.into());
    };
    let (name, mut document) = load_document(Path::new(draft))?;
    let half = |range| {
        signature
            .get(range)
            .ok_or("a signature must be 128 hex digits")
    };
    let (r, s) = (
        key_bytes(half(0..64)?)?,
        key_bytes(half(64..signature.len())?)?,
    );
    let mut bytes = [0; 64];
    bytes[..32].copy_from_slice(&r);
    bytes[32..].copy_from_slice(&s);
    document.attach(key_bytes(public)?, bytes)?;
    write_all(Path::new(out), PART, &BTreeMap::from([(name, document)]))
}

/// Nothing is written unless every document is releasable.
pub(super) fn merge(args: &[String]) -> Result<()> {
    let [out, trust, first, rest @ ..] = args else {
        return Err(USAGE.into());
    };
    let trust = match trust.as_str() {
        "-" => None,
        path => {
            let (_, document) = load_document(Path::new(path))?;
            let root = document.open_current_root();
            Some(root.map_err(|e| format!("{path}: {e}"))?)
        }
    };
    let mut merged = load_documents(Path::new(first), PART)?;
    for dir in rest {
        let part = load_documents(Path::new(dir), PART)?;
        if !part.keys().eq(merged.keys()) {
            return Err(format!("{dir} and {first} hold different files").into());
        }
        for (name, document) in &mut merged {
            let merged = document.merge(&part[name]);
            merged.map_err(|e| format!("{dir}: {name}: {e}"))?;
        }
    }
    let mut origin = None;
    for (name, document) in &merged {
        let context = |e| format!("{name}: {e}");
        match (document.content(), &trust) {
            (Content::TrustRoot(_), trust) => {
                document.approve_rotation(trust.as_ref()).map_err(context)?;
            }
            (Content::Manifest(_), None) => return Err("packs need a TRUST_ROOT file".into()),
            (Content::Manifest(manifest), Some(trust)) => {
                document.approve_manifest(trust).map_err(context)?;
                let this = (&manifest.toolchain, manifest.epoch);
                if *origin.get_or_insert(this) != this {
                    return Err("the packs differ in toolchain or epoch".into());
                }
            }
        }
    }
    write_all(Path::new(out), "", &merged)?;
    print!("{}", describe(&merged));
    Ok(())
}
