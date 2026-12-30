//! Builds, signs and checks base packs. Driven by `deploy/scripts/cook_base_pack.py`.
//!
//! ```text
//! pmev-pack build [--codec s11|s4|off] OUT PREFIX TOOLCHAIN EPOCH LEVEL RAW_LIMIT JOBS [KEY_FILE...] < modules
//! pmev-pack root OUT.draft VERSION BASE_THRESHOLD EXTENSION_THRESHOLD base=KEY... [extension=KEY...] [reserve=NAME...]
//! pmev-pack show PATH
//! pmev-pack sign [--yes] KEY_FILE OUT_DIR PATH
//! pmev-pack message OUT DRAFT
//! pmev-pack attach OUT_DIR DRAFT PUBLIC_KEY SIGNATURE
//! pmev-pack merge OUT_DIR TRUST_ROOT PART_DIR...
//! pmev-pack unpack PACKS OUT THRESHOLD PUBLIC_KEY...
//! pmev-pack delta OUT TRUST_ROOT BASE.ltoc TARGET.ltoc LEVEL KEY_FILE...
//! pmev-pack public KEY_FILE
//! ```
//!
//! Releases are signed in steps, so that no machine ever holds two private keys. `build` without
//! keys writes `NAME.draft` files, which no worker accepts. Each holder runs `sign`, which shows
//! what is about to be signed and writes `NAME.part`. `merge` combines the parts and writes `NAME`
//! only if every signature belongs to TRUST_ROOT and the threshold is met. Trust roots go through
//! the same steps; for the first one, TRUST_ROOT is `-`. PATH is one file, or a directory of drafts.
//! `message` and `attach` serve signers that keep the key in hardware (plain Ed25519).
//!
//! `build` with keys signs at once. That is for local tests only.
//!
//! Each input line of `build` is tab separated: a module name, then the paths of all its relocated
//! files. Modules are packed in import order, up to RAW_LIMIT uncompressed bytes per pack. Every
//! pack becomes `ID.lcas`, `ID.obao` and `ID.ltoc` (or `ID.ltoc.draft`); `packs.tsv` lists them.
//!
//! `unpack` repeats offline what a worker does after downloading: it checks signatures, the bao
//! tree and every content hash. PACKS/packs.tsv stands in for the values sent by the server.
//!
//! A key file holds the 32-byte Ed25519 seed as 64 hex digits, alone or in the format written by
//! `xtask release keygen`.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashMap, HashSet};
use std::error::Error;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

use blake3::Hash;
use ed25519_dalek::SigningKey;
use pmev_cas::bao_verify::Outboard;
use pmev_cas::packfile::signing::{Content, Document};
use pmev_cas::packfile::{
    build_pack_with_compression, plan_packs, ExpectedPack, FileInput, FileKind, ModuleInput,
    ModuleLayout, PackCompression, PackSpec, TrustRoot, TrustRootSpec, TrustStore, Unpacker,
    BASE_NAMESPACES, MAX_FILE_LEN, MAX_LCAS_LEN, MAX_TOC_LEN,
};
use pmev_cas::relocator::{check_module_parts, module_imports, verify_group};

type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;

const INDEX: &str = "packs.tsv";
const DRAFT: &str = ".draft";
const PART: &str = ".part";
/// First line of the key files written by `xtask release keygen`.
const KEY_HEADER: &str = "pmev-release-key-v1";

struct Module {
    name: String,
    files: Vec<(FileKind, PathBuf)>,
    layout: ModuleLayout,
    imports: Vec<String>,
    raw_len: u64,
}

fn read_bounded(path: &Path, max: u64) -> Result<Vec<u8>> {
    let name = path.display();
    let mut bytes = Vec::new();
    File::open(path)
        .and_then(|file| file.take(max + 1).read_to_end(&mut bytes))
        .map_err(|e| format!("{name}: {e}"))?;
    if bytes.len() as u64 > max {
        return Err(format!("{name}: larger than {max} bytes").into());
    }
    Ok(bytes)
}

fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .and_then(|mut file| file.write_all(bytes))
        .map_err(|e| format!("{}: {e}", path.display()).into())
}

fn key_bytes(hex: &str) -> Result<[u8; 32]> {
    // Never echo the input: it may be a private key.
    Ok(*Hash::from_hex(hex.trim())
        .map_err(|_| "a key must be 64 hex digits")?
        .as_bytes())
}

fn signing_key(path: &str) -> Result<SigningKey> {
    let text = String::from_utf8(read_bounded(Path::new(path), 256)?);
    let text = text.map_err(|_| "a key must be 64 hex digits")?;
    let text = text.trim();
    let seed = text.strip_prefix(KEY_HEADER).unwrap_or(text);
    Ok(SigningKey::from_bytes(&key_bytes(seed)?))
}

/// Runs `work` for every index on up to `jobs` threads and returns the results in order.
fn parallel<T: Send>(
    count: usize,
    jobs: usize,
    work: impl Fn(usize) -> Result<T> + Sync,
) -> Result<Vec<T>> {
    let next = AtomicUsize::new(0);
    let mut done: Vec<(usize, T)> = std::thread::scope(|scope| {
        let threads: Vec<_> = (0..jobs.clamp(1, 256))
            .map(|_| {
                scope.spawn(|| {
                    let mut done = Vec::new();
                    loop {
                        let index = next.fetch_add(1, Relaxed);
                        if index >= count {
                            return Ok(done);
                        }
                        match work(index) {
                            Ok(value) => done.push((index, value)),
                            Err(error) => {
                                next.store(count, Relaxed);
                                return Err(error);
                            }
                        }
                    }
                })
            })
            .collect();
        let results: Vec<Result<Vec<_>>> = threads
            .into_iter()
            .map(|thread| {
                thread
                    .join()
                    .unwrap_or_else(|_| Err("worker panicked".into()))
            })
            .collect();
        let parts = results.into_iter().collect::<Result<Vec<_>>>()?;
        Ok::<_, Box<dyn Error + Send + Sync>>(parts.into_iter().flatten().collect())
    })?;
    done.sort_by_key(|(index, _)| *index);
    Ok(done.into_iter().map(|(_, value)| value).collect())
}

fn load(line: &str) -> Result<Module> {
    let mut fields = line.split('\t');
    let name = fields.next().unwrap_or_default().to_owned();
    let mut files = Vec::new();
    for path in fields {
        // Longest extension first: `.olean.private` is not `.private` of an unknown kind.
        let mut kinds = FileKind::ALL;
        kinds.sort_by_key(|kind| std::cmp::Reverse(kind.extension().len()));
        let kind = kinds
            .into_iter()
            .find(|kind| path.ends_with(kind.extension()))
            .ok_or_else(|| format!("{path}: unknown file kind"))?;
        files.push((kind, PathBuf::from(path)));
    }
    files.sort_by_key(|(kind, _)| *kind);
    let data = files
        .iter()
        .filter(|(kind, _)| *kind <= FileKind::OleanPrivate)
        .map(|(_, path)| read_bounded(path, MAX_FILE_LEN))
        .collect::<Result<Vec<_>>>()?;
    let parts: Vec<&[u8]> = data.iter().map(Vec::as_slice).collect();
    let is_module = verify_group(&parts)
        .and_then(|_| check_module_parts(&parts))
        .map_err(|e| format!("{name}: {e}"))?;
    let mut raw_len = 0;
    for (_, path) in &files {
        raw_len += fs::metadata(path)?.len();
    }
    Ok(Module {
        imports: module_imports(parts[0]).map_err(|e| format!("{name}: {e}"))?,
        name,
        files,
        layout: if is_module {
            ModuleLayout::WithSidecars
        } else {
            ModuleLayout::Plain
        },
        raw_len,
    })
}

/// Depth-first import order. Imports outside `modules` belong to other packs and are skipped.
fn import_order(mut modules: Vec<Module>) -> Result<Vec<Module>> {
    modules.sort_by(|a, b| a.name.cmp(&b.name));
    let index: HashMap<&str, usize> = modules
        .iter()
        .enumerate()
        .map(|(i, module)| (module.name.as_str(), i))
        .collect();
    if index.len() != modules.len() {
        return Err("duplicate module name".into());
    }
    let mut order = Vec::with_capacity(modules.len());
    let mut entered = vec![false; modules.len()];
    let mut finished = vec![false; modules.len()];
    for root in 0..modules.len() {
        let mut stack = vec![(root, 0)];
        while let Some((module, next)) = stack.pop() {
            if next == 0 {
                if finished[module] {
                    continue;
                }
                if std::mem::replace(&mut entered[module], true) {
                    return Err(format!("import cycle through {}", modules[module].name).into());
                }
            }
            match modules[module].imports.get(next) {
                Some(import) => {
                    stack.push((module, next + 1));
                    if let Some(import) = index.get(import.as_str()) {
                        stack.push((*import, 0));
                    }
                }
                None => {
                    finished[module] = true;
                    order.push(module);
                }
            }
        }
    }
    let mut slots: Vec<Option<Module>> = modules.into_iter().map(Some).collect();
    Ok(order.into_iter().filter_map(|i| slots[i].take()).collect())
}

fn build(args: &[String]) -> Result<()> {
    let (compression, args) = match args {
        [flag, mode, rest @ ..] if flag == "--oleanz" || flag == "--codec" => {
            let c = match mode.as_str() {
                "s11" => PackCompression::OleanzS11,
                "s4" => PackCompression::OleanzS4,
                "off" => PackCompression::Zstd,
                _ => {
                    return Err(format!("unknown codec `{mode}` (use s11, s4, or off)").into());
                }
            };
            (c, rest)
        }
        _ => (PackCompression::Zstd, args),
    };
    if args
        .iter()
        .any(|arg| matches!(arg.as_str(), "--codec" | "--oleanz"))
    {
        return Err("specify --codec only once, before OUT".into());
    }
    let [out, prefix, toolchain, epoch, level, raw_limit, jobs, keys @ ..] = args else {
        return Err(USAGE.into());
    };
    let out = Path::new(out);
    let epoch: u64 = epoch.parse()?;
    let zstd_level: i32 = level.parse()?;
    let raw_limit: u64 = raw_limit.parse()?;
    let jobs: usize = jobs.parse()?;
    let keys = keys
        .iter()
        .map(|k| signing_key(k))
        .collect::<Result<Vec<_>>>()?;
    let input = io::read_to_string(io::stdin())?;
    let lines: Vec<&str> = input.lines().collect();
    let modules = import_order(parallel(lines.len(), jobs, |i| load(lines[i]))?)?;
    let lens: Vec<u64> = modules.iter().map(|module| module.raw_len).collect();
    let ranges = plan_packs(&lens, raw_limit);
    let rows = parallel(ranges.len(), jobs, |i| {
        let modules = &modules[ranges[i].clone()];
        let data = modules
            .iter()
            .map(|module| {
                let read =
                    |(kind, path): &(_, PathBuf)| Ok((*kind, read_bounded(path, MAX_FILE_LEN)?));
                module.files.iter().map(read).collect::<Result<Vec<_>>>()
            })
            .collect::<Result<Vec<_>>>()?;
        let inputs: Vec<_> = modules
            .iter()
            .zip(&data)
            .map(|(module, files)| ModuleInput {
                name: &module.name,
                layout: module.layout,
                files: files
                    .iter()
                    .map(|(kind, data)| FileInput { kind: *kind, data })
                    .collect(),
            })
            .collect();
        let pack_id = format!("{prefix}-{i:04}");
        let spec = PackSpec {
            pack_id: &pack_id,
            toolchain,
            epoch,
            zstd_level,
        };
        let pack = build_pack_with_compression(&spec, &inputs, None, compression)
            .map_err(|e| format!("{pack_id}: {e}"))?;
        let mut toc = Document::draft(Content::Manifest(pack.manifest.clone()))?;
        for key in &keys {
            toc.sign(key)?;
        }
        write_new(&out.join(format!("{pack_id}.lcas")), &pack.lcas)?;
        write_new(
            &out.join(format!("{pack_id}.obao")),
            &pack.outboard.encode(),
        )?;
        let suffix = if keys.is_empty() { DRAFT } else { "" };
        write_new(&out.join(format!("{pack_id}.ltoc{suffix}")), &toc.encode()?)?;
        let raw: u64 = modules.iter().map(|module| module.raw_len).sum();
        Ok(format!(
            "{pack_id}\t{}\t{}\t{toolchain}\t{}\t{raw}\n",
            pack.manifest.lcas_root,
            pack.manifest.lcas_len,
            modules.len(),
        ))
    })?;
    write_new(&out.join(INDEX), rows.concat().as_bytes())?;
    println!("{} modules in {} packs", modules.len(), rows.len());
    if keys.is_empty() {
        println!("NOT SIGNED: the {DRAFT} files still need `sign` and `merge`");
    }
    Ok(())
}

// Both complete signed packs remain in place as standalone fallbacks.
fn delta(args: &[String]) -> Result<()> {
    let [out, root, base, target, level, first, rest @ ..] = args else {
        return Err(USAGE.into());
    };
    let trust = TrustStore::new(load_document(Path::new(root))?.1.open_current_root()?);
    let keys = std::iter::once(first)
        .chain(rest)
        .map(|key| signing_key(key))
        .collect::<Result<Vec<_>>>()?;
    let level = level.parse()?;
    let load = |path: &Path| -> Result<_> {
        let manifest = load_document(path)?.1.approve_manifest(trust.root())?;
        let obao = read_bounded(
            &path.with_extension("obao"),
            Outboard::encoded_len(manifest.lcas_len)?,
        )?;
        let tree = Outboard::parse(manifest.lcas_root, manifest.lcas_len, &obao)?;
        let bytes = read_bounded(&path.with_extension("lcas"), manifest.lcas_len)?;
        if bytes.len() as u64 != manifest.lcas_len {
            return Err("incomplete standalone pack".into());
        }
        let data = tree.verify_range(0, bytes)?;
        Ok((manifest, data))
    };
    let (base, old) = load(Path::new(base))?;
    let (target, new) = load(Path::new(target))?;
    let out = Path::new(out);
    fs::create_dir_all(out)?;
    let mut count = 0;
    for module in &target.modules {
        for group in module.storage_groups() {
            let Some(update) = pmev_cas::packfile::signing::build_delta(
                &trust,
                (&base, &old),
                (&target, &new),
                &module.name,
                group[0].offset,
                level,
                &keys,
            )?
            else {
                continue;
            };
            let root = update.outboard.root();
            write_new(&out.join(format!("{root}.pmd1")), &update.delta)?;
            write_new(&out.join(format!("{root}.obao")), &update.outboard.encode())?;
            write_new(&out.join(update.name), &update.sidecar)?;
            count += 1;
        }
    }
    println!("{count} public S11 updates");
    Ok(())
}

fn unpack(args: &[String]) -> Result<()> {
    let [packs, out, threshold, keys @ ..] = args else {
        return Err(USAGE.into());
    };
    let (packs, out) = (Path::new(packs), Path::new(out));
    let threshold: u8 = threshold.parse()?;
    let trust = TrustStore::new(TrustRoot::new(TrustRootSpec {
        version: 1,
        base_keys: keys.iter().map(|k| key_bytes(k)).collect::<Result<_>>()?,
        base_threshold: threshold,
        extension_keys: Vec::new(),
        extension_threshold: threshold,
        reserved_namespaces: BASE_NAMESPACES.map(str::to_owned).to_vec(),
    })?);
    let index = String::from_utf8(read_bounded(&packs.join(INDEX), 1 << 24)?)?;
    let mut seen = HashSet::new();
    let mut count = 0;
    for row in index.lines() {
        let [pack_id, root, len, toolchain, ..] = row.split('\t').collect::<Vec<_>>()[..] else {
            return Err(format!("{INDEX}: bad row").into());
        };
        let expected = ExpectedPack {
            pack_id,
            bao_root: Hash::from_hex(root)?,
            lcas_len: len.parse()?,
            toolchain,
            modules: &[],
        };
        let context = |e: &dyn std::fmt::Display| format!("{pack_id}: {e}");
        let toc = read_bounded(&packs.join(format!("{pack_id}.ltoc")), MAX_TOC_LEN as u64)?;
        let manifest = trust
            .verify_manifest(&toc, &expected)
            .map_err(|e| context(&e))?;
        let obao_len = Outboard::encoded_len(manifest.lcas_len)?;
        let obao = read_bounded(&packs.join(format!("{pack_id}.obao")), obao_len)?;
        let outboard = Outboard::parse(manifest.lcas_root, manifest.lcas_len, &obao)
            .map_err(|e| context(&e))?;
        let lcas = read_bounded(&packs.join(format!("{pack_id}.lcas")), MAX_LCAS_LEN)?;
        let data = outboard.verify_range(0, lcas).map_err(|e| context(&e))?;
        let mut unpacker = Unpacker::new(&manifest, None)?;
        for module in &manifest.modules {
            if !seen.insert(module.name.clone()) {
                return Err(format!("{} is in two packs", module.name).into());
            }
            for group in module.storage_groups() {
                let unpacked = unpacker
                    .extract_group(group, &data)
                    .map_err(|e| context(&e))?;
                for (file, bytes) in group.iter().zip(unpacked) {
                    let path = out.join(module.relative_path(file.kind));
                    if let Some(dir) = path.parent() {
                        fs::create_dir_all(dir)?;
                    }
                    write_new(&path, &bytes)?;
                    count += 1;
                }
            }
        }
    }
    println!("{} modules, {count} files", seen.len());
    Ok(())
}

/// `NAME`, `NAME.draft` and `NAME.part` are stages of the same document.
fn stem(path: &Path) -> Result<String> {
    let name = path.file_name().and_then(|name| name.to_str());
    let name = name.ok_or_else(|| format!("{}: bad file name", path.display()))?;
    let stem = [DRAFT, PART].iter().find_map(|end| name.strip_suffix(end));
    Ok(stem.unwrap_or(name).to_owned())
}

fn load_document(path: &Path) -> Result<(String, Document)> {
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
fn load_documents(path: &Path, suffix: &str) -> Result<BTreeMap<String, Document>> {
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
fn describe(documents: &BTreeMap<String, Document>) -> String {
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

fn write_all(out: &Path, suffix: &str, documents: &BTreeMap<String, Document>) -> Result<()> {
    fs::create_dir_all(out)?;
    for (name, document) in documents {
        write_new(&out.join(format!("{name}{suffix}")), &document.encode()?)?;
    }
    Ok(())
}

fn draft_root(args: &[String]) -> Result<()> {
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

fn sign(args: &[String]) -> Result<()> {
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

fn attach(args: &[String]) -> Result<()> {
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
fn merge(args: &[String]) -> Result<()> {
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

const USAGE: &str = "usage:
  pmev-pack build [--codec s11|s4|off] OUT PREFIX TOOLCHAIN EPOCH LEVEL RAW_LIMIT JOBS [KEY_FILE...] < modules
  pmev-pack root OUT.draft VERSION BASE_THRESHOLD EXTENSION_THRESHOLD base=KEY...
            [extension=KEY...] [reserve=NAME...]
  pmev-pack show PATH
  pmev-pack sign [--yes] KEY_FILE OUT_DIR PATH
  pmev-pack message OUT DRAFT
  pmev-pack attach OUT_DIR DRAFT PUBLIC_KEY SIGNATURE
  pmev-pack merge OUT_DIR TRUST_ROOT|- PART_DIR...
  pmev-pack unpack PACKS OUT THRESHOLD PUBLIC_KEY...
  pmev-pack delta OUT TRUST_ROOT BASE.ltoc TARGET.ltoc LEVEL KEY_FILE...
  pmev-pack public KEY_FILE";

fn main() -> Result<()> {
    run(&std::env::args().skip(1).collect::<Vec<_>>())
}

fn run(args: &[String]) -> Result<()> {
    match args.split_first() {
        Some((command, rest)) if command == "build" => build(rest),
        Some((command, rest)) if command == "delta" => delta(rest),
        Some((command, rest)) if command == "unpack" => unpack(rest),
        Some((command, rest)) if command == "root" => draft_root(rest),
        Some((command, rest)) if command == "sign" => sign(rest),
        Some((command, rest)) if command == "attach" => attach(rest),
        Some((command, rest)) if command == "merge" => merge(rest),
        Some((command, [path])) if command == "show" => {
            print!("{}", describe(&load_documents(Path::new(path), DRAFT)?));
            Ok(())
        }
        Some((command, [out, draft])) if command == "message" => {
            let (_, document) = load_document(Path::new(draft))?;
            write_new(Path::new(out), &document.signing_bytes())
        }
        Some((command, [key])) if command == "public" => {
            let public = signing_key(key)?.verifying_key().to_bytes();
            println!("{}", Hash::from_bytes(public));
            Ok(())
        }
        _ => Err(USAGE.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pmev_cas::packfile::build_pack;
    use std::hash::{BuildHasher, RandomState};

    struct Dir(tempfile::TempDir);

    impl Dir {
        fn path(&self, name: &str) -> String {
            self.0.path().join(name).to_str().unwrap().to_owned()
        }

        /// A fresh random key, returned as (key file, public key).
        fn key(&self, name: &str) -> (String, String) {
            let seed = blake3::hash(&RandomState::new().hash_one(name).to_le_bytes());
            fs::write(self.path(name), format!("{KEY_HEADER}\n{seed}\n")).unwrap();
            let public = signing_key(&self.path(name)).unwrap().verifying_key();
            (self.path(name), Hash::from(public.to_bytes()).to_string())
        }

        fn draft_pack(&self, dir: &str, pack_id: &str, epoch: u64) {
            let mut data = b"olean\x02\x01".to_vec();
            data.resize(80, 0);
            data.extend_from_slice(&0x10_0000_0000u64.to_le_bytes());
            data.resize(5000, 7);
            let module = ModuleInput {
                name: "Init.Test",
                layout: ModuleLayout::Plain,
                files: vec![FileInput {
                    kind: FileKind::Olean,
                    data: &data,
                }],
            };
            let spec = PackSpec {
                pack_id,
                toolchain: "leanprover/lean4:v4.36.0",
                epoch,
                zstd_level: 1,
            };
            let pack = build_pack(&spec, &[module], None).unwrap();
            let draft = Document::draft(Content::Manifest(pack.manifest)).unwrap();
            let name = format!("{pack_id}.ltoc");
            write_all(
                Path::new(&self.path(dir)),
                DRAFT,
                &BTreeMap::from([(name, draft)]),
            )
            .unwrap();
        }
    }

    fn call(args: &[&str]) -> Result<()> {
        run(&args.iter().map(|arg| arg.to_string()).collect::<Vec<_>>())
    }

    fn refused(args: &[&str], reason: &str) {
        let error = call(args).unwrap_err().to_string();
        assert!(error.contains(reason), "{error}");
    }

    #[test]
    fn rejects_ambiguous_or_unsupported_publication_modes() {
        refused(&["build", "--codec", "s11", "--oleanz", "off"], "only once");
        refused(&["build", "--oleanz", "s4", "--codec", "s4"], "only once");
        refused(&["build", "--codec", "future"], "unknown codec");
    }

    #[test]
    fn holders_sign_separately_and_merge_writes_only_releasable_files() {
        let dir = Dir(tempfile::tempdir().unwrap());
        let p = |name: &str| dir.path(name);
        let keys = ["a", "b", "c", "stranger"].map(|name| dir.key(name));
        let [a, b, c, _] = keys.each_ref().map(|(_, public)| format!("base={public}"));
        let draft = p("root1.draft");
        refused(&["root", &draft, "1", "1", "1", &a, &b], "at least 2");
        refused(
            &["root", &draft, "1", "2", "1", &a, &b, &c],
            "thresholds must be equal",
        );
        call(&["root", &draft, "1", "2", "2", &a, &b, &c]).unwrap();
        for (key, out) in [(0, "ra"), (1, "rb")] {
            call(&["sign", "--yes", &keys[key].0, &p(out), &draft]).unwrap();
        }
        refused(&["merge", &p("roots"), "-", &p("ra")], "valid");
        call(&["merge", &p("roots"), "-", &p("ra"), &p("rb")]).unwrap();
        let root = p("roots/root1");

        dir.draft_pack("drafts", "base-0000", 7);
        dir.draft_pack("drafts", "base-0001", 7);
        for (key, out) in [(0, "pa"), (3, "ps")] {
            call(&["sign", "--yes", &keys[key].0, &p(out), &p("drafts")]).unwrap();
        }
        // The third holder signs in hardware: only the message leaves the machine.
        for id in ["base-0000", "base-0001"] {
            let (draft, message) = (p(&format!("drafts/{id}.ltoc.draft")), p(id));
            call(&["message", &message, &draft]).unwrap();
            let key = signing_key(&keys[2].0).unwrap();
            let signature = ed25519_dalek::Signer::sign(&key, &fs::read(&message).unwrap());
            let hex: String = signature
                .to_bytes()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            refused(
                &["attach", &p("pc"), &draft, &keys[2].1, &hex[2..]],
                "hex digits",
            );
            refused(
                &["attach", &p("pc"), &draft, &keys[1].1, &hex],
                "does not match",
            );
            call(&["attach", &p("pc"), &draft, &keys[2].1, &hex]).unwrap();
        }
        let out = p("release");
        refused(
            &["merge", &out, "-", &p("pa"), &p("pc")],
            "need a TRUST_ROOT",
        );
        refused(&["merge", &out, &draft, &p("pa"), &p("pc")], "valid");
        refused(&["merge", &out, &root, &p("pa")], "valid");
        refused(&["merge", &out, &root, &p("pa"), &p("pa")], "signed twice");
        refused(
            &["merge", &out, &root, &p("pa"), &p("ps")],
            "outside the trust root",
        );
        refused(
            &["merge", &out, &root, &p("pa"), &p("rb")],
            "different files",
        );
        assert!(!Path::new(&out).exists());
        call(&["merge", &out, &root, &p("pa"), &p("pc")]).unwrap();

        let before = load_documents(Path::new(&p("drafts")), DRAFT).unwrap();
        let after = load_documents(Path::new(&out), ".ltoc").unwrap();
        assert_eq!(after.len(), 2);
        for (name, document) in &after {
            assert_eq!(document.signing_bytes(), before[name].signing_bytes());
            assert_eq!(document.signers().len(), 2);
        }
        let last = |text: String| text.lines().last().unwrap().to_owned();
        assert_eq!(last(describe(&after)), last(describe(&before)));
    }

    #[test]
    fn renamed_packs_and_mixed_epochs_are_refused() {
        let dir = Dir(tempfile::tempdir().unwrap());
        let p = |name: &str| dir.path(name);
        let [a, b] = ["a", "b"].map(|name| dir.key(name));
        let [base_a, base_b] = [&a, &b].map(|(_, public)| format!("base={public}"));
        call(&["root", &p("root.draft"), "1", "2", "2", &base_a, &base_b]).unwrap();
        dir.draft_pack("drafts", "base-0000", 7);
        dir.draft_pack("drafts", "base-0001", 8);
        for (key, root, packs) in [(&a, "ra", "pa"), (&b, "rb", "pb")] {
            call(&["sign", "--yes", &key.0, &p(root), &p("root.draft")]).unwrap();
            call(&["sign", "--yes", &key.0, &p(packs), &p("drafts")]).unwrap();
        }
        call(&["merge", &p(""), "-", &p("ra"), &p("rb")]).unwrap();
        let merge = ["merge", &p("out"), &p("root"), &p("pa"), &p("pb")];
        refused(&merge, "differ in toolchain or epoch");
        assert!(!Path::new(&p("out")).exists());
        let renamed = p("base-0009.ltoc.draft");
        fs::copy(p("drafts/base-0000.ltoc.draft"), &renamed).unwrap();
        refused(&["show", &renamed], "contains pack base-0000");
    }

    #[test]
    fn trust_root_rotation_document_integrates_with_ledger() {
        let dir = Dir(tempfile::tempdir().unwrap());
        let p = |name: &str| dir.path(name);
        let keys = ["a", "b", "c", "d"].map(|name| dir.key(name));
        let [a, b, c, d] = keys.each_ref().map(|(_, public)| format!("base={public}"));

        // v1.pmroot
        let draft1 = p("v1.pmroot.draft");
        call(&["root", &draft1, "1", "2", "2", &a, &b, &c]).unwrap();
        call(&["sign", "--yes", &keys[0].0, &p("r1a"), &draft1]).unwrap();
        call(&["sign", "--yes", &keys[1].0, &p("r1b"), &draft1]).unwrap();
        call(&["merge", &p("roots"), "-", &p("r1a"), &p("r1b")]).unwrap();

        // v2.pmroot rotating key a -> d (signed by b, c which satisfy both v1 and v2)
        let draft2 = p("v2.pmroot.draft");
        call(&["root", &draft2, "2", "2", "2", &b, &c, &d]).unwrap();
        call(&["sign", "--yes", &keys[1].0, &p("r2b"), &draft2]).unwrap();
        call(&["sign", "--yes", &keys[2].0, &p("r2c"), &draft2]).unwrap();
        call(&[
            "merge",
            &p("rotated"),
            &p("roots/v1.pmroot"),
            &p("r2b"),
            &p("r2c"),
        ])
        .unwrap();

        let genesis = load_document(Path::new(&p("roots/v1.pmroot")))
            .unwrap()
            .1
            .open_current_root()
            .unwrap();
        let doc2 = fs::read(p("rotated/v2.pmroot")).unwrap();
        let ledger_dir = Path::new(&p("ledger")).to_path_buf();
        let mut ledger =
            pmev_cas::packfile::TrustRootLedger::open(genesis.clone(), &ledger_dir).unwrap();
        assert_eq!(ledger.apply_rotation(&doc2).unwrap(), 2);
        let reopened = pmev_cas::packfile::TrustRootLedger::open(genesis, &ledger_dir).unwrap();
        assert_eq!(reopened.version(), 2);
    }
}
