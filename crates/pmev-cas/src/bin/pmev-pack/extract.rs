use std::collections::HashSet;
use std::fs;
use std::path::Path;

use blake3::Hash;
use pmev_cas::bao_verify::Outboard;
use pmev_cas::packfile::{
    ExpectedPack, TrustRoot, TrustRootSpec, TrustStore, Unpacker, BASE_NAMESPACES, MAX_LCAS_LEN,
    MAX_TOC_LEN,
};

use super::{key_bytes, load_document, read_bounded, signing_key, write_new, Result, INDEX, USAGE};

// Both complete signed packs remain in place as standalone fallbacks.
pub(super) fn delta(args: &[String]) -> Result<()> {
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

pub(super) fn unpack(args: &[String]) -> Result<()> {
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
