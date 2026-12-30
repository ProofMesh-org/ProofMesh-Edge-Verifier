use super::{EdgeEnvironment, PlanRequest, StrategyBError};
use pmev_cas::fetch_policy::FileCost;
use pmev_cas::packfile::{FileKind, ModuleEntry, ModuleLayout};
use pmev_contract::cache_digest::digest_key;
use pmev_contract::edge_v2::{PackRef, MAX_PACK_BYTES};
use pmev_contract::pm_v1::{is_valid_identifier, is_valid_sha256_hex};
use pmev_store::ModuleArtifact;
use std::collections::BTreeMap;

pub(super) fn collect_allowed_packs<'a>(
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

pub(super) fn resolve_pack_and_manifest<'a>(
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

pub(super) fn file_costs(entry: &ModuleEntry, cached: impl Fn(u64) -> bool) -> Vec<FileCost> {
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

pub(in crate::edge_api) fn verify_d7_manifest_entry(
    entry: &ModuleEntry,
) -> Result<String, StrategyBError> {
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
