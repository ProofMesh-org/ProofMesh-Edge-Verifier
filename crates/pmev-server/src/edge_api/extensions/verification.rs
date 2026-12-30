use super::super::{heartbeat_answer, strategy_b, Advice, EdgeEnvironment, PackIndex, PrivateR2};
use super::{Release, Snapshot};
use base64::{engine::general_purpose::STANDARD, Engine};
use pmev_cas::packfile::ExpectedPack;
use pmev_contract::edge_v2::{
    EdgeMessage, PackRef, MAX_PACK_MANIFEST_BYTES, MAX_PRECOMPILED_MODULES,
};
use pmev_contract::lane::valid_module_name;
use std::collections::BTreeSet;
use std::sync::Arc;

/// Dynamic releases may never change the visibility of an existing pack,
/// even if it belongs to a different environment served by the same center.
#[derive(Default)]
pub(super) struct PublicScope {
    r2: Option<PrivateR2>,
    private_roots: BTreeSet<String>,
}

impl PublicScope {
    pub(super) fn new<'a>(
        r2: Option<&PrivateR2>,
        envs: impl Iterator<Item = &'a EdgeEnvironment>,
    ) -> Self {
        let Some(r2) = r2 else {
            return Self::default();
        };
        let private_roots = envs
            .flat_map(|env| env.base_packs.iter().chain(&env.extension_packs))
            .filter(|pack| r2.is_private(pack))
            .map(|pack| pack.bao_root.clone())
            .collect();
        Self {
            r2: Some(r2.clone()),
            private_roots,
        }
    }

    pub(super) fn permits(&self, pack: &PackRef) -> bool {
        if self.private_roots.contains(&pack.bao_root)
            || self.r2.as_ref().is_some_and(|r2| r2.is_private(pack))
        {
            return false;
        }
        [&pack.r2_url, &pack.manifest_url, &pack.outboard_url]
            .into_iter()
            .chain(&pack.dictionary_url)
            .all(|url| {
                url.starts_with("https://")
                    && !url.contains(['?', '#', '@', '\\'])
                    && url::Url::parse(url).is_ok_and(|parsed| parsed.as_str() == url)
                    && self
                        .r2
                        .as_ref()
                        .is_none_or(|r2| r2.signer.pack_relative_path(url).is_err())
            })
    }
}

impl Release {
    pub(super) fn verify(
        &self,
        index: &PackIndex,
        env_id: &str,
        env: &EdgeEnvironment,
        scope: &PublicScope,
    ) -> Result<Arc<Snapshot>, ()> {
        let pack = &self.pack;
        let trust = index.trust_store();
        if self.environment != env_id
            || !env.extension_packs.is_empty()
            || !pack.p2p_peers.is_empty()
            || pack.manifest_size > MAX_PACK_MANIFEST_BYTES
            || heartbeat_answer(
                false,
                false,
                Advice::default(),
                std::slice::from_ref(pack),
                None,
                None,
            )
            .encode()
            .is_err()
            || !scope.permits(pack)
        {
            return Err(());
        }
        let signed = STANDARD.decode(&self.signed_ltoc_b64).map_err(|_| ())?;
        if signed.len() != pack.manifest_size as usize {
            return Err(());
        }
        let manifest = trust
            .verify_manifest(
                &signed,
                &ExpectedPack {
                    pack_id: &pack.pack_id,
                    bao_root: pmev_cas::Hash::from_hex(&pack.bao_root).map_err(|_| ())?,
                    lcas_len: pack.size,
                    toolchain: &env.toolchain,
                    modules: &[],
                },
            )
            .map_err(|_| ())?;
        if manifest.epoch == 0
            || manifest.modules.is_empty()
            || manifest.modules.len() > MAX_PRECOMPILED_MODULES
            || manifest.dictionary.is_some() != pack.dictionary_url.is_some()
        {
            return Err(());
        }
        let reserved = &trust.root().spec().reserved_namespaces;
        let mut names = BTreeSet::new();
        for entry in &manifest.modules {
            let first = entry.name.split('.').next().ok_or(())?;
            // CAS permits names that Edge v2 cannot encode. Reject them
            // before promotion, not after a job has been claimed.
            if !valid_module_name(&entry.name)
                || reserved.iter().any(|part| part.eq_ignore_ascii_case(first))
                || !names.insert(entry.name.to_ascii_lowercase())
                || strategy_b::verify_d7_manifest_entry(entry).is_err()
            {
                return Err(());
            }
        }
        for base in &env.base_packs {
            let known = index.manifest(&base.bao_root).ok_or(())?;
            if base.pack_id == pack.pack_id
                || base.bao_root == pack.bao_root
                || known.toolchain != env.toolchain
                || known.pack_id != base.pack_id
                || known.lcas_len != base.size
                || known
                    .modules
                    .iter()
                    .any(|m| names.contains(&m.name.to_ascii_lowercase()))
            {
                return Err(());
            }
        }
        Ok(Arc::new(Snapshot {
            pack: pack.clone(),
            manifest,
            manifest_digest: blake3::hash(self.signed_ltoc_b64.as_bytes()),
            trust_version: trust.root().version(),
        }))
    }
}
