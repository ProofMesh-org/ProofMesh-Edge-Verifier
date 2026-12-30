//! 按派单选择模块、复核本地缓存并安排增量或完整安装。

use std::collections::HashMap;
use std::io::Read;

use blake3::Hash;
use pmev_contract::edge_v2::PackRef;

use super::origin::is_presigned_url;
use super::{
    is_presigned_pack, DeltaInstall, FetchError, HttpFetcher, InstalledModule, PackSource,
};
use crate::local_store::{LocalStore, StoreError};
use crate::packfile::{
    Dictionary, ExpectedPack, ModuleEntry, PackError, TrustStore, VerifiedManifest,
};

impl HttpFetcher {
    /// URL 可以随授权更新。缓存仍须符合本次派单的长度限制、签名与完整包身份。
    fn cached_manifest(
        pack: &PackRef,
        expected: &ExpectedPack<'_>,
        trust: &TrustStore,
        store: &LocalStore,
    ) -> Option<(VerifiedManifest, Hash)> {
        let signed = store.cached_manifest(&expected.bao_root)?;
        let size = pack.manifest_size as usize;
        if signed.len() > size || (is_presigned_pack(pack) && signed.len() != size) {
            return None;
        }
        let manifest = trust.verify_manifest(&signed, expected).ok()?;
        Some((manifest, blake3::hash(&signed)))
    }

    fn pack_manifest(
        &self,
        pack: &PackRef,
        expected: &ExpectedPack<'_>,
        trust: &TrustStore,
        store: &LocalStore,
    ) -> Result<(VerifiedManifest, Hash), FetchError> {
        let private = is_presigned_pack(pack);
        if private {
            store.mark_private_pack(&expected.bao_root)?;
        }
        if let Some(manifest) = Self::cached_manifest(pack, expected, trust, store) {
            return Ok(manifest);
        }
        let signed = self.manifest_bytes(&pack.manifest_url, pack.manifest_size, private)?;
        let manifest = trust.verify_manifest(&signed, expected)?;
        store.cache_manifest(&expected.bao_root, &signed)?;
        Ok((manifest, blake3::hash(&signed)))
    }

    /// 按派单取得 `modules` 的整组文件：核对清单，只下载本地缺少的部分，解包入库。
    ///
    /// 本地已齐全时不发任何请求，但仍会对缓存的清单重新验签。空切片只核对、缓存清单。
    pub fn install_pack(
        &self,
        pack: &PackRef,
        toolchain: &str,
        modules: &[&str],
        trust: &TrustStore,
        store: &LocalStore,
    ) -> Result<Vec<InstalledModule>, FetchError> {
        self.install_selection(pack, toolchain, Some(modules), trust, store)
            .map(|(modules, _)| modules)
    }

    /// 只在本地检查整包清单和模块文件，遇到私有派单时同步禁止分享旧副本。
    pub fn is_whole_pack_cached(
        &self,
        pack: &PackRef,
        toolchain: &str,
        trust: &TrustStore,
        store: &LocalStore,
    ) -> bool {
        if self.check_cancel().is_err() {
            return false;
        }
        let Ok(bao_root) = Hash::from_hex(&pack.bao_root) else {
            return false;
        };
        if is_presigned_pack(pack) && store.mark_private_pack(&bao_root).is_err() {
            return false;
        }
        let expected = ExpectedPack {
            pack_id: &pack.pack_id,
            bao_root,
            lcas_len: pack.size,
            toolchain,
            modules: &[],
        };
        let Some((manifest, _)) = Self::cached_manifest(pack, &expected, trust, store) else {
            return false;
        };
        let entries: Vec<&ModuleEntry> = manifest.modules.iter().collect();
        self.resolve(store, &entries).is_ok()
    }

    /// 取得本次验签的清单中列出的全部模块，保持清单顺序。
    pub fn install_whole_pack(
        &self,
        pack: &PackRef,
        toolchain: &str,
        trust: &TrustStore,
        store: &LocalStore,
    ) -> Result<Vec<InstalledModule>, FetchError> {
        self.install_whole_pack_with_digest(pack, toolchain, trust, store)
            .map(|(modules, _)| modules)
    }

    /// Return the digest of the exact signed manifest used during this
    /// installation. The pack root alone does not bind target paths. A
    /// worker can reuse an immutable view only under the same trust root
    /// and with this identical manifest, without a second signature check.
    pub fn install_whole_pack_with_digest(
        &self,
        pack: &PackRef,
        toolchain: &str,
        trust: &TrustStore,
        store: &LocalStore,
    ) -> Result<(Vec<InstalledModule>, Hash), FetchError> {
        self.install_selection(pack, toolchain, None, trust, store)
    }

    /// 同一次安装始终使用同一个已验签的清单。下次安装即使命中缓存也须按当时的信任根验签。
    fn install_selection(
        &self,
        pack: &PackRef,
        toolchain: &str,
        modules: Option<&[&str]>,
        trust: &TrustStore,
        store: &LocalStore,
    ) -> Result<(Vec<InstalledModule>, Hash), FetchError> {
        self.check_cancel()?;
        let bao_root =
            Hash::from_hex(&pack.bao_root).map_err(|_| PackError::Mismatch("bao_root"))?;
        let expected = ExpectedPack {
            pack_id: &pack.pack_id,
            bao_root,
            lcas_len: pack.size,
            toolchain,
            modules: modules.unwrap_or_default(),
        };
        let (manifest, digest) = self.pack_manifest(pack, &expected, trust, store)?;
        self.check_cancel()?;
        let entries = match modules {
            None => manifest.modules.iter().collect(),
            Some([]) => return Ok((Vec::new(), digest)),
            Some(names) => find_modules(&manifest, names)?,
        };
        match self.resolve(store, &entries) {
            Err(FetchError::Store(StoreError::MissingFile(_))) => {}
            result => return result.map(|modules| (modules, digest)),
        }
        let outboard =
            self.fetch_outboard_cached(&pack.outboard_url, bao_root, pack.size, store)?;
        // The existing outboard cache authenticates local spans too. A cold
        // hit needs neither a dictionary nor an origin request.
        let mut plan = self.prepare(&manifest, &outboard, store, &entries)?;
        if let Some(origin) = self
            .delta_origin
            .as_deref()
            .filter(|_| !store.is_private_pack(&bao_root) && !is_presigned_pack(pack))
        {
            self.try_deltas(
                DeltaInstall {
                    origin,
                    target: &manifest,
                    outboard: &outboard,
                    trust,
                    store,
                },
                &mut plan,
            )?;
        }
        if plan.missing.is_empty() {
            return self
                .resolve(store, &entries)
                .map(|modules| (modules, digest));
        }
        let dictionary = self.load_dictionary(pack, &manifest, store)?;
        let source = PackSource {
            lcas_url: &pack.r2_url,
            manifest: &manifest,
            outboard: &outboard,
            dictionary: dictionary.as_ref(),
        };
        self.install_entries(source, store, &entries, plan)
            .map(|modules| (modules, digest))
    }

    /// 字典由多个包共用，按哈希存在 CAS 里。
    fn load_dictionary(
        &self,
        pack: &PackRef,
        manifest: &VerifiedManifest,
        store: &LocalStore,
    ) -> Result<Option<Dictionary>, FetchError> {
        let Some(expected) = manifest.dictionary else {
            return Ok(None);
        };
        if let Some(cached) = store.get_verified(&expected.hash)? {
            if cached.len() != u64::from(expected.len) {
                return Err(PackError::WrongDictionary.into());
            }
            let mut bytes = Vec::new();
            cached
                .open()
                .and_then(|file| file.take(cached.len() + 1).read_to_end(&mut bytes))
                .map_err(StoreError::Io)?;
            return Ok(Some(Dictionary::open(manifest, bytes)?));
        }
        let url = pack
            .dictionary_url
            .as_deref()
            .ok_or(PackError::WrongDictionary)?;
        let dictionary = self.fetch_dictionary(url, manifest)?;
        if let Some(dictionary) = &dictionary {
            store.put_bytes(dictionary.hash(), dictionary.bytes())?;
        }
        Ok(dictionary)
    }

    /// 把所列模块缺失的文件下载、解包并放进 CAS，返回每个模块的整组文件。
    ///
    /// 一次只在内存中保留一个合并区间，已入库的文件不会重复下载。
    pub fn install_modules(
        &self,
        pack: PackSource<'_>,
        store: &LocalStore,
        names: &[&str],
    ) -> Result<Vec<InstalledModule>, FetchError> {
        self.check_cancel()?;
        let entries = find_modules(pack.manifest, names)?;
        if is_presigned_url(pack.lcas_url) {
            store.mark_private_pack(&pack.manifest.lcas_root)?;
        }
        let plan = self.prepare(pack.manifest, pack.outboard, store, &entries)?;
        self.install_entries(pack, store, &entries, plan)
    }
}

fn find_modules<'a>(
    manifest: &'a VerifiedManifest,
    names: &[&str],
) -> Result<Vec<&'a ModuleEntry>, PackError> {
    let index: HashMap<&str, &ModuleEntry> = manifest
        .modules
        .iter()
        .map(|module| (module.name.as_str(), module))
        .collect();
    names
        .iter()
        .map(|name| {
            index
                .get(name)
                .copied()
                .ok_or_else(|| PackError::MissingModule((*name).to_owned()))
        })
        .collect()
}
