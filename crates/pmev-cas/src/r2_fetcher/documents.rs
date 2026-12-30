//! 获取并校验清单、信任根、bao 树和字典。

use blake3::Hash;
use pmev_contract::edge_v2::trust_root_rotation_url;

use super::{FetchError, HttpFetcher, MAX_TRUST_ROOT_ROTATION_STEPS};
use crate::bao_verify::Outboard;
use crate::local_store::LocalStore;
use crate::packfile::{
    Dictionary, ExpectedPack, PackError, TrustRootLedger, TrustStore, VerifiedManifest,
    MAX_TOC_LEN, MAX_TRUST_ROOT_LEN,
};

impl HttpFetcher {
    /// 下载 `.ltoc` 并完成 [`TrustStore::verify_manifest`] 的全部核对。
    pub fn fetch_manifest(
        &self,
        url: &str,
        trust: &TrustStore,
        expected: &ExpectedPack<'_>,
    ) -> Result<VerifiedManifest, FetchError> {
        let signed = self.document(url, MAX_TOC_LEN as u64)?;
        Ok(trust.verify_manifest(&signed, expected)?)
    }

    /// 私有包的中心读取路径，与边缘安装共用精确的签名清单长度和验签规则。
    pub fn fetch_manifest_bounded(
        &self,
        url: &str,
        trust: &TrustStore,
        expected: &ExpectedPack<'_>,
        manifest_size: u32,
    ) -> Result<VerifiedManifest, FetchError> {
        let signed = self.manifest_bytes(url, manifest_size, true)?;
        Ok(trust.verify_manifest(&signed, expected)?)
    }

    pub(super) fn manifest_bytes(
        &self,
        url: &str,
        manifest_size: u32,
        exact: bool,
    ) -> Result<Vec<u8>, FetchError> {
        let limit = u64::from(manifest_size).min(MAX_TOC_LEN as u64);
        let signed = self.document(url, limit)?;
        if exact && signed.len() != manifest_size as usize {
            return Err(PackError::Mismatch("manifest_size").into());
        }
        Ok(signed)
    }

    /// 下载下一版信任根并轮转。
    pub fn fetch_trust_root(&self, url: &str, trust: &mut TrustStore) -> Result<(), FetchError> {
        Ok(trust.rotate(&self.document(url, MAX_TRUST_ROOT_LEN as u64)?)?)
    }

    /// 从 `base_url` 按序拉取 `v<N>.pmroot`，逐版验签并持久化到 `ledger`，直到达到
    /// `target_version` 或耗尽本次调用的步数上限 [`MAX_TRUST_ROOT_ROTATION_STEPS`]。
    ///
    /// 当前版本已不低于 `target_version` 时不发任何请求，直接返回当前版本。
    pub fn rotate_ledger(
        &self,
        base_url: &str,
        target_version: u64,
        ledger: &mut TrustRootLedger,
    ) -> Result<u64, FetchError> {
        let mut current = ledger.version();
        if current >= target_version {
            return Ok(current);
        }
        // 提前校验基地址，避免拼出非法 URL、含 query/fragment 的地址或发出明文 HTTP 请求。
        if base_url.contains(['?', '#']) {
            return Err(FetchError::BadUrl(
                "trust root base URL must not contain query or fragment",
            ));
        }
        self.parse_url(base_url)?;
        let cap = current
            .saturating_add(MAX_TRUST_ROOT_ROTATION_STEPS)
            .min(target_version);
        while current < cap {
            self.check_cancel()?;
            let next = current.checked_add(1).ok_or(PackError::RootVersion {
                current,
                got: target_version,
            })?;
            let url = trust_root_rotation_url(base_url, next);
            let signed = self.document(&url, MAX_TRUST_ROOT_LEN as u64)?;
            current = ledger.apply_rotation(&signed)?;
        }
        Ok(current)
    }

    pub fn fetch_outboard(
        &self,
        url: &str,
        root: Hash,
        object_len: u64,
    ) -> Result<Outboard, FetchError> {
        self.check_object_len(object_len)?;
        let encoded = match Outboard::encoded_len(object_len)? {
            // 只有一组的对象没有内部节点。
            0 => Vec::new(),
            len => self.document(url, len)?,
        };
        Ok(Outboard::parse(root, object_len, &encoded)?)
    }

    /// Loads `.obao` from `store` cache (always re-verifying all BLAKE3 internal nodes
    /// against `root`) and falls back to HTTPS download on miss or corruption.
    pub fn fetch_outboard_cached(
        &self,
        url: &str,
        root: Hash,
        object_len: u64,
        store: &LocalStore,
    ) -> Result<Outboard, FetchError> {
        self.check_object_len(object_len)?;
        let expected_len = Outboard::encoded_len(object_len)?;
        if expected_len == 0 {
            return Ok(Outboard::parse(root, object_len, &[])?);
        }
        if let Some(cached) = store.cached_outboard(&root, expected_len) {
            if let Ok(outboard) = Outboard::parse(root, object_len, &cached) {
                return Ok(outboard);
            }
        }
        let encoded = self.document(url, expected_len)?;
        let outboard = Outboard::parse(root, object_len, &encoded)?;
        let _ = store.cache_outboard(&root, &encoded);
        Ok(outboard)
    }

    /// 清单没有声明字典时返回 `None`，不发请求。
    pub fn fetch_dictionary(
        &self,
        url: &str,
        manifest: &VerifiedManifest,
    ) -> Result<Option<Dictionary>, FetchError> {
        let Some(expected) = manifest.dictionary else {
            return Ok(None);
        };
        let bytes = self.document(url, u64::from(expected.len))?;
        Ok(Some(Dictionary::open(manifest, bytes)?))
    }
}
