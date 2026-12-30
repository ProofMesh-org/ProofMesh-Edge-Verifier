//! 信任根校验、轮转与清单授权。

use std::collections::HashSet;

use ed25519_dalek::{Signature, VerifyingKey};

#[cfg(test)]
use super::testing;
use super::{
    open_envelope, open_toc_envelope, ExpectedPack, Malformed, Manifest, PackError, Reader,
    SignatureRecord, TrustRoot, TrustRootSpec, TrustStore, VerifiedManifest, BASE_NAMESPACES,
    MAX_KEYS, MAX_NAMESPACES, MAX_TRUST_ROOT_LEN, ROOT_DOMAIN, ROOT_MAGIC,
};

/// Windows 与 macOS 的文件名不分大小写，`mathlib/X` 会落到 `Mathlib/X` 上，因此折叠后比较。
/// 先转大写再转小写，使 `ſ`、`ı` 等字符也归到对应的 ASCII 字母。
fn fold(text: &str) -> String {
    text.chars()
        .flat_map(char::to_uppercase)
        .flat_map(char::to_lowercase)
        .collect()
}

pub(super) fn count_valid(
    keys: &[VerifyingKey],
    message: &[u8],
    signatures: &[SignatureRecord],
) -> usize {
    // 按公钥计数，同一公钥重复签名只算一次。
    keys.iter()
        .filter(|key| {
            signatures.iter().any(|(signer, signature)| {
                signer == key.as_bytes()
                    && key
                        .verify_strict(message, &Signature::from_bytes(signature))
                        .is_ok()
            })
        })
        .count()
}

pub(super) fn require(valid: usize, needed: u8) -> Result<(), PackError> {
    let needed = usize::from(needed);
    if valid < needed {
        return Err(PackError::Untrusted { valid, needed });
    }
    Ok(())
}

impl TrustRoot {
    pub fn new(spec: TrustRootSpec) -> Result<Self, PackError> {
        use PackError::BadTrustRoot;
        if spec.version == 0 {
            return Err(BadTrustRoot("version is zero"));
        }
        let total = spec.base_keys.len() + spec.extension_keys.len();
        if spec.base_keys.is_empty() || total > MAX_KEYS {
            return Err(BadTrustRoot("bad key count"));
        }
        if !(1..=spec.base_keys.len()).contains(&usize::from(spec.base_threshold))
            || !(1..=total).contains(&usize::from(spec.extension_threshold))
        {
            return Err(BadTrustRoot("bad threshold"));
        }
        let mut keys: Vec<VerifyingKey> = Vec::with_capacity(total);
        for bytes in spec.base_keys.iter().chain(&spec.extension_keys) {
            let key = VerifyingKey::from_bytes(bytes)
                .ok()
                .filter(|key| !key.is_weak())
                .ok_or(BadTrustRoot("invalid public key"))?;
            if keys.contains(&key) {
                return Err(BadTrustRoot("duplicate public key"));
            }
            keys.push(key);
        }
        let names = &spec.reserved_namespaces;
        let well_formed = names.len() <= MAX_NAMESPACES
            && names.iter().all(|name| {
                (1..=64).contains(&name.len())
                    && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            });
        if !well_formed
            || !BASE_NAMESPACES
                .iter()
                .all(|base| names.iter().any(|name| name == base))
        {
            return Err(BadTrustRoot("bad reserved namespaces"));
        }
        let extension = keys.split_off(spec.base_keys.len());
        Ok(Self {
            spec,
            base: keys,
            extension,
        })
    }

    pub fn version(&self) -> u64 {
        self.spec.version
    }

    pub fn spec(&self) -> &TrustRootSpec {
        &self.spec
    }

    pub(super) fn is_reserved(&self, module: &str) -> bool {
        let first = fold(module.split('.').next().unwrap_or_default());
        self.spec
            .reserved_namespaces
            .iter()
            .any(|name| fold(name) == first)
    }

    /// 信任根文档只认基座密钥。
    pub(super) fn check_root(
        &self,
        body: &[u8],
        signatures: &[SignatureRecord],
    ) -> Result<(), PackError> {
        let message = [ROOT_DOMAIN, body].concat();
        require(
            count_valid(&self.base, &message, signatures),
            self.spec.base_threshold,
        )
    }

    #[cfg(any(test, feature = "publisher"))]
    pub(super) fn encode(&self) -> Vec<u8> {
        let spec = &self.spec;
        let mut out = spec.version.to_le_bytes().to_vec();
        out.push(spec.base_threshold);
        out.push(spec.extension_threshold);
        // new() 已限定各数量，窄化不会截断。
        out.push(spec.base_keys.len() as u8);
        out.push(spec.extension_keys.len() as u8);
        for key in spec.base_keys.iter().chain(&spec.extension_keys) {
            out.extend_from_slice(key);
        }
        out.push(spec.reserved_namespaces.len() as u8);
        for name in &spec.reserved_namespaces {
            out.push(name.len() as u8);
            out.extend_from_slice(name.as_bytes());
        }
        out
    }

    pub(super) fn decode(body: &[u8]) -> Result<Self, PackError> {
        let mut reader = Reader(body);
        let version = reader.u64()?;
        let base_threshold = reader.u8()?;
        let extension_threshold = reader.u8()?;
        // 数量都是单字节，读取以正文长度为界，合理性由 new() 检查。
        let base_count = reader.u8()?;
        let extension_count = reader.u8()?;
        let mut keys = |count| {
            (0..count)
                .map(|_| reader.array())
                .collect::<Result<Vec<_>, _>>()
        };
        let base_keys = keys(base_count)?;
        let extension_keys = keys(extension_count)?;
        let mut reserved_namespaces = Vec::new();
        for _ in 0..reader.u8()? {
            let len = usize::from(reader.u8()?);
            reserved_namespaces.push(reader.text(len)?);
        }
        reader.end()?;
        Self::new(TrustRootSpec {
            version,
            base_keys,
            base_threshold,
            extension_keys,
            extension_threshold,
            reserved_namespaces,
        })
    }
}

impl TrustStore {
    pub fn new(genesis: TrustRoot) -> Self {
        Self { root: genesis }
    }

    pub fn root(&self) -> &TrustRoot {
        &self.root
    }

    /// 接受下一版信任根：版本必须恰好加一，且同时满足旧根与新根的基座门限。失败时保持原根。
    pub fn rotate(&mut self, signed: &[u8]) -> Result<(), PackError> {
        let (signatures, body) = open_envelope(ROOT_MAGIC, signed, MAX_TRUST_ROOT_LEN)?;
        self.root.check_root(body, &signatures)?;
        let next = TrustRoot::decode(body)?;
        if self.root.version().checked_add(1) != Some(next.version()) {
            return Err(PackError::RootVersion {
                current: self.root.version(),
                got: next.version(),
            });
        }
        next.check_root(body, &signatures)?;
        self.root = next;
        Ok(())
    }

    /// worker 与 server 共用的唯一入口：验签、检查密钥用途，并逐项核对任务要求，
    /// 全部相符才返回可用清单。
    pub fn verify_manifest(
        &self,
        signed: &[u8],
        expected: &ExpectedPack<'_>,
    ) -> Result<VerifiedManifest, PackError> {
        let manifest = self.open_manifest(signed)?;
        let checks = [
            (manifest.pack_id == expected.pack_id, "pack_id"),
            (manifest.lcas_root == expected.bao_root, "bao_root"),
            (manifest.lcas_len == expected.lcas_len, "size"),
            (manifest.toolchain == expected.toolchain, "toolchain"),
        ];
        if let Some((_, field)) = checks.into_iter().find(|(ok, _)| !ok) {
            return Err(PackError::Mismatch(field));
        }
        // 整包安装或只取清单时没有额外的模块名约束。解码阶段已检查模块名与唯一性。
        if expected.modules.is_empty() {
            return Ok(manifest);
        }
        let names: HashSet<&str> = manifest.modules.iter().map(|m| m.name.as_str()).collect();
        match expected.modules.iter().find(|name| !names.contains(*name)) {
            Some(name) => Err(PackError::MissingModule((*name).to_owned())),
            None => Ok(manifest),
        }
    }

    /// 先验签名，再解析正文，最后按模块命名空间检查密钥用途。
    pub(crate) fn open_manifest(&self, signed: &[u8]) -> Result<VerifiedManifest, PackError> {
        #[cfg(test)]
        testing::MANIFEST_CHECKS.with(|calls| calls.set(calls.get() + 1));
        let (signatures, body, domain, is_v2) = open_toc_envelope(signed)?;
        let message = [domain, body].concat();
        let root = &self.root;
        let base = count_valid(&root.base, &message, &signatures);
        let is_base = base >= usize::from(root.spec.base_threshold);
        if !is_base {
            let extension = count_valid(&root.extension, &message, &signatures);
            require(base + extension, root.spec.extension_threshold)?;
        }
        let manifest = Manifest::decode_for_version(body, is_v2)?;
        if !is_base {
            if manifest.epoch == 0 {
                return Err(Malformed("extension epoch must be positive"));
            }
            if let Some(module) = manifest.modules.iter().find(|m| root.is_reserved(&m.name)) {
                return Err(PackError::OutOfScope(module.name.clone()));
            }
        }
        Ok(VerifiedManifest(manifest))
    }
}
