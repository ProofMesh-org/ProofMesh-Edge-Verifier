//! 发布端的分步签名：出草稿、各持钥人各自离线签名、合并后按信任根核对。不进入 worker。
//!
//! 草稿、只含一把密钥签名的文件和合并结果是同一种信封，区别只在签名个数，因此最终文件就是
//! worker 下载的 `.ltoc`。签名覆盖 [`Document::signing_bytes`]，即域前缀加完整正文。

use blake3::Hash;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

use super::{
    open_envelope, open_toc_envelope, Manifest, PackError, SignatureRecord, TrustRoot, TrustStore,
    VerifiedManifest, MAX_KEYS, MAX_TOC_LEN, MAX_TRUST_ROOT_LEN, ROOT_DOMAIN, ROOT_MAGIC,
};
use PackError::Signing;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Content {
    Manifest(Manifest),
    TrustRoot(TrustRoot),
}

/// 签名流程中的一份文档。其中每个签名都已用它自己的公钥验过，且公钥互不相同；
/// 这些公钥是否可信要由 [`Self::approve_manifest`] 或 [`Self::approve_rotation`] 判断。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Document {
    content: Content,
    body: Vec<u8>,
    /// 按公钥排序，合并次序不影响结果。
    signatures: Vec<SignatureRecord>,
}

impl Document {
    /// 未签名的草稿。
    pub fn draft(content: Content) -> Result<Self, PackError> {
        let body = match &content {
            Content::Manifest(manifest) => {
                manifest.validate()?;
                manifest.encode()
            }
            Content::TrustRoot(root) => root.encode(),
        };
        Ok(Self {
            content,
            body,
            signatures: Vec::new(),
        })
    }

    /// 解析不可信的文件。重复的公钥和对不上内容的签名都会被拒绝。
    pub fn decode(bytes: &[u8]) -> Result<Self, PackError> {
        let (signatures, body, content) = if bytes.starts_with(&ROOT_MAGIC) {
            let (signatures, body) = open_envelope(ROOT_MAGIC, bytes, MAX_TRUST_ROOT_LEN)?;
            (
                signatures,
                body,
                Content::TrustRoot(TrustRoot::decode(body)?),
            )
        } else {
            let (signatures, body, _, is_v2) = open_toc_envelope(bytes)?;
            (
                signatures,
                body,
                Content::Manifest(Manifest::decode_for_version(body, is_v2)?),
            )
        };
        let mut document = Self::draft(content)?;
        // 签名人看到的是解析结果，签的是原始字节，两者必须一一对应。
        if document.body != body {
            return Err(PackError::Malformed("not the canonical encoding"));
        }
        for (public, signature) in signatures {
            document.attach(public, signature)?;
        }
        Ok(document)
    }

    pub fn encode(&self) -> Result<Vec<u8>, PackError> {
        let (magic, max_len) = match &self.content {
            Content::Manifest(manifest) => (manifest.toc_envelope_spec().0, MAX_TOC_LEN),
            Content::TrustRoot(_) => (ROOT_MAGIC, MAX_TRUST_ROOT_LEN),
        };
        super::write_envelope(magic, &self.body, max_len, &self.signatures)
    }

    pub fn content(&self) -> &Content {
        &self.content
    }

    /// 交给签名设备的原始消息（Ed25519，不预先哈希）。
    pub fn signing_bytes(&self) -> Vec<u8> {
        let domain = match &self.content {
            Content::Manifest(manifest) => manifest.toc_envelope_spec().1,
            Content::TrustRoot(_) => ROOT_DOMAIN,
        };
        [domain, &self.body].concat()
    }

    /// 待签字节的 BLAKE3，与已有签名无关。持钥人应经另一条渠道互相核对。
    pub fn content_hash(&self) -> Hash {
        blake3::hash(&self.signing_bytes())
    }

    pub fn signers(&self) -> impl ExactSizeIterator<Item = &[u8; 32]> {
        self.signatures.iter().map(|(public, _)| public)
    }

    pub fn sign(&mut self, key: &SigningKey) -> Result<(), PackError> {
        let signature = key.sign(&self.signing_bytes()).to_bytes();
        self.attach(key.verifying_key().to_bytes(), signature)
    }

    /// 加入在别处算出的签名。
    pub fn attach(&mut self, public: [u8; 32], signature: [u8; 64]) -> Result<(), PackError> {
        let index = match self
            .signatures
            .binary_search_by_key(&public, |entry| entry.0)
        {
            Ok(_) => return Err(Signing("the same key signed twice")),
            Err(index) => index,
        };
        if self.signatures.len() == MAX_KEYS {
            return Err(Signing("too many signatures"));
        }
        VerifyingKey::from_bytes(&public)
            .and_then(|key| {
                key.verify_strict(&self.signing_bytes(), &Signature::from_bytes(&signature))
            })
            .map_err(|_| Signing("a signature does not match this document"))?;
        self.signatures.insert(index, (public, signature));
        Ok(())
    }

    /// 并入另一位持钥人签好的同一份文档。
    pub fn merge(&mut self, other: &Self) -> Result<(), PackError> {
        if self.content != other.content {
            return Err(Signing("the signatures cover different documents"));
        }
        for (public, signature) in &other.signatures {
            self.attach(*public, *signature)?;
        }
        Ok(())
    }

    /// 发布前的最后检查，比 worker 更严：除了满足门限，还不允许混入信任根之外的签名。
    pub fn approve_manifest(&self, trust: &TrustRoot) -> Result<VerifiedManifest, PackError> {
        let Content::Manifest(_) = self.content else {
            return Err(Signing("this is not a pack manifest"));
        };
        let spec = trust.spec();
        self.only_signed_by(&[&spec.base_keys, &spec.extension_keys])?;
        TrustStore::new(trust.clone()).open_manifest(&self.encode()?)
    }

    /// 从 `current` 轮转到这份信任根。`current` 为 `None` 时是首版，只能由它自己的基座密钥证明。
    pub fn approve_rotation(&self, current: Option<&TrustRoot>) -> Result<TrustRoot, PackError> {
        let Content::TrustRoot(next) = &self.content else {
            return Err(Signing("this is not a trust root"));
        };
        let old = current.map_or(&[][..], |root| &root.spec().base_keys);
        self.only_signed_by(&[&next.spec().base_keys, old])?;
        match current {
            Some(current) => TrustStore::new(current.clone()).rotate(&self.encode()?)?,
            None => next.check_root(&self.body, &self.signatures)?,
        }
        Ok(next.clone())
    }

    /// 当前信任根文件是否达到它自己的门限。轮转过的根还带着旧持有人的签名，因此不要求没有别的公钥。
    pub fn open_current_root(&self) -> Result<TrustRoot, PackError> {
        let Content::TrustRoot(root) = &self.content else {
            return Err(Signing("this is not a trust root"));
        };
        root.check_root(&self.body, &self.signatures)?;
        Ok(root.clone())
    }

    fn only_signed_by(&self, allowed: &[&[[u8; 32]]]) -> Result<(), PackError> {
        let known = |public| allowed.iter().any(|keys| keys.contains(public));
        if self.signers().all(known) {
            Ok(())
        } else {
            Err(Signing("signed by a key outside the trust root"))
        }
    }
}

/// One immutable optional update. Publish the complete target pack independently.
pub struct DeltaPublication {
    pub name: String,
    pub sidecar: Vec<u8>,
    pub delta: Vec<u8>,
    pub outboard: crate::bao_verify::Outboard,
}

/// Both inputs must be authenticated standalone generations. Only public
/// publishers should invoke this function. No delta graph is accepted as input.
pub fn build_delta(
    trust: &TrustStore,
    base: (&VerifiedManifest, &crate::bao_verify::VerifiedRange),
    target: (&VerifiedManifest, &crate::bao_verify::VerifiedRange),
    module: &str,
    offset: u64,
    level: i32,
    keys: &[SigningKey],
) -> Result<Option<DeltaPublication>, PackError> {
    use super::{delta_group_id, delta_members, Codec, Unpacker, UnpackerLimits};
    use crate::oleanz::{compress_group, TransformMode};
    use crate::oleanz_appendpack::{crc32_ieee, GroupMemberInput};
    use crate::oleanz_delta::{encode_delta_from_pmoz_v1, DeltaLimits, DEFAULT_DELTA_ZSTD_LEVEL};
    let (old, old_data) = base;
    let (new, new_data) = target;
    if old.toolchain != new.toolchain || old.lcas_root == new.lcas_root || !(1..=9).contains(&level)
    {
        return Err(Signing("incompatible generations or target level"));
    }
    let files = new
        .module(module)
        .and_then(|m| {
            m.storage_groups()
                .into_iter()
                .find(|g| g[0].offset == offset)
        })
        .ok_or(PackError::NotCovered)?;
    let Some(prior) = old.module(module).and_then(|m| {
        m.storage_groups()
            .into_iter()
            .find(|g| g[0].kind == files[0].kind)
    }) else {
        return Ok(None);
    };
    if files[0].codec != Codec::OleanzS11 || prior[0].codec != Codec::OleanzS11 {
        return Ok(None);
    }
    if old_data.root() != old.lcas_root || new_data.root() != new.lcas_root {
        return Err(PackError::ContentMismatch);
    }
    let old_frame = old_data
        .slice(prior[0].stored_range())
        .ok_or(PackError::NotCovered)?;
    let mut unpacker =
        Unpacker::from_root_with_limits(new.lcas_root, None, UnpackerLimits::default())?;
    let raw = unpacker.extract_group(files, new_data)?;
    let order = super::oleanz_dep_order(&files.iter().map(|f| f.kind).collect::<Vec<_>>());
    let inputs: Vec<_> = order
        .iter()
        .map(|&i| GroupMemberInput {
            file_kind: files[i].kind,
            bytes: &raw[i],
        })
        .collect();
    let range = files[0].stored_range();
    let slices: Vec<_> = inputs.iter().map(|m| m.bytes).collect();
    if compress_group(&slices, &[], TransformMode::S11, level, true)?.as_deref()
        != new_data.slice(range.clone())
    {
        return Err(Signing("target compression level or encoder differs"));
    }
    let Some((delta, _)) = encode_delta_from_pmoz_v1(
        &delta_members(prior),
        old_frame,
        &inputs,
        DEFAULT_DELTA_ZSTD_LEVEL,
        DeltaLimits::default(),
    )
    .map_err(|_| Signing("invalid standalone S11 base or delta"))?
    else {
        return Ok(None);
    };
    if delta.len() as u64 >= files[0].stored_len || delta.len() as u64 > super::MAX_DELTA_BYTES {
        return Ok(None);
    }
    let outboard = crate::bao_verify::Outboard::create(&delta)?;
    let id = delta_group_id(new, module, files);
    let mut body = Vec::new();
    for hash in [
        old.lcas_root,
        delta_group_id(old, module, prior),
        id,
        outboard.root(),
    ] {
        body.extend_from_slice(hash.as_bytes());
    }
    body.extend_from_slice(&(delta.len() as u64).to_le_bytes());
    body.extend_from_slice(&crc32_ieee(&[&delta]).to_le_bytes());
    body.push(level as u8);
    let group = crate::bao_verify::GROUP_LEN as u64;
    let span = range.start / group * group..range.end.next_multiple_of(group).min(new.lcas_len);
    for edge in [span.start..range.start, range.end..span.end] {
        if !edge.is_empty() {
            body.extend_from_slice(new_data.slice(edge).ok_or(PackError::NotCovered)?);
        }
    }
    if keys.len() > super::MAX_KEYS {
        return Err(Signing("too many delta signers"));
    }
    let mut signers = keys.to_vec();
    signers.sort_by_key(|key| key.verifying_key().to_bytes());
    let sidecar = super::seal_envelope(
        super::DELTA_MAGIC,
        super::DELTA_DOMAIN,
        &body,
        super::MAX_DELTA_OFFER,
        &signers,
    )?;
    trust.verify_delta(&sidecar, new, module, files, span)?;
    Ok(Some(DeltaPublication {
        name: format!("{}-{id}.pmds", new.lcas_root),
        sidecar,
        delta,
        outboard,
    }))
}

#[cfg(test)]
mod tests;
