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
mod tests {
    use super::super::testing::{key, trust_root, Fixture};
    use super::super::{sign_manifest, sign_trust_root, TrustRootSpec, TOC_DOMAIN};
    use super::*;

    fn manifest_draft() -> Document {
        Document::draft(Content::Manifest(Fixture::new().pack.manifest)).unwrap()
    }

    /// 与真实流程一样，每位持钥人只拿到草稿的字节。
    fn signed_by(draft: &Document, seed: u8) -> Document {
        let mut document = Document::decode(&draft.encode().unwrap()).unwrap();
        document.sign(&key(seed)).unwrap();
        Document::decode(&document.encode().unwrap()).unwrap()
    }

    fn merged(parts: &[Document]) -> Document {
        let mut all = parts[0].clone();
        for part in &parts[1..] {
            all.merge(part).unwrap();
        }
        all
    }

    fn signing_error<T>(result: Result<T, PackError>) -> &'static str {
        match result {
            Err(Signing(reason)) => reason,
            Err(other) => panic!("{other}"),
            Ok(_) => panic!("accepted"),
        }
    }

    #[test]
    fn separate_signatures_combine_into_the_file_workers_accept() {
        let trust = trust_root(1, 2, &[key(1), key(2), key(3)]);
        let draft = manifest_draft();
        let (one, three) = (signed_by(&draft, 1), signed_by(&draft, 3));
        for lonely in [&draft, &one, &three] {
            assert!(matches!(
                lonely.approve_manifest(&trust),
                Err(PackError::Untrusted { needed: 2, .. })
            ));
        }
        let all = merged(&[one.clone(), three.clone()]);
        assert_eq!(all, merged(&[three, one]));
        assert_eq!(all.content_hash(), draft.content_hash());
        let Content::Manifest(expected) = draft.content() else {
            panic!()
        };
        assert_eq!(&*all.approve_manifest(&trust).unwrap(), expected);
        let bytes = all.encode().unwrap();
        assert!(TrustStore::new(trust).open_manifest(&bytes).is_ok());
        // 与持有全部密钥时一次签出的文件内容相同。
        let at_once = sign_manifest(expected, &[key(1), key(3)]).unwrap();
        assert_eq!(Document::decode(&at_once).unwrap(), all);
    }

    #[test]
    fn signing_bytes_cover_the_domain_and_every_field() {
        let draft = manifest_draft();
        assert!(draft.signing_bytes().starts_with(TOC_DOMAIN));
        let external = key(4).sign(&draft.signing_bytes()).to_bytes();
        let public = key(4).verifying_key().to_bytes();
        let mut document = draft.clone();
        document.attach(public, external).unwrap();
        assert_eq!(document, signed_by(&draft, 4));

        let Content::Manifest(manifest) = draft.content() else {
            panic!()
        };
        let edits: [fn(&mut Manifest); 5] = [
            |m| m.epoch += 1,
            |m| m.pack_id.push('x'),
            |m| m.toolchain.push('x'),
            |m| m.lcas_root = blake3::hash(b"other"),
            |m| m.modules[0].files[0].hash = blake3::hash(b"other"),
        ];
        for edit in edits {
            let mut changed = manifest.clone();
            edit(&mut changed);
            let mut other = Document::draft(Content::Manifest(changed)).unwrap();
            assert_ne!(other.content_hash(), draft.content_hash());
            assert_eq!(
                signing_error(other.attach(public, external)),
                "a signature does not match this document"
            );
            assert_eq!(
                signing_error(other.merge(&document)),
                "the signatures cover different documents"
            );
            assert_eq!(other.signers().len(), 0);
        }
        // 没有域前缀的签名不算数。
        let bare = key(4).sign(&draft.body).to_bytes();
        signing_error(draft.clone().attach(public, bare));
    }

    #[test]
    fn duplicate_and_unknown_keys_are_refused() {
        let trust = trust_root(1, 2, &[key(1), key(2)]);
        let draft = manifest_draft();
        let one = signed_by(&draft, 1);
        assert_eq!(
            signing_error(one.clone().merge(&one)),
            "the same key signed twice"
        );
        let Content::Manifest(manifest) = draft.content() else {
            panic!()
        };
        let twice = sign_manifest(manifest, &[key(1), key(1)]).unwrap();
        assert_eq!(
            signing_error(Document::decode(&twice)),
            "the same key signed twice"
        );
        // 门限已经够了，多出来的陌生签名仍要拦下。
        let extra = merged(&[one, signed_by(&draft, 2), signed_by(&draft, 9)]);
        assert_eq!(
            signing_error(extra.approve_manifest(&trust)),
            "signed by a key outside the trust root"
        );
    }

    #[test]
    fn damaged_files_are_refused() {
        let signed = signed_by(&manifest_draft(), 1).encode().unwrap();
        for index in 0..signed.len() {
            let mut bad = signed.clone();
            bad[index] ^= 1;
            assert!(Document::decode(&bad).is_err(), "byte {index}");
        }
        for len in 0..signed.len() {
            assert!(Document::decode(&signed[..len]).is_err());
        }
    }

    #[test]
    fn rotation_is_signed_by_old_and_new_holders_separately() {
        let old = trust_root(1, 2, &[key(1), key(2), key(3)]);
        let next = trust_root(2, 2, &[key(2), key(3), key(4)]);
        let draft = Document::draft(Content::TrustRoot(next.clone())).unwrap();
        assert!(draft.signing_bytes().starts_with(ROOT_DOMAIN));
        let part = |seed| signed_by(&draft, seed);
        // 2 与 3 两边都算；1 与 2 只满足旧根，3 与 4 只满足新根。
        let good = merged(&[part(3), part(2)]);
        assert_eq!(good.approve_rotation(Some(&old)).unwrap(), next);
        for seeds in [[1, 2], [3, 4]] {
            let short = merged(&seeds.map(part));
            assert!(matches!(
                short.approve_rotation(Some(&old)),
                Err(PackError::Untrusted {
                    valid: 1,
                    needed: 2
                })
            ));
        }
        let all = merged(&[1, 2, 3, 4].map(part));
        let mut store = TrustStore::new(old.clone());
        store.rotate(&all.encode().unwrap()).unwrap();
        assert_eq!(store.root(), &next);
        assert!(all.approve_rotation(Some(&old)).is_ok());
        let stranger = merged(&[good.clone(), part(9)]);
        signing_error(stranger.approve_rotation(Some(&old)));
        // 版本必须紧接当前根，首版则不接受旧根持有人的签名。
        assert!(matches!(
            good.approve_rotation(Some(&next)),
            Err(PackError::RootVersion { .. })
        ));
        assert_eq!(good.approve_rotation(None).unwrap(), next);
        signing_error(all.approve_rotation(None));
    }

    #[test]
    fn manifests_and_trust_roots_cannot_be_swapped() {
        let root = trust_root(1, 1, &[key(1)]);
        let document = Document::decode(&sign_trust_root(&root, &[key(1)]).unwrap()).unwrap();
        signing_error(document.approve_manifest(&root));
        let manifest = signed_by(&manifest_draft(), 1);
        signing_error(manifest.approve_rotation(None));
        signing_error(document.clone().merge(&manifest));
    }

    #[test]
    fn extension_keys_still_cannot_release_base_modules() {
        let spec = TrustRootSpec {
            extension_keys: vec![key(5).verifying_key().to_bytes()],
            ..trust_root(1, 2, &[key(1), key(2)]).spec().clone()
        };
        let trust = TrustRoot::new(TrustRootSpec {
            extension_threshold: 1,
            ..spec
        })
        .unwrap();
        let mut manifest = Fixture::new().pack.manifest;
        manifest.modules[0].name = "Mathlib.Forged".into();
        let draft = Document::draft(Content::Manifest(manifest)).unwrap();
        assert!(matches!(
            signed_by(&draft, 5).approve_manifest(&trust),
            Err(PackError::OutOfScope(_))
        ));
    }
}
