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
