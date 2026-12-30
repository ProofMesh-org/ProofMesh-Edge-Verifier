#[test]
fn v1_snapshot_zero_requires_base_signatures() {
    let mut spec = trust_root(1, 1, &[key(1)]).spec().clone();
    spec.extension_keys = public(&[key(2)]);
    let trust = TrustStore::new(TrustRoot::new(spec).unwrap());
    let data = object(1, BASE_WINDOW.start, 5000);
    for epoch in [0, 1] {
        let spec = PackSpec {
            pack_id: "base",
            toolchain: "lean",
            epoch,
            zstd_level: 3,
        };
        let input = ModuleInput {
            name: "Init.Test",
            layout: ModuleLayout::Plain,
            files: vec![FileInput {
                kind: FileKind::Olean,
                data: &data,
            }],
        };
        let mut manifest = build_pack(&spec, &[input], None).unwrap().manifest;
        let expected = ExpectedPack {
            pack_id: spec.pack_id,
            toolchain: spec.toolchain,
            modules: &["Init.Test"],
            bao_root: manifest.lcas_root,
            lcas_len: manifest.lcas_len,
        };
        let signed = sign_manifest(&manifest, &[key(1)]).unwrap();
        assert!(signed.starts_with(&TOC_MAGIC));
        assert_eq!(
            trust.verify_manifest(&signed, &expected).unwrap().epoch,
            epoch
        );
        assert_eq!(
            signing::Document::decode(&signed)
                .unwrap()
                .encode()
                .unwrap(),
            signed
        );
        manifest.modules[0].name = "Community.Test".into();
        let extension = sign_manifest(&manifest, &[key(2)]).unwrap();
        assert_eq!(trust.open_manifest(&extension).is_ok(), epoch != 0);
    }
}

#[test]
fn signatures_need_distinct_trusted_keys() {
    let manifest = Fixture::new().pack.manifest;
    let trust = TrustStore::new(trust_root(1, 2, &[key(1), key(2), key(3)]));
    let open = |keys: &[_]| trust.open_manifest(&sign_manifest(&manifest, keys).unwrap());
    assert!(open(&[key(1), key(3)]).is_ok());
    assert!(open(&[key(9), key(2), key(1)]).is_ok());
    for keys in [
        vec![],
        vec![key(1)],
        vec![key(1), key(1)],
        vec![key(1), key(9)],
    ] {
        assert!(matches!(
            open(&keys),
            Err(PackError::Untrusted { needed: 2, .. })
        ));
    }
}

#[test]
fn trust_root_and_manifest_signatures_are_not_interchangeable() {
    let fixture = Fixture::new();
    let (_, mut signed) = fixture.next_root(&[key(7)]);
    assert!(matches!(
        fixture.trust().open_manifest(&signed),
        Err(Malformed("unknown magic or version"))
    ));
    // 魔数不在签名内，换掉之后靠域前缀拒绝。
    signed[..8].copy_from_slice(&TOC_MAGIC);
    assert!(matches!(
        fixture.trust().open_manifest(&signed),
        Err(PackError::Untrusted { .. })
    ));
}

#[test]
fn rotation_needs_both_roots_and_the_next_version() {
    let fixture = Fixture::new();
    let mut trust = fixture.trust();
    let (next, signed) = fixture.next_root(&[key(7)]);
    for keys in [vec![key(1)], vec![key(7)], vec![key(8), key(9)]] {
        let bad = sign_trust_root(&next, &keys).unwrap();
        assert!(matches!(
            trust.rotate(&bad),
            Err(PackError::Untrusted { .. })
        ));
    }
    for version in [1, 3, u64::MAX] {
        let skipped = trust_root(version, 1, &[key(7)]);
        let bad = sign_trust_root(&skipped, &[key(1), key(7)]).unwrap();
        assert!(matches!(
            trust.rotate(&bad),
            Err(PackError::RootVersion { current: 1, .. })
        ));
    }
    assert_eq!(trust.root().version(), 1);
    assert!(trust.open_manifest(&fixture.signed_toc()).is_ok());

    trust.rotate(&signed).unwrap();
    assert_eq!(trust.root(), &next);
    // 旧密钥从此失效，旧轮转文档也不能重放。
    assert!(trust.open_manifest(&fixture.signed_toc()).is_err());
    let fresh = sign_manifest(&fixture.pack.manifest, &[key(7)]).unwrap();
    assert!(trust.open_manifest(&fresh).is_ok());
    assert!(trust.rotate(&signed).is_err());
}

#[test]
fn trust_roots_are_validated() {
    let good = trust_root(1, 1, &[key(1)]).spec().clone();
    assert!(TrustRoot::new(good.clone()).is_ok());
    type Case = (&'static str, fn(&mut TrustRootSpec));
    let cases: &[Case] = &[
        ("version", |s| s.version = 0),
        ("zero base threshold", |s| s.base_threshold = 0),
        ("zero extension threshold", |s| s.extension_threshold = 0),
        ("base threshold counts extension keys", |s| {
            s.extension_keys = public(&[key(2)]);
            s.base_threshold = 2;
        }),
        ("unreachable extension threshold", |s| {
            s.extension_threshold = 2
        }),
        ("only extension keys", |s| {
            s.extension_keys = std::mem::take(&mut s.base_keys)
        }),
        ("too many keys", |s| {
            s.base_keys = public(&(1..=17).map(key).collect::<Vec<_>>())
        }),
        ("duplicate key", |s| s.base_keys = public(&[key(1), key(1)])),
        ("key in both roles", |s| {
            s.extension_keys = s.base_keys.clone()
        }),
        // 单位元是小阶点，对它可以伪造签名。
        ("weak key", |s| {
            s.base_keys[0] = [0; 32];
            s.base_keys[0][0] = 1;
        }),
        ("missing namespace", |s| {
            s.reserved_namespaces.retain(|n| n != "Std")
        }),
        ("dotted namespace", |s| {
            s.reserved_namespaces.push("A.B".into())
        }),
        ("too many namespaces", |s| {
            s.reserved_namespaces.resize(33, "A".into())
        }),
    ];
    for (name, change) in cases {
        let mut bad = good.clone();
        change(&mut bad);
        let result = TrustRoot::new(bad);
        assert!(matches!(result, Err(PackError::BadTrustRoot(_))), "{name}");
    }
}

#[test]
fn extension_keys_cannot_issue_base_modules_or_rotate_roots() {
    let mut spec = trust_root(1, 2, &[key(1), key(2)]).spec().clone();
    spec.extension_keys = public(&[key(5)]);
    spec.extension_threshold = 1;
    spec.reserved_namespaces.push("Batteries".into());
    let trust = TrustStore::new(TrustRoot::new(spec.clone()).unwrap());
    let base = Fixture::new().pack.manifest;
    let open = |name: &str, keys: &[_]| {
        let mut manifest = base.clone();
        manifest.modules.truncate(4);
        for (index, module) in manifest.modules.iter_mut().enumerate() {
            module.name = format!("Project.M{index}");
        }
        // 只要夹带一个基座模块就整包拒绝。
        manifest.modules[2].name = name.to_owned();
        trust.open_manifest(&sign_manifest(&manifest, keys).unwrap())
    };
    assert!(open("Project.X", &[key(5)]).is_ok());
    assert!(open("MathlibExtra.X", &[key(5)]).is_ok());
    assert!(open("Project.Mathlib", &[key(5)]).is_ok());
    // 一个基座密钥够扩展门限，但不够基座门限。
    assert!(open("Project.X", &[key(1)]).is_ok());
    for name in [
        "Init",
        "Std.X",
        "Lean.Meta",
        "Mathlib.X",
        "mathlib.X",
        "MATHLIB",
        "ſtd.X",
        "ınit",
        "Batteries.X",
    ] {
        for keys in [vec![key(5)], vec![key(1)], vec![key(1), key(5)]] {
            assert!(
                matches!(open(name, &keys), Err(PackError::OutOfScope(_))),
                "{name}"
            );
        }
        assert!(open(name, &[key(1), key(2)]).is_ok(), "{name}");
    }

    // 扩展密钥签的信任根无效，编码往返保持全部字段。
    let mut trust = trust;
    spec.version = 2;
    let next = TrustRoot::new(spec).unwrap();
    let bad = sign_trust_root(&next, &[key(1), key(5)]).unwrap();
    assert!(matches!(
        trust.rotate(&bad),
        Err(PackError::Untrusted {
            valid: 1,
            needed: 2
        })
    ));
    trust
        .rotate(&sign_trust_root(&next, &[key(1), key(2)]).unwrap())
        .unwrap();
    assert_eq!(trust.root(), &next);
}
