#[test]
fn dual_stack_golden_signatures_domains_and_bounds() {
    use signing::{Content, Document};
    let root = trust_root(1, 1, &[key(1)]);
    let trust = TrustStore::new(root.clone());
    // Independently signed fixtures are also consumed by xtask's indexer.
    const V1: &str = concat!(
        "2d524ef9dc40933fece6398b7a9d4e131d4c3c50a0967bf740c56c4889aa29cc",
        "966857d4f554f645ad3b7b1edcb914da72cba162f99e027102d87e4b0e871d03",
    );
    const V2: &str = concat!(
        "9c22e44bb246a17f09d3ac3e744d821a07b3f4412384522e5b7fafe0f4e0c531",
        "175793ebd6f224bbee5426da7bc6758e0d4407b205e6323a8398df5d7f65d002",
    );
    for (v2, signature) in [(false, V1), (true, V2)] {
        let mut manifest = Manifest {
            pack_id: "p".into(),
            toolchain: "t".into(),
            epoch: 1,
            lcas_len: PAGE,
            lcas_root: Hash::from_bytes([90; 32]),
            dictionary: None,
            modules: vec![ModuleEntry {
                name: "A".into(),
                layout: if v2 {
                    ModuleLayout::WithSidecars
                } else {
                    ModuleLayout::Plain
                },
                files: FileKind::ALL[..if v2 { 3 } else { 1 }]
                    .iter()
                    .enumerate()
                    .map(|(i, &kind)| FileEntry {
                        kind,
                        codec: if !v2 {
                            Codec::Zstd
                        } else if i == 0 {
                            Codec::OleanzS4
                        } else {
                            Codec::OleanzGroupMember
                        },
                        offset: 0,
                        stored_len: if i == 0 { 1024 } else { 0 },
                        raw_len: PAGE,
                        hash: Hash::from_bytes([126 + i as u8; 32]),
                        target_base_addr: BASE_WINDOW.start + i as u64 * BASE_ALIGN,
                    })
                    .collect(),
            }],
        };
        let signed = sign_manifest(&manifest, &[key(1)]).unwrap();
        let actual = signed[46..110].iter().fold(String::new(), |mut result, b| {
            use std::fmt::Write;
            write!(result, "{b:02x}").unwrap();
            result
        });
        assert_eq!(actual, signature);
        assert_eq!(*trust.open_manifest(&signed).unwrap(), manifest);
        let doc = Document::decode(&signed).unwrap();
        assert_eq!(doc.encode().unwrap(), signed);
        assert_eq!(*doc.approve_manifest(&root).unwrap(), manifest);
        let mut merged = Document::draft(Content::Manifest(manifest.clone())).unwrap();
        merged.merge(&doc).unwrap();
        assert_eq!(merged, doc);
        let (wrong_magic, wrong_domain) = if v2 {
            (TOC_MAGIC, TOC_DOMAIN)
        } else {
            (TOC_MAGIC_V2, TOC_DOMAIN_V2)
        };
        let wrong = seal_envelope(
            wrong_magic,
            wrong_domain,
            &manifest.encode(),
            MAX_TOC_LEN,
            &[key(1)],
        )
        .unwrap();
        assert!(matches!(trust.open_manifest(&wrong), Err(Malformed(_))));
        assert!(Document::decode(&wrong).is_err());
        for version in [0, if v2 { 1 } else { 2 }, 3] {
            let mut mixed = signed.clone();
            mixed[7] = version;
            assert!(trust.open_manifest(&mixed).is_err());
            assert!(Document::decode(&mixed).is_err());
        }
        for len in [
            MAX_GROUP_RAW_LEN - 1,
            MAX_GROUP_RAW_LEN,
            MAX_GROUP_RAW_LEN + 1,
        ] {
            let files = &mut manifest.modules[0].files;
            let last = files.len() - 1;
            files[last].raw_len = len - last as u64 * PAGE;
            assert_eq!(manifest.validate().is_ok(), len <= MAX_GROUP_RAW_LEN);
        }
    }
}

#[test]
fn all_fallback_publication_keeps_the_v1_bytes() {
    let spec = PackSpec {
        pack_id: "fallback",
        toolchain: "lean",
        epoch: 1,
        zstd_level: 3,
    };
    let raw = valid_olean_region(BASE_WINDOW.start, 1, None);
    let inputs = [ModuleInput {
        name: "A",
        layout: ModuleLayout::Plain,
        files: vec![FileInput {
            kind: FileKind::Olean,
            data: &raw,
        }],
    }];
    let old = build_pack(&spec, &inputs, None).unwrap();
    let signed = sign_manifest(&old.manifest, &[key(1)]).unwrap();
    assert!(signed.starts_with(&TOC_MAGIC));
    for mode in [PackCompression::OleanzS4, PackCompression::OleanzS11] {
        let fallback = build_pack_with_compression(&spec, &inputs, None, mode).unwrap();
        assert_eq!(old.lcas, fallback.lcas);
        assert_eq!(
            signed,
            sign_manifest(&fallback.manifest, &[key(1)]).unwrap()
        );
    }
}

#[test]
fn oleanz_module_groups_roundtrip_with_ltoc_v2_and_ir_dep_order() {
    let mut base = BASE_WINDOW.start;
    let mut alloc = |n_ctors, ext_ptr| {
        let data = valid_olean_region(base, n_ctors, ext_ptr);
        let b = base;
        base += (data.len() as u64).next_multiple_of(BASE_ALIGN);
        (b, data)
    };
    let (b_ol, d_ol) = alloc(800, None);
    let (b_sv, d_sv) = alloc(600, Some(b_ol + 96));
    let (_, d_pr) = alloc(700, Some(b_sv + 96));
    // `.ir` 指针指向 `.ir.sig`（即使清单中 `Ir` 排在 `IrSig` 前面），帧内应自动按 `[IrSig, Ir]` 编码。
    let (b_irsig, d_irsig) = alloc(400, None);
    let (_, d_ir) = alloc(500, Some(b_irsig + 96));
    let files = vec![
        FileInput {
            kind: FileKind::Olean,
            data: &d_ol,
        },
        FileInput {
            kind: FileKind::OleanServer,
            data: &d_sv,
        },
        FileInput {
            kind: FileKind::OleanPrivate,
            data: &d_pr,
        },
        FileInput {
            kind: FileKind::Ir,
            data: &d_ir,
        },
        FileInput {
            kind: FileKind::IrSig,
            data: &d_irsig,
        },
    ];
    let modules = [ModuleInput {
        name: "Mathlib.GroupTest",
        layout: ModuleLayout::WithSidecars,
        files,
    }];
    let spec = PackSpec {
        pack_id: "pack-oz-0001",
        toolchain: "leanprover/lean4:v4.36.0",
        epoch: 4,
        zstd_level: 3,
    };
    for (compression, expected_leader) in [
        (PackCompression::OleanzS11, Codec::OleanzS11),
        (PackCompression::OleanzS4, Codec::OleanzS4),
    ] {
        let pack = build_pack_with_compression(&spec, &modules, None, compression).unwrap();
        assert!(pack.manifest.uses_oleanz());
        let signed = sign_manifest(&pack.manifest, &[key(1)]).unwrap();
        assert!(signed.starts_with(&TOC_MAGIC_V2));
        let trust = TrustStore::new(trust_root(1, 1, &[key(1)]));
        let verified = trust.open_manifest(&signed).unwrap();
        let m = verified.module("Mathlib.GroupTest").unwrap();
        let groups = m.storage_groups();
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0].len(), 3);
        assert_eq!(groups[1].len(), 2);
        assert_eq!(groups[0][0].codec, expected_leader);
        assert_eq!(groups[0][1].codec, Codec::OleanzGroupMember);
        assert_eq!(groups[0][2].codec, Codec::OleanzGroupMember);
        assert_eq!(groups[0][1].stored_len, 0);
        assert_eq!(groups[1][0].codec, expected_leader);
        assert_eq!(groups[1][1].codec, Codec::OleanzGroupMember);
        assert_eq!(groups[1][1].stored_len, 0);

        // 单文件 extract 拒绝 OleanzGroupMember。
        let range = whole(&pack);
        let mut unpacker = Unpacker::new(&verified, None).unwrap();
        assert!(unpacker.extract(&groups[0][1], &range).is_err());

        // 整组解包必须逐成员字节精确且核对 BLAKE3。
        let got_ol = unpacker.extract_group(groups[0], &range).unwrap();
        assert_eq!(got_ol, vec![d_ol.clone(), d_sv.clone(), d_pr.clone()]);
        let got_ir = unpacker.extract_group(groups[1], &range).unwrap();
        assert_eq!(got_ir, vec![d_ir.clone(), d_irsig.clone()]);

        // 篡改任一成员期望 BLAKE3 必须失败。
        let mut tampered_group = groups[0].to_vec();
        tampered_group[2].hash = blake3::hash(b"wrong");
        assert!(matches!(
            unpacker.extract_group(&tampered_group, &range),
            Err(PackError::ContentMismatch)
        ));

        // 收紧 UnpackerLimits 必须在解包前直接拦截超限文件。
        let mut tight = Unpacker::with_limits(
            &verified,
            None,
            UnpackerLimits {
                max_file_len: 1024,
                max_group_raw_len: 4096,
                max_zstd_window_log: crate::oleanz::MAX_ZSTD_WINDOW_LOG,
                max_inflight_raw_bytes: crate::inflight_gate::DEFAULT_MAX_INFLIGHT_RAW_BYTES,
            },
        )
        .unwrap();
        assert!(matches!(
            tight.extract_group(groups[0], &range),
            Err(PackError::LimitExceeded(_))
        ));

        let mut group_limited = Unpacker::with_limits(
            &verified,
            None,
            UnpackerLimits {
                max_group_raw_len: groups[0].iter().map(|f| f.raw_len).sum::<u64>() - 1,
                ..UnpackerLimits::default()
            },
        )
        .unwrap();
        assert!(matches!(
            group_limited.extract_group(groups[0], &range),
            Err(PackError::LimitExceeded(_))
        ));

        // 降级攻击：将 v2 魔数改为 v1 必须被拒绝。
        let mut downgraded = signed.clone();
        downgraded[..8].copy_from_slice(&TOC_MAGIC);
        assert!(trust.open_manifest(&downgraded).is_err());
    }
}

#[test]
fn oleanz_manifest_rejects_malformed_group_invariants() {
    let mut base = BASE_WINDOW.start;
    let d_ol = valid_olean_region(base, 400, None);
    base += (d_ol.len() as u64).next_multiple_of(BASE_ALIGN);
    let d_sv = valid_olean_region(base, 400, None);
    base += (d_sv.len() as u64).next_multiple_of(BASE_ALIGN);
    let d_pr = valid_olean_region(base, 400, None);
    let modules = [ModuleInput {
        name: "Mathlib.BadGroup",
        layout: ModuleLayout::WithSidecars,
        files: vec![
            FileInput {
                kind: FileKind::Olean,
                data: &d_ol,
            },
            FileInput {
                kind: FileKind::OleanServer,
                data: &d_sv,
            },
            FileInput {
                kind: FileKind::OleanPrivate,
                data: &d_pr,
            },
        ],
    }];
    let spec = PackSpec {
        pack_id: "pack-oz-bad",
        toolchain: "leanprover/lean4:v4.36.0",
        epoch: 1,
        zstd_level: 3,
    };
    let good = build_pack_with_compression(&spec, &modules, None, PackCompression::OleanzS11)
        .unwrap()
        .manifest;
    type Mutation = fn(&mut Manifest);
    let cases: &[(&str, Mutation)] = &[
        ("zero epoch", |m| m.epoch = 0),
        ("traversal", |m| m.modules[0].name = "A/../B".into()),
        ("duplicate member", |m| {
            m.modules[0].files[2].kind = FileKind::OleanServer
        }),
        ("oversized group", |m| {
            m.modules[0].files[2].raw_len = MAX_FILE_LEN
        }),
        ("orphan group member", |m| {
            m.modules[0].files[0].codec = Codec::OleanzGroupMember;
        }),
        ("member non-zero stored_len", |m| {
            m.modules[0].files[1].stored_len = 16;
        }),
        ("member wrong offset", |m| {
            m.modules[0].files[1].offset = PAGE;
        }),
        ("partial oleanz family", |m| {
            m.modules[0].files[2].codec = Codec::Raw;
            m.modules[0].files[2].stored_len = m.modules[0].files[2].raw_len;
        }),
        ("leader stored >= group_raw", |m| {
            let raw: u64 = m.modules[0].files.iter().map(|f| f.raw_len).sum();
            m.modules[0].files[0].stored_len = raw;
        }),
    ];
    for (name, edit) in cases {
        let mut bad = good.clone();
        edit(&mut bad);
        assert!(bad.validate().is_err(), "{name}");
        let signed = sign_manifest(&bad, &[key(1)]).unwrap();
        assert!(TrustStore::new(trust_root(1, 1, &[key(1)]))
            .open_manifest(&signed)
            .is_err());
    }
}
