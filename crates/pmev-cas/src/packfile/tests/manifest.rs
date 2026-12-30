#[test]
fn every_flipped_byte_and_truncation_of_the_toc_is_rejected() {
    let fixture = Fixture::new();
    let trust = fixture.trust();
    let signed = fixture.signed_toc();
    for index in 0..signed.len() {
        let mut bad = signed.clone();
        bad[index] ^= 0x10;
        assert!(trust.open_manifest(&bad).is_err(), "flip at {index}");
        assert!(
            trust.open_manifest(&signed[..index]).is_err(),
            "cut at {index}"
        );
    }
    let mut long = signed.clone();
    long.push(0);
    assert!(matches!(
        trust.open_manifest(&long),
        Err(Malformed("trailing bytes"))
    ));
    long.resize(MAX_TOC_LEN + 1, 0);
    assert!(matches!(
        trust.open_manifest(&long),
        Err(Malformed("document too large"))
    ));
}

#[test]
fn decoder_survives_arbitrary_bodies() {
    // 签名者出错时正文也可能是坏的，解析本身必须独立安全。
    let body = Fixture::new().pack.manifest.encode();
    assert!(Manifest::decode(&body).is_ok());
    for index in 0..body.len() {
        for value in [0, 1, 0x7f, 0xff] {
            let mut bad = body.clone();
            bad[index] = value;
            if let Ok(manifest) = Manifest::decode(&bad) {
                // 仍能解析的必须是规范编码。
                assert_eq!(manifest.encode(), bad);
            }
        }
        assert!(Manifest::decode(&body[..index]).is_err());
    }
    // 声称有 40 亿个模块的短文档在分配之前就被拒绝。
    let empty = Manifest {
        modules: Vec::new(),
        ..Manifest::decode(&body).unwrap()
    };
    let mut huge = empty.encode();
    let at = huge.len() - 4;
    huge[at..].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(matches!(
        Manifest::decode(&huge),
        Err(Malformed("module count exceeds the document"))
    ));
}

#[test]
fn manifest_invariants_are_enforced_even_when_signed() {
    let good = Fixture::new().pack.manifest;
    type Case = (&'static str, fn(&mut Manifest));
    let cases: &[Case] = &[
        ("missing sidecar", |m| {
            m.modules[0]
                .files
                .retain(|f| f.kind != FileKind::OleanPrivate)
        }),
        ("sidecar on plain module", |m| {
            m.modules[0].layout = ModuleLayout::Plain
        }),
        ("plain claimed as module", |m| {
            m.modules[3].layout = ModuleLayout::WithSidecars;
        }),
        ("missing olean", |m| m.modules[3].files.clear()),
        ("wrong order", |m| m.modules[0].files.swap(0, 1)),
        ("duplicate kind", |m| {
            m.modules[0].files[1].kind = FileKind::Olean
        }),
        ("duplicate module", |m| {
            m.modules[1].name = m.modules[0].name.clone()
        }),
        ("traversal", |m| m.modules[0].name = "../../etc".into()),
        ("empty component", |m| m.modules[0].name = "A..B".into()),
        ("backslash", |m| m.modules[0].name = "A\\B".into()),
        ("drive", |m| m.modules[0].name = "C:x".into()),
        ("short name", |m| m.modules[0].name = "MATHLI~1.X".into()),
        ("pack id slash", |m| m.pack_id = "a/b".into()),
        ("nul", |m| m.modules[0].name = "A\0".into()),
        ("long name", |m| m.modules[0].name = "a".repeat(257)),
        ("empty name", |m| m.modules[0].name.clear()),
        ("pack id", |m| m.pack_id = "a b".into()),
        ("overlap", |m| m.modules[0].files[1].offset = 0),
        ("hidden gap", |m| m.modules[0].files[0].offset = PAGE),
        ("past end", |m| m.modules[3].files[0].stored_len += PAGE),
        ("offset overflow", |m| {
            m.modules[3].files[0].stored_len = u64::MAX
        }),
        ("trailing pages", |m| m.lcas_len += PAGE),
        ("huge pack", |m| m.lcas_len = u64::MAX),
        ("huge file", |m| {
            m.modules[0].files[0].raw_len = MAX_FILE_LEN + 1
        }),
        ("empty file", |m| m.modules[0].files[0].raw_len = 0),
        ("raw length", |m| m.modules[0].files[0].codec = Codec::Raw),
        ("no dictionary", |m| m.dictionary = None),
        ("empty dictionary", |m| {
            m.dictionary.as_mut().unwrap().len = 0
        }),
        ("base below window", |m| {
            m.modules[0].files[0].target_base_addr = 0x1_0000
        }),
        ("base at window end", |m| {
            m.modules[0].files[0].target_base_addr = BASE_WINDOW.end - BASE_ALIGN;
            m.modules[0].files[0].raw_len = BASE_ALIGN + 1;
        }),
        ("base unaligned", |m| {
            m.modules[0].files[0].target_base_addr += PAGE
        }),
        ("base overlap", |m| {
            m.modules[0].files[0].target_base_addr = m.modules[0].files[1].target_base_addr;
        }),
        ("no modules", |m| m.modules.clear()),
    ];
    for (name, change) in cases {
        let mut bad = good.clone();
        change(&mut bad);
        assert!(bad.validate().is_err(), "{name}");
        assert!(Manifest::decode(&bad.encode()).is_err(), "{name}");
    }
    good.validate().unwrap();
}

#[test]
fn builder_rejects_incomplete_modules_and_foreign_files() {
    let mut modules = Fixture::new().modules;
    modules[0].files.remove(1);
    assert!(build(&modules, None).is_err());
    let bad = Module {
        name: "A".into(),
        layout: ModuleLayout::Plain,
        files: vec![(FileKind::Olean, vec![0; 500])],
    };
    assert!(build(&[bad], None).is_err());
    assert!(build(&[], None).is_err());
}

#[test]
fn manifest_must_match_every_task_expectation() {
    let fixture = Fixture::new();
    let signed = fixture.signed_toc();
    let trust = fixture.trust();
    let modules = ["Mathlib.Algebra.M0", "Mathlib.Algebra.M3"];
    let good = fixture.expected(&modules);
    assert!(trust.verify_manifest(&signed, &good).is_ok());
    let cases = [
        (
            "pack_id",
            ExpectedPack {
                pack_id: "pack-0002",
                ..good
            },
        ),
        (
            "bao_root",
            ExpectedPack {
                bao_root: blake3::hash(b"x"),
                ..good
            },
        ),
        (
            "size",
            ExpectedPack {
                lcas_len: good.lcas_len - 1,
                ..good
            },
        ),
        (
            "toolchain",
            ExpectedPack {
                toolchain: "leanprover/lean4:v4.35.0",
                ..good
            },
        ),
    ];
    for (field, expected) in cases {
        let result = trust.verify_manifest(&signed, &expected);
        assert!(
            matches!(result, Err(PackError::Mismatch(f)) if f == field),
            "{field}"
        );
    }
    let absent = fixture.expected(&["Mathlib.Algebra.M0", "Mathlib.Algebra.M9"]);
    assert!(matches!(
        trust.verify_manifest(&signed, &absent),
        Err(PackError::MissingModule(name)) if name == "Mathlib.Algebra.M9"
    ));
}
