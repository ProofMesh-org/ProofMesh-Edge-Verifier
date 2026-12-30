#[test]
fn rejects_forged_signature_wrong_pack_id_and_extension_key_on_base_namespace() {
    let dir = TempDir::new().unwrap();
    let base_key = signing_key(1);
    let ext_key = signing_key(2);
    let attacker_key = signing_key(9);
    let trust_path = write_trust_root(dir.path(), &[&base_key], &[&ext_key]);

    // 1. Forged signature from unknown key rejected.
    let forged = build_signed_ltoc(
        "comm-0001",
        TC,
        1,
        [0x11; 32],
        &[TestModSpec {
            name: "Community.Ok",
            layout: ModuleLayout::Plain,
            files: vec![TestFileSpec {
                kind: FileKind::Olean,
                raw_len: 4096,
                hash: [0x22; 32],
                base_addr: BASE_WINDOW.start,
            }],
        }],
        &[&attacker_key],
    );
    let forged_path = dir.path().join("forged.ltoc");
    fs::write(&forged_path, &forged).unwrap();
    assert!(build_module_index(&IndexConfig {
        environment_id: "env1",
        pack_id: "comm-0001",
        manifest_path: &forged_path,
        trust_root_path: &trust_path,
        source_dir: None,
        omit_source_text: false,
        profiles_path: None,
        r2_object_url: None,
    })
    .is_err());

    // 2. Extension key signing a Mathlib (reserved namespace) module rejected (D13).
    let reserved = build_signed_ltoc(
        "comm-0002",
        TC,
        1,
        [0x33; 32],
        &[TestModSpec {
            name: "Mathlib.Forged",
            layout: ModuleLayout::Plain,
            files: vec![TestFileSpec {
                kind: FileKind::Olean,
                raw_len: 4096,
                hash: [0x44; 32],
                base_addr: BASE_WINDOW.start,
            }],
        }],
        &[&ext_key],
    );
    let reserved_path = dir.path().join("reserved.ltoc");
    fs::write(&reserved_path, &reserved).unwrap();
    let err = build_module_index(&IndexConfig {
        environment_id: "env1",
        pack_id: "comm-0002",
        manifest_path: &reserved_path,
        trust_root_path: &trust_path,
        source_dir: None,
        omit_source_text: false,
        profiles_path: None,
        r2_object_url: None,
    })
    .unwrap_err();
    assert!(err.contains("reserved namespace"), "{err}");

    // 3. Valid signature, but mismatched --pack-id rejected.
    let valid = build_signed_ltoc(
        "comm-actual",
        TC,
        1,
        [0x55; 32],
        &[TestModSpec {
            name: "Community.Good",
            layout: ModuleLayout::Plain,
            files: vec![TestFileSpec {
                kind: FileKind::Olean,
                raw_len: 4096,
                hash: [0x66; 32],
                base_addr: BASE_WINDOW.start,
            }],
        }],
        &[&ext_key],
    );
    let valid_path = dir.path().join("valid.ltoc");
    fs::write(&valid_path, &valid).unwrap();
    let err = build_module_index(&IndexConfig {
        environment_id: "env1",
        pack_id: "comm-other",
        manifest_path: &valid_path,
        trust_root_path: &trust_path,
        source_dir: None,
        omit_source_text: false,
        profiles_path: None,
        r2_object_url: None,
    })
    .unwrap_err();
    assert!(err.contains("does not match --pack-id"), "{err}");
}

#[test]
fn base_key_can_sign_reserved_namespace_and_bad_profiles_or_d7_layout_fail() {
    let dir = TempDir::new().unwrap();
    let base_key = signing_key(1);
    let ext_key = signing_key(2);
    let trust_path = write_trust_root(dir.path(), &[&base_key], &[&ext_key]);

    // Base key signing Mathlib.* succeeds.
    let base_ltoc = build_signed_ltoc(
        "mathlib-e1-0000",
        TC,
        1,
        [0xAA; 32],
        &[TestModSpec {
            name: "Mathlib.Algebra.Basic",
            layout: ModuleLayout::Plain,
            files: vec![TestFileSpec {
                kind: FileKind::Olean,
                raw_len: 4096,
                hash: [0xBB; 32],
                base_addr: BASE_WINDOW.start,
            }],
        }],
        &[&base_key],
    );
    let base_path = dir.path().join("base.ltoc");
    fs::write(&base_path, &base_ltoc).unwrap();
    let doc = build_module_index(&IndexConfig {
        environment_id: "lean436-mathlib",
        pack_id: "mathlib-e1-0000",
        manifest_path: &base_path,
        trust_root_path: &trust_path,
        source_dir: None,
        omit_source_text: false,
        profiles_path: None,
        r2_object_url: Some("https://r2.example.org/mathlib-e1-0000.lcas"),
    })
    .unwrap();
    assert_eq!(doc.modules.len(), 1);
    assert_eq!(doc.modules[0].median_compile_ms, 0);
    assert_eq!(doc.modules[0].median_peak_rss_mb, 0);

    // D7 violation: WithSidecars manifest missing .olean.private rejected.
    let bad_d7 = build_signed_ltoc(
        "bad-d7",
        TC,
        1,
        [0xCC; 32],
        &[TestModSpec {
            name: "Community.Broken",
            layout: ModuleLayout::WithSidecars,
            files: vec![
                TestFileSpec {
                    kind: FileKind::Olean,
                    raw_len: 4096,
                    hash: [0x11; 32],
                    base_addr: BASE_WINDOW.start,
                },
                TestFileSpec {
                    kind: FileKind::OleanServer,
                    raw_len: 4096,
                    hash: [0x12; 32],
                    base_addr: BASE_WINDOW.start + 64 * 1024,
                },
            ],
        }],
        &[&ext_key],
    );
    let bad_d7_path = dir.path().join("bad_d7.ltoc");
    fs::write(&bad_d7_path, &bad_d7).unwrap();
    let err = build_module_index(&IndexConfig {
        environment_id: "env1",
        pack_id: "bad-d7",
        manifest_path: &bad_d7_path,
        trust_root_path: &trust_path,
        source_dir: None,
        omit_source_text: false,
        profiles_path: None,
        r2_object_url: None,
    })
    .unwrap_err();
    assert!(err.contains("D7 layout"), "{err}");

    // Malformed and duplicate profiles TSV rejected.
    let dup_tsv = dir.path().join("dup.tsv");
    fs::write(&dup_tsv, "Community.A\t100\t64\nCommunity.A\t200\t128\n").unwrap();
    assert!(parse_profiles_tsv(&dup_tsv).is_err());

    let bad_cols_tsv = dir.path().join("bad_cols.tsv");
    fs::write(&bad_cols_tsv, "Community.A\t100\n").unwrap();
    assert!(parse_profiles_tsv(&bad_cols_tsv).is_err());

    // --store-dir gives clear layer-isolation error; --r2-url + --base-url rejected.
    assert!(run(vec!["--store-dir".into(), "/tmp/store".into()])
        .unwrap_err()
        .contains("check-layers"));
    assert!(resolve_r2_url(
        Some("https://a.example/p.lcas"),
        Some("https://b.example"),
        "p"
    )
    .is_err());
}

#[cfg(unix)]
#[test]
fn refuses_symlinks_in_manifest_source_dir_and_out() {
    let dir = TempDir::new().unwrap();
    let base_key = signing_key(1);
    let ext_key = signing_key(2);
    let trust_path = write_trust_root(dir.path(), &[&base_key], &[&ext_key]);
    let ltoc = build_signed_ltoc(
        "comm-sym",
        TC,
        1,
        [0x77; 32],
        &[TestModSpec {
            name: "Community.Sym",
            layout: ModuleLayout::Plain,
            files: vec![TestFileSpec {
                kind: FileKind::Olean,
                raw_len: 4096,
                hash: [0x88; 32],
                base_addr: BASE_WINDOW.start,
            }],
        }],
        &[&ext_key],
    );
    let real_ltoc = dir.path().join("real.ltoc");
    let link_ltoc = dir.path().join("link.ltoc");
    fs::write(&real_ltoc, &ltoc).unwrap();
    std::os::unix::fs::symlink(&real_ltoc, &link_ltoc).unwrap();

    // Symlinked manifest rejected.
    assert!(build_module_index(&IndexConfig {
        environment_id: "env1",
        pack_id: "comm-sym",
        manifest_path: &link_ltoc,
        trust_root_path: &trust_path,
        source_dir: None,
        omit_source_text: false,
        profiles_path: None,
        r2_object_url: None,
    })
    .is_err());

    // Symlinked .lean source file rejected.
    let src_dir = dir.path().join("src");
    fs::create_dir_all(src_dir.join("Community")).unwrap();
    let secret = dir.path().join("outside.lean");
    fs::write(&secret, "theorem s : True := trivial\n").unwrap();
    std::os::unix::fs::symlink(&secret, src_dir.join("Community").join("Sym.lean")).unwrap();
    assert!(build_module_index(&IndexConfig {
        environment_id: "env1",
        pack_id: "comm-sym",
        manifest_path: &real_ltoc,
        trust_root_path: &trust_path,
        source_dir: Some(&src_dir),
        omit_source_text: false,
        profiles_path: None,
        r2_object_url: None,
    })
    .is_err());

    // Symlinked --out target rejected.
    let doc = build_module_index(&IndexConfig {
        environment_id: "env1",
        pack_id: "comm-sym",
        manifest_path: &real_ltoc,
        trust_root_path: &trust_path,
        source_dir: None,
        omit_source_text: false,
        profiles_path: None,
        r2_object_url: None,
    })
    .unwrap();
    let real_out = dir.path().join("target.json");
    let link_out = dir.path().join("link.json");
    fs::write(&real_out, b"{}").unwrap();
    std::os::unix::fs::symlink(&real_out, &link_out).unwrap();
    assert!(write_index_json(&link_out, &doc).is_err());
}
