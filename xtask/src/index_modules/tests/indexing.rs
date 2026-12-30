#[test]
fn lean_import_extractor_handles_lean436_headers_and_comments() {
    let src = "\u{FEFF}\
-- Leading line comment
/- Nested /- block -/ comment -/
module
prelude
/-- doc comment -/
import Init--tight inline comment
public import Community.Base -- inline comment
meta import Community.MetaHelper
public meta import Community.Both
import all Community.AllAccess
import Community.Base

public theorem main : True := trivial
import Ignored.InBody
";
    let deps = extract_lean_imports(src).unwrap();
    assert_eq!(
        deps,
        vec![
            "Community.AllAccess",
            "Community.Base",
            "Community.Both",
            "Community.MetaHelper",
            "Init",
        ]
    );
}

#[test]
fn lean_import_extractor_stops_at_public_declaration_and_rejects_unclosed_comment() {
    let src = "import Community.A\npublic def x : Nat := 1\n";
    assert_eq!(extract_lean_imports(src).unwrap(), vec!["Community.A"]);

    let bad = "/- unclosed comment\nimport Community.A\n";
    assert!(extract_lean_imports(bad).is_err());

    let bad_mod = "import ../Escape\n";
    assert!(extract_lean_imports(bad_mod).is_err());
}

#[test]
fn indexes_verified_extension_pack_with_sources_and_profiles() {
    let dir = TempDir::new().unwrap();
    let base_key = signing_key(1);
    let ext_key = signing_key(2);
    let trust_path = write_trust_root(dir.path(), &[&base_key], &[&ext_key]);

    let ltoc = build_signed_ltoc(
        "community-e1-0000",
        TC,
        1,
        [0xAB; 32],
        &[
            TestModSpec {
                name: "Community.Leaf",
                layout: ModuleLayout::WithSidecars,
                files: vec![
                    TestFileSpec {
                        kind: FileKind::Olean,
                        raw_len: 8192,
                        hash: [0x11; 32],
                        base_addr: BASE_WINDOW.start,
                    },
                    TestFileSpec {
                        kind: FileKind::OleanServer,
                        raw_len: 4096,
                        hash: [0x12; 32],
                        base_addr: BASE_WINDOW.start + 64 * 1024,
                    },
                    TestFileSpec {
                        kind: FileKind::OleanPrivate,
                        raw_len: 4096,
                        hash: [0x13; 32],
                        base_addr: BASE_WINDOW.start + 128 * 1024,
                    },
                    TestFileSpec {
                        kind: FileKind::Ir,
                        raw_len: 4096,
                        hash: [0x14; 32],
                        base_addr: BASE_WINDOW.start + 192 * 1024,
                    },
                ],
            },
            TestModSpec {
                name: "Community.Top",
                layout: ModuleLayout::Plain,
                files: vec![TestFileSpec {
                    kind: FileKind::Olean,
                    raw_len: 4096,
                    hash: [0x21; 32],
                    base_addr: BASE_WINDOW.start + 256 * 1024,
                }],
            },
        ],
        &[&ext_key],
    );
    let manifest_path = dir.path().join("community-e1-0000.ltoc");
    fs::write(&manifest_path, &ltoc).unwrap();

    let src_dir = dir.path().join("src");
    fs::create_dir_all(src_dir.join("Community")).unwrap();
    fs::write(
        src_dir.join("Community").join("Leaf.lean"),
        "module\nimport Init\ntheorem leaf : True := trivial\n",
    )
    .unwrap();
    fs::write(
        src_dir.join("Community").join("Top.lean"),
        "import Community.Leaf\ntheorem top : True := leaf\n",
    )
    .unwrap();

    let profiles_path = dir.path().join("profiles.tsv");
    fs::write(
        &profiles_path,
        "module\tcompile_ms\tpeak_rss_mb\nCommunity.Leaf\t900\t256\nCommunity.Top\t1400\t512\n",
    )
    .unwrap();

    let out_path = dir.path().join("index.json");
    let summary = run(vec![
        "--environment".into(),
        "lean436-community".into(),
        "--pack-id".into(),
        "community-e1-0000".into(),
        "--manifest".into(),
        manifest_path.to_str().unwrap().into(),
        "--trust-root".into(),
        trust_path.to_str().unwrap().into(),
        "--source-dir".into(),
        src_dir.to_str().unwrap().into(),
        "--profiles".into(),
        profiles_path.to_str().unwrap().into(),
        "--base-url".into(),
        "https://r2.example.org/packs".into(),
        "--out".into(),
        out_path.to_str().unwrap().into(),
    ])
    .unwrap();
    assert!(summary.contains("indexed 2 modules"));

    let written: StrategyBIndexDoc = serde_json::from_slice(&fs::read(&out_path).unwrap()).unwrap();
    assert_eq!(written.schema, STRATEGY_B_INDEX_SCHEMA);
    assert_eq!(written.environment_id, "lean436-community");
    assert_eq!(written.pack_id, "community-e1-0000");
    assert_eq!(written.bao_root_hash, hex::encode([0xAB; 32]));
    assert_eq!(
        written.r2_object_url.as_deref(),
        Some("https://r2.example.org/packs/community-e1-0000.lcas")
    );
    assert_eq!(written.modules.len(), 2);

    let leaf = &written.modules[0];
    assert_eq!(leaf.module_name, "Community.Leaf");
    assert_eq!(leaf.layout, IndexedModuleLayout::WithSidecars);
    assert_eq!(leaf.median_compile_ms, 900);
    assert_eq!(leaf.median_peak_rss_mb, 256);
    assert_eq!(leaf.depends_on, vec!["Init"]);
    assert_eq!(leaf.expected_file_digests.len(), 4);
    assert_eq!(
        leaf.expected_file_digests[".olean"],
        hex::encode([0x11; 32])
    );
    assert_eq!(
        leaf.expected_file_digests[".olean.server"],
        hex::encode([0x12; 32])
    );
    assert_eq!(
        leaf.expected_file_digests[".olean.private"],
        hex::encode([0x13; 32])
    );
    assert_eq!(leaf.expected_file_digests[".ir"], hex::encode([0x14; 32]));
    assert!(leaf.source_text.is_some());

    let top = &written.modules[1];
    assert_eq!(top.module_name, "Community.Top");
    assert_eq!(top.layout, IndexedModuleLayout::Plain);
    assert_eq!(top.depends_on, vec!["Community.Leaf"]);

    // `--no-source-text` preserves depends_on, source_sha256, and source_bytes
    // while omitting source_text.
    let compact_out = dir.path().join("index-compact.json");
    run(vec![
        "--environment".into(),
        "lean436-community".into(),
        "--pack-id".into(),
        "community-e1-0000".into(),
        "--manifest".into(),
        manifest_path.to_str().unwrap().into(),
        "--trust-root".into(),
        trust_path.to_str().unwrap().into(),
        "--source-dir".into(),
        src_dir.to_str().unwrap().into(),
        "--no-source-text".into(),
        "--base-url".into(),
        "https://r2.example.org/packs".into(),
        "--out".into(),
        compact_out.to_str().unwrap().into(),
    ])
    .unwrap();
    let compact: StrategyBIndexDoc =
        serde_json::from_slice(&fs::read(&compact_out).unwrap()).unwrap();
    assert_eq!(compact.modules[1].depends_on, vec!["Community.Leaf"]);
    assert!(compact.modules[1].source_text.is_none());
    assert_eq!(compact.modules[1].source_sha256, top.source_sha256);
    assert_eq!(compact.modules[1].source_bytes, top.source_bytes);
    assert_eq!(compact.modules[1].module_key, top.module_key);
}
