#[test]
fn open_cleans_stale_files_and_extractors_parse_cli_flags() {
    let dir = tempfile::tempdir().unwrap();
    let pch_dir = dir.path().join("pch");
    fs::create_dir_all(&pch_dir).unwrap();
    fs::write(pch_dir.join("stale.snap.tmp"), b"junk").unwrap();
    fs::write(pch_dir.join("orphan.snap"), b"junk").unwrap();

    let _cache = PchCache::open(PchCacheConfig::new(pch_dir.clone())).unwrap();
    assert_eq!(fs::read_dir(&pch_dir).unwrap().count(), 0);

    let setup_file = dir.path().join("setup.json");
    fs::write(&setup_file, b"{}").unwrap();
    let args: Vec<OsString> = vec![
        "-DmaxHeartbeats=200000".into(),
        "-D".into(),
        "autoImplicit=false".into(),
        format!("--setup={}", setup_file.display()).into(),
        "--trust=0".into(),
    ];
    assert_eq!(
        extract_d_options(&args),
        vec![
            "-DautoImplicit=false".to_owned(),
            "-DmaxHeartbeats=200000".to_owned(),
        ]
    );
    let (setup_hash, trust) = extract_setup_and_trust(&args).unwrap();
    assert_eq!(setup_hash, Some(blake3::hash(b"{}")));
    assert_eq!(trust, Some(0));

    // 附加短参数 `-t0` 与非法 `--trust` 的 fail-closed 行为。
    let (_, short_trust) = extract_setup_and_trust(&[OsString::from("-t0")]).unwrap();
    assert_eq!(short_trust, Some(0));
    assert!(extract_setup_and_trust(&[OsString::from("--trust=bogus")]).is_err());
    assert!(extract_setup_and_trust(&[OsString::from("-t"), OsString::from("abc")]).is_err());
    assert!(extract_setup_and_trust(&[OsString::from("--trust")]).is_err());
}

#[test]
fn stable_lib_scope_validates_dir_and_differentiates_base_views() {
    let dir = tempfile::tempdir().unwrap();
    let lib_a = dir.path().join("base-a/lib");
    let lib_b = dir.path().join("base-b/lib");
    fs::create_dir_all(&lib_a).unwrap();
    fs::create_dir_all(&lib_b).unwrap();

    let missing = dir.path().join("does-not-exist");
    assert!(StableLibScope::with_base_view(blake3::hash(b"v1"), missing).is_none());

    let scope_tc = StableLibScope::toolchain_only();
    let scope_a = StableLibScope::with_base_view(blake3::hash(b"bv-a"), lib_a).unwrap();
    let scope_b = StableLibScope::with_base_view(blake3::hash(b"bv-b"), lib_b).unwrap();

    let key_for = |scope: &StableLibScope| {
        derive_snap_key(&SnapKeyInputs {
            toolchain_version: "4.36.0",
            toolchain_root: Path::new("/opt/lean"),
            toolchain_exe_hash: blake3::hash(b"lean"),
            base_view_key: scope.base_view_key,
            stable_lib_dir: scope.stable_lib_dir.as_deref(),
            lean_d_options: &["-DautoImplicit=false"],
            setup_hash: None,
            trust_flag: None,
            header_kind: HeaderKind::Module,
            canonical_header: "module\npublic import Mathlib\n",
        })
    };
    assert_ne!(key_for(&scope_tc), key_for(&scope_a));
    assert_ne!(key_for(&scope_a), key_for(&scope_b));
}

#[test]
fn olean_v2_binary_is_module_probe_covers_classic_stripped_module_and_corrupt() {
    let make_olean_v2 = |is_module_byte: u8| -> Vec<u8> {
        let mut buf = vec![0u8; 160];
        buf[0..5].copy_from_slice(b"olean");
        buf[5] = 2;
        let base_addr: u64 = 0x10_0000;
        let root_off: u64 = 96;
        buf[80..88].copy_from_slice(&base_addr.to_le_bytes());
        buf[88..96].copy_from_slice(&(base_addr + root_off).to_le_bytes());
        // Compacted ModuleData header at offset 96: rc=0, cs_sz=56, num_objs=5, tag=0.
        buf[96..100].copy_from_slice(&0u32.to_le_bytes());
        buf[100..102].copy_from_slice(&56u16.to_le_bytes());
        buf[102] = 5;
        buf[103] = 0;
        // First scalar byte at 96 + 8 + 5*8 = 144.
        buf[144] = is_module_byte;
        buf
    };

    let dir = tempfile::tempdir().unwrap();
    let classic = dir.path().join("ClassicMod.olean");
    let stripped_mod = dir.path().join("StrippedMod.olean");
    let truncated = dir.path().join("Truncated.olean");
    let bad_magic = dir.path().join("BadMagic.olean");
    let bad_ver = dir.path().join("BadVer.olean");
    let oob_root = dir.path().join("OobRoot.olean");
    let bad_bool = dir.path().join("BadBool.olean");

    fs::write(&classic, make_olean_v2(0)).unwrap();
    // Stripped 1-part module: NO `.olean.private` sibling exists on disk!
    fs::write(&stripped_mod, make_olean_v2(1)).unwrap();
    fs::write(&truncated, &make_olean_v2(1)[..48]).unwrap();
    let mut bm = make_olean_v2(1);
    bm[0..5].copy_from_slice(b"NOPE!");
    fs::write(&bad_magic, bm).unwrap();
    let mut bv = make_olean_v2(1);
    bv[5] = 3;
    fs::write(&bad_ver, bv).unwrap();
    let mut oob = make_olean_v2(1);
    oob[88..96].copy_from_slice(&0x99_9999u64.to_le_bytes());
    fs::write(&oob_root, oob).unwrap();
    fs::write(&bad_bool, make_olean_v2(2)).unwrap();

    assert!(!probe_olean_is_module(&classic).unwrap());
    assert!(probe_olean_is_module(&stripped_mod).unwrap());
    for corrupt in [&truncated, &bad_magic, &bad_ver, &oob_root, &bad_bool] {
        assert!(
            probe_olean_is_module(corrupt).is_err(),
            "corrupt olean must fail closed: {}",
            corrupt.display()
        );
    }

    let roots = [dir.path()];
    assert_eq!(
        probe_header_imports_are_module(&roots, "import StrippedMod\n"),
        ImportProbeVerdict::AllModule
    );
    assert_eq!(
        probe_header_imports_are_module(&roots, "import StrippedMod\nimport ClassicMod\n"),
        ImportProbeVerdict::HasClassicOrInvalid
    );
    assert_eq!(
        probe_header_imports_are_module(&roots, "import Truncated\n"),
        ImportProbeVerdict::HasClassicOrInvalid
    );
    assert_eq!(
        probe_header_imports_are_module(&roots, "import DoesNotExist\n"),
        ImportProbeVerdict::Unresolved
    );
}
