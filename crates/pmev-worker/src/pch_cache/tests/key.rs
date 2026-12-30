#[test]
fn key_binds_all_security_invariants() {
    let base_exe = blake3::hash(b"lean-4.36.0-exe");
    let base_view = blake3::hash(b"base-view-v1");
    let setup_a = blake3::hash(b"setup-a");
    let d_opts = ["-DautoImplicit=false", "-DmaxHeartbeats=200000"];
    let d_opts_reordered = ["-DmaxHeartbeats=200000", "-DautoImplicit=false"];

    let base = derive_snap_key(&SnapKeyInputs {
        toolchain_version: "4.36.0",
        toolchain_root: Path::new("/opt/lean-4.36.0"),
        toolchain_exe_hash: base_exe,
        base_view_key: base_view,
        stable_lib_dir: Some(Path::new("/cache/base-1/lib")),
        lean_d_options: &d_opts,
        setup_hash: Some(setup_a),
        trust_flag: Some(0),
        header_kind: HeaderKind::Classic,
        canonical_header: "import Mathlib\n",
    });

    // -D 顺序无关。
    let same = derive_snap_key(&SnapKeyInputs {
        toolchain_version: "4.36.0",
        toolchain_root: Path::new("/opt/lean-4.36.0"),
        toolchain_exe_hash: base_exe,
        base_view_key: base_view,
        stable_lib_dir: Some(Path::new("/cache/base-1/lib")),
        lean_d_options: &d_opts_reordered,
        setup_hash: Some(setup_a),
        trust_flag: Some(0),
        header_kind: HeaderKind::Classic,
        canonical_header: "import Mathlib\n",
    });
    assert_eq!(base, same);

    // 修改任意一项安全输入（含 HeaderKind::Classic vs Module）都必须改变缓存键。
    let variants = [
        derive_snap_key(&SnapKeyInputs {
            toolchain_version: "4.37.0",
            toolchain_root: Path::new("/opt/lean-4.36.0"),
            toolchain_exe_hash: base_exe,
            base_view_key: base_view,
            stable_lib_dir: Some(Path::new("/cache/base-1/lib")),
            lean_d_options: &d_opts,
            setup_hash: Some(setup_a),
            trust_flag: Some(0),
            header_kind: HeaderKind::Classic,
            canonical_header: "import Mathlib\n",
        }),
        derive_snap_key(&SnapKeyInputs {
            toolchain_version: "4.36.0",
            toolchain_root: Path::new("/opt/lean-4.36.0-alt"),
            toolchain_exe_hash: base_exe,
            base_view_key: base_view,
            stable_lib_dir: Some(Path::new("/cache/base-1/lib")),
            lean_d_options: &d_opts,
            setup_hash: Some(setup_a),
            trust_flag: Some(0),
            header_kind: HeaderKind::Classic,
            canonical_header: "import Mathlib\n",
        }),
        derive_snap_key(&SnapKeyInputs {
            toolchain_version: "4.36.0",
            toolchain_root: Path::new("/opt/lean-4.36.0"),
            toolchain_exe_hash: blake3::hash(b"lean-4.36.0-exe-other"),
            base_view_key: base_view,
            stable_lib_dir: Some(Path::new("/cache/base-1/lib")),
            lean_d_options: &d_opts,
            setup_hash: Some(setup_a),
            trust_flag: Some(0),
            header_kind: HeaderKind::Classic,
            canonical_header: "import Mathlib\n",
        }),
        derive_snap_key(&SnapKeyInputs {
            toolchain_version: "4.36.0",
            toolchain_root: Path::new("/opt/lean-4.36.0"),
            toolchain_exe_hash: base_exe,
            base_view_key: blake3::hash(b"base-view-v2"),
            stable_lib_dir: Some(Path::new("/cache/base-1/lib")),
            lean_d_options: &d_opts,
            setup_hash: Some(setup_a),
            trust_flag: Some(0),
            header_kind: HeaderKind::Classic,
            canonical_header: "import Mathlib\n",
        }),
        derive_snap_key(&SnapKeyInputs {
            toolchain_version: "4.36.0",
            toolchain_root: Path::new("/opt/lean-4.36.0"),
            toolchain_exe_hash: base_exe,
            base_view_key: base_view,
            stable_lib_dir: Some(Path::new("/cache/base-2/lib")),
            lean_d_options: &d_opts,
            setup_hash: Some(setup_a),
            trust_flag: Some(0),
            header_kind: HeaderKind::Classic,
            canonical_header: "import Mathlib\n",
        }),
        derive_snap_key(&SnapKeyInputs {
            toolchain_version: "4.36.0",
            toolchain_root: Path::new("/opt/lean-4.36.0"),
            toolchain_exe_hash: base_exe,
            base_view_key: base_view,
            stable_lib_dir: Some(Path::new("/cache/base-1/lib")),
            lean_d_options: &["-DautoImplicit=true", "-DmaxHeartbeats=200000"],
            setup_hash: Some(setup_a),
            trust_flag: Some(0),
            header_kind: HeaderKind::Classic,
            canonical_header: "import Mathlib\n",
        }),
        derive_snap_key(&SnapKeyInputs {
            toolchain_version: "4.36.0",
            toolchain_root: Path::new("/opt/lean-4.36.0"),
            toolchain_exe_hash: base_exe,
            base_view_key: base_view,
            stable_lib_dir: Some(Path::new("/cache/base-1/lib")),
            lean_d_options: &d_opts,
            setup_hash: None,
            trust_flag: Some(0),
            header_kind: HeaderKind::Classic,
            canonical_header: "import Mathlib\n",
        }),
        derive_snap_key(&SnapKeyInputs {
            toolchain_version: "4.36.0",
            toolchain_root: Path::new("/opt/lean-4.36.0"),
            toolchain_exe_hash: base_exe,
            base_view_key: base_view,
            stable_lib_dir: Some(Path::new("/cache/base-1/lib")),
            lean_d_options: &d_opts,
            setup_hash: Some(setup_a),
            trust_flag: Some(1024),
            header_kind: HeaderKind::Classic,
            canonical_header: "import Mathlib\n",
        }),
        derive_snap_key(&SnapKeyInputs {
            toolchain_version: "4.36.0",
            toolchain_root: Path::new("/opt/lean-4.36.0"),
            toolchain_exe_hash: base_exe,
            base_view_key: base_view,
            stable_lib_dir: Some(Path::new("/cache/base-1/lib")),
            lean_d_options: &d_opts,
            setup_hash: Some(setup_a),
            trust_flag: Some(0),
            header_kind: HeaderKind::Module,
            canonical_header: "import Mathlib\n",
        }),
        derive_snap_key(&SnapKeyInputs {
            toolchain_version: "4.36.0",
            toolchain_root: Path::new("/opt/lean-4.36.0"),
            toolchain_exe_hash: base_exe,
            base_view_key: base_view,
            stable_lib_dir: Some(Path::new("/cache/base-1/lib")),
            lean_d_options: &d_opts,
            setup_hash: Some(setup_a),
            trust_flag: Some(0),
            header_kind: HeaderKind::Classic,
            canonical_header: "import Lean\n",
        }),
    ];
    for (idx, variant) in variants.iter().enumerate() {
        assert_ne!(base, *variant, "security input #{idx} must affect snap key");
    }
}
