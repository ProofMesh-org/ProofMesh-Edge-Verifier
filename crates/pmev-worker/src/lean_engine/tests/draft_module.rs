#[test]
fn module_pch_and_draft_only_t1_gate_never_touches_formal_jobs() {
    use crate::pch_cache::{PchCache, PchCacheConfig, DEPS_OUTPUT_NAME, SNAP_OUTPUT_NAME};

    struct CapturingExporter(Arc<Mutex<Vec<Vec<u8>>>>);
    impl KproofExporter for CapturingExporter {
        fn export(
            &self,
            request: &ExportRequest<'_>,
            _: &dyn SandboxRunner,
            _: &JobControl,
        ) -> Result<ExportOutcome, SandboxError> {
            self.0.lock().unwrap().push(request.source.to_vec());
            let path = request.workspace.scratch_dir().join("cert.kproof");
            let mut body = KPROOF_MAGIC.to_vec();
            body.extend_from_slice(b"ok");
            fs::write(&path, body).unwrap();
            Ok(ExportOutcome {
                compile: proved(),
                certificate: Some(Certificate::Written(path)),
            })
        }
    }

    let bench = Bench::new();
    let exported_sources = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let exporter = Box::new(CapturingExporter(Arc::clone(&exported_sources)));

    let mut engine = bench.engine(
        move |spec, _| {
            if spec
                .args
                .iter()
                .any(|a| a.to_string_lossy().starts_with("--incr-header-save="))
            {
                fs::write(spec.scratch.join(SNAP_OUTPUT_NAME), b"MOD_SNAP").unwrap();
                fs::write(spec.scratch.join(DEPS_OUTPUT_NAME), b"/tc/Lean.olean\n").unwrap();
                let mut r = report(Termination::Exited(0), "");
                r.outputs = vec![
                    PathBuf::from(SNAP_OUTPUT_NAME),
                    PathBuf::from(DEPS_OUTPUT_NAME),
                ];
                return r;
            }
            // Simulate a non-module upstream failure on `import Std.LegacyTest` to verify
            // automatic Classic fallback with zero false rejections.
            if spec.stdin.starts_with(b"module import Std.LegacyTest\n") {
                return report(
                    Termination::Exited(1),
                    &message(
                        "error",
                        "cannot import non-`module` Std.LegacyTest from `module`",
                    ),
                );
            }
            proved()
        },
        Some(exporter),
        None,
    );

    let mut cfg = PchCacheConfig::new(bench.dir.path().join("pch"));
    cfg.min_hits_to_build = 1;
    engine.enable_pch_cache(PchCache::open(cfg).unwrap());
    engine.enable_draft_auto_module(true);

    // 1. Draft (`lean4:l1-draft`) on Lean stdlib receives same-line `"module "` T1 prefix
    //    (zero line shift!) and immediately builds + hits a `Module` PCH snapshot.
    let d1 = draft("import Lean\ntheorem t : True := trivial\n");
    assert!(matches!(run(&engine, &d1), EdgeResult::DraftPassed(_)));
    let runs = bench.runs();
    assert_eq!(runs.len(), 2);
    assert_eq!(runs[0].stdin, b"module import Lean\n");
    assert_eq!(
        runs[1].stdin,
        b"module import Lean\ntheorem t : True := trivial\n"
    );
    assert!(runs[1]
        .args
        .iter()
        .any(|a| a.to_string_lossy().starts_with("--incr-load=")));

    // 2. Formal (`lean4:l1`) with identical source MUST NEVER receive `"module "` T1!
    let f1 = formal("import Lean\ntheorem t : True := trivial\n");
    assert!(matches!(run(&engine, &f1), EdgeResult::KproofUploaded(_)));
    let captured = exported_sources.lock().unwrap();
    assert_eq!(
        captured.last().unwrap().as_slice(),
        b"import Lean\ntheorem t : True := trivial\n",
        "lean4:l1 formal jobs MUST NEVER receive Draft T1 module injection"
    );

    // 3. Native `module\npublic import Lean\n` builds and reuses its own isolated Module PCH.
    let m1 =
        draft("module\npublic import Lean\npublic section\ntheorem t : True := trivial\nend\n");
    assert!(matches!(run(&engine, &m1), EdgeResult::DraftPassed(_)));
    let runs = bench.runs();
    assert_eq!(runs[2].stdin, b"import Lean\n");
    assert_eq!(runs[3].stdin, b"module\npublic import Lean\n");
    assert!(runs[4]
        .args
        .iter()
        .any(|a| a.to_string_lossy().starts_with("--incr-load=")));

    // 4. Draft importing non-module CLI driver (`Leanc`) or non-stdlib (`Mathlib` with empty
    //    `prepared.files`, guarding against vacuous truth with BaseViewCache) skips T1 completely.
    for untouched in [
        "import Leanc\ntheorem t : True := trivial\n",
        "import Mathlib\ntheorem t : True := trivial\n",
    ] {
        let j = draft(untouched);
        assert!(matches!(run(&engine, &j), EdgeResult::DraftPassed(_)));
        assert_eq!(bench.runs().last().unwrap().stdin, untouched.as_bytes());
    }

    // 5. Draft hitting unexpected `cannot import non-module` auto-falls back to Classic source.
    let fallback_draft = draft("import Std.LegacyTest\ntheorem t : True := trivial\n");
    assert!(matches!(
        run(&engine, &fallback_draft),
        EdgeResult::DraftPassed(_)
    ));
    assert_eq!(
        bench.runs().last().unwrap().stdin,
        b"import Std.LegacyTest\ntheorem t : True := trivial\n"
    );

    // 6. `all_dependencies_are_module` rejects empty slice (zero vacuous truth!) and enforces D7
    //    `.olean` <-> `.olean.private` pairing.
    let store = LocalStore::open(bench.dir.path().join("cas-mod-check"), GIB).unwrap();
    let f_ol_plain = store
        .put_bytes(blake3::hash(b"ol-plain"), b"ol-plain")
        .unwrap();
    let f_ol_mod = store.put_bytes(blake3::hash(b"ol-mod"), b"ol-mod").unwrap();
    let f_pr_mod = store.put_bytes(blake3::hash(b"pr-mod"), b"pr-mod").unwrap();
    assert!(!all_dependencies_are_module(&[]));
    assert!(!all_dependencies_are_module(&[ResolvedFile {
        kind: FileKind::Olean,
        target: "Mathlib/Basic.olean".into(),
        file: f_ol_plain,
    }]));
    assert!(all_dependencies_are_module(&[
        ResolvedFile {
            kind: FileKind::Olean,
            target: "Mathlib/Basic.olean".into(),
            file: f_ol_mod,
        },
        ResolvedFile {
            kind: FileKind::OleanPrivate,
            target: "Mathlib/Basic.olean.private".into(),
            file: f_pr_mod,
        },
    ]));
}

#[test]
fn draft_t1_binary_ismodule_probe_four_quadrants_and_unexposed_fallback() {
    let make_olean_v2 = |is_module: bool| -> Vec<u8> {
        let mut buf = vec![0u8; 160];
        buf[0..5].copy_from_slice(b"olean");
        buf[5] = 2;
        let base_addr: u64 = pmev_cas::packfile::BASE_WINDOW.start + (1 << 24);
        let root_off: u64 = 96;
        buf[80..88].copy_from_slice(&base_addr.to_le_bytes());
        buf[88..96].copy_from_slice(&(base_addr + root_off).to_le_bytes());
        buf[100..102].copy_from_slice(&56u16.to_le_bytes());
        buf[102] = 5;
        buf[144] = u8::from(is_module);
        buf
    };

    let bench = Bench::new();
    let tc_lib = bench.dir.path().join("toolchain/lib/lean");
    fs::create_dir_all(&tc_lib).unwrap();
    // Q1: Classic external `.olean` (isModule = 0x00).
    fs::write(tc_lib.join("ClassicExt.olean"), make_olean_v2(false)).unwrap();
    // Q2: 1-part stripped `module` external `.olean` (isModule = 0x01, NO `.olean.private`!).
    fs::write(tc_lib.join("ModMathlib.olean"), make_olean_v2(true)).unwrap();
    // Q3: Truncated/malformed `.olean` (must fail closed without panic).
    fs::write(tc_lib.join("CorruptExt.olean"), &make_olean_v2(true)[..40]).unwrap();
    // Q4: 1-part `module` `.olean` whose upstream `def` lacks `@[expose]`.
    fs::write(tc_lib.join("UnexposedMod.olean"), make_olean_v2(true)).unwrap();

    let mut engine = bench.engine(
        move |spec, _| {
            if spec.stdin.starts_with(b"module import UnexposedMod\n") {
                return report(
                    Termination::Exited(1),
                    &message(
                        "error",
                        "Invalid `⟨...⟩` notation: The expected type `ChunkOK 2` is not an inductive type",
                    ),
                );
            }
            proved()
        },
        None,
        None,
    );
    engine.enable_draft_auto_module(true);

    // Quadrant 1: Classic `.olean` -> 105B probe returns false -> T1 skipped.
    let q1 = draft("import ClassicExt\ntheorem t : True := trivial\n");
    assert!(matches!(run(&engine, &q1), EdgeResult::DraftPassed(_)));
    assert_eq!(
        bench.runs().last().unwrap().stdin,
        b"import ClassicExt\ntheorem t : True := trivial\n"
    );

    // Quadrant 2: 1-part stripped `module` `.olean` (NO `.olean.private`!) -> 105B probe returns
    // true -> T1 automatically enabled with 7-byte `"module "`!
    let q2 = draft("import ModMathlib\ntheorem t : True := trivial\n");
    assert!(matches!(run(&engine, &q2), EdgeResult::DraftPassed(_)));
    assert_eq!(
        bench.runs().last().unwrap().stdin,
        b"module import ModMathlib\ntheorem t : True := trivial\n"
    );

    // Quadrant 3: Corrupt/truncated `.olean` -> fail-closed -> T1 skipped cleanly.
    let q3 = draft("import CorruptExt\ntheorem t : True := trivial\n");
    assert!(matches!(run(&engine, &q3), EdgeResult::DraftPassed(_)));
    assert_eq!(
        bench.runs().last().unwrap().stdin,
        b"import CorruptExt\ntheorem t : True := trivial\n"
    );

    // Quadrant 4: Missing `@[expose]` upstream error under T1 -> automatic Classic fallback passes!
    let q4 = draft("import UnexposedMod\ntheorem t : True := trivial\n");
    assert!(matches!(run(&engine, &q4), EdgeResult::DraftPassed(_)));
    let runs = bench.runs();
    assert_eq!(
        runs[runs.len() - 2].stdin,
        b"module import UnexposedMod\ntheorem t : True := trivial\n"
    );
    assert_eq!(
        runs[runs.len() - 1].stdin,
        b"import UnexposedMod\ntheorem t : True := trivial\n"
    );
}

#[test]
fn trinity_base_view_cache_pch_and_105b_ismodule_probe_end_to_end() {
    use crate::pch_cache::{PchCache, PchCacheConfig, DEPS_OUTPUT_NAME, SNAP_OUTPUT_NAME};

    let make_olean_v2 = |seed: u64, is_module: bool| -> Vec<u8> {
        let mut buf = vec![0u8; 160];
        buf[0..5].copy_from_slice(b"olean");
        buf[5] = 2;
        let base_addr: u64 = pmev_cas::packfile::BASE_WINDOW.start + seed * (1 << 24);
        let root_off: u64 = 96;
        buf[80..88].copy_from_slice(&base_addr.to_le_bytes());
        buf[88..96].copy_from_slice(&(base_addr + root_off).to_le_bytes());
        buf[100..102].copy_from_slice(&56u16.to_le_bytes());
        buf[102] = 5;
        buf[144] = u8::from(is_module);
        buf
    };

    let mod_olean = make_olean_v2(1, true);
    let classic_olean = make_olean_v2(2, false);
    let pack = publish(make_pack(
        &[
            ("Goldbach.Base", &mod_olean),
            ("Legacy.Base", &classic_olean),
        ],
        1,
    ));

    let bench = Bench::new();
    let mut engine = bench.engine(
        move |spec, _| {
            if spec
                .args
                .iter()
                .any(|a| a.to_string_lossy().starts_with("--incr-header-save="))
            {
                fs::write(spec.scratch.join(SNAP_OUTPUT_NAME), b"BASE_VIEW_SNAP").unwrap();
                fs::write(
                    spec.scratch.join(DEPS_OUTPUT_NAME),
                    b"/base/Goldbach/Base.olean\n",
                )
                .unwrap();
                let mut r = report(Termination::Exited(0), "");
                r.outputs = vec![
                    PathBuf::from(SNAP_OUTPUT_NAME),
                    PathBuf::from(DEPS_OUTPUT_NAME),
                ];
                return r;
            }
            proved()
        },
        None,
        Some(test_trust()),
    );
    let mut cfg = PchCacheConfig::new(bench.dir.path().join("pch"));
    cfg.min_hits_to_build = 1;
    engine.enable_pch_cache(PchCache::open(cfg).unwrap());
    engine.enable_draft_auto_module(true);

    let with_base = |src: &str| {
        let mut j = draft(src);
        j.dependency_plan.base_packs = vec![pack.clone()];
        j
    };

    // 1. Draft importing 1-part stripped `module` `.olean` from `#9 CachedBaseView`:
    //    105B probe resolves `base_lib/Goldbach/Base.olean` -> 0x01 -> injects 7B `"module "` ->
    //    `StableLibScope::with_base_view` warms & loads a Module PCH bound to `CachedBaseView`!
    let j1 = with_base("import Goldbach.Base\ntheorem t1 : True := trivial\n");
    assert!(matches!(run(&engine, &j1), EdgeResult::DraftPassed(_)));
    let runs = bench.runs();
    assert_eq!(runs.len(), 2);
    assert_eq!(runs[0].stdin, b"module import Goldbach.Base\n");
    assert!(runs[0]
        .args
        .iter()
        .any(|a| a.to_string_lossy().starts_with("--incr-header-save=")));
    assert_eq!(
        runs[1].stdin,
        b"module import Goldbach.Base\ntheorem t1 : True := trivial\n"
    );
    assert!(runs[1]
        .args
        .iter()
        .any(|a| a.to_string_lossy().starts_with("--incr-load=")));
    assert!(
        runs[1]
            .read_only
            .iter()
            .any(|p| p.to_string_lossy().contains("base-")),
        "CachedBaseView lib_dir must be mounted read-only alongside PCH snapshot"
    );

    // 2. Second Draft against the same `CachedBaseView` directly hits the warm Module PCH (1 run!).
    let j2 = with_base("import Goldbach.Base\ntheorem t2 : 1 + 1 = 2 := rfl\n");
    assert!(matches!(run(&engine, &j2), EdgeResult::DraftPassed(_)));
    let runs = bench.runs();
    assert_eq!(
        runs.len(),
        3,
        "second job must hit warm Module PCH in 1 run"
    );
    assert!(runs[2]
        .args
        .iter()
        .any(|a| a.to_string_lossy().starts_with("--incr-load=")));

    // 3. Draft importing Classic `.olean` from the same `CachedBaseView`:
    //    105B probe reads `0x00` -> skips T1 -> warms & hits an isolated Classic PCH!
    let j3 = with_base("import Legacy.Base\ntheorem t3 : True := trivial\n");
    assert!(matches!(run(&engine, &j3), EdgeResult::DraftPassed(_)));
    let runs = bench.runs();
    assert_eq!(runs.len(), 5);
    assert_eq!(runs[3].stdin, b"import Legacy.Base\n");
    assert_eq!(
        runs[4].stdin,
        b"import Legacy.Base\ntheorem t3 : True := trivial\n"
    );
    assert!(runs[4]
        .args
        .iter()
        .any(|a| a.to_string_lossy().starts_with("--incr-load=")));

    // 4. Draft importing BOTH `Goldbach.Base` (`0x01`) and `Legacy.Base` (`0x00`):
    //    105B probe returns HasClassicOrInvalid -> fail-closed skips T1!
    let j4 = with_base("import Goldbach.Base\nimport Legacy.Base\ntheorem t4 : True := trivial\n");
    assert!(matches!(run(&engine, &j4), EdgeResult::DraftPassed(_)));
    assert_eq!(
        bench.runs().last().unwrap().stdin,
        b"import Goldbach.Base\nimport Legacy.Base\ntheorem t4 : True := trivial\n"
    );
}
