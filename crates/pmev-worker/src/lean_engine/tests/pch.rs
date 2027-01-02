#[test]
fn canonical_header_enforces_zero_tolerance_and_pch_key_binds_all_d_options() {
    // Pure single-line Classic imports pass.
    assert_eq!(
        extract_canonical_header(b"import Mathlib\ntheorem t : True := trivial\n"),
        Some(CanonicalHeader {
            kind: HeaderKind::Classic,
            text: "import Mathlib\n".to_owned(),
        })
    );
    assert_eq!(
        extract_canonical_header(
            b"import Init\r\nimport Std\r\n\r\ntheorem t : True := trivial\r\n"
        ),
        Some(CanonicalHeader {
            kind: HeaderKind::Classic,
            text: "import Init\nimport Std\n".to_owned(),
        })
    );

    // Pure Lean 4.36.0 `module` headers (including `public`, `meta`, `public meta`, same-line
    // Draft T1 `module import`, CRLF, and `public meta def` in body) pass as HeaderKind::Module.
    assert_eq!(
        extract_canonical_header(b"module\npublic import Mathlib\ntheorem t : True := trivial\n"),
        Some(CanonicalHeader {
            kind: HeaderKind::Module,
            text: "module\npublic import Mathlib\n".to_owned(),
        })
    );
    assert_eq!(
        extract_canonical_header(
            b"module\r\npublic import Std\r\nmeta import Lean\r\npublic meta import Init\r\n\r\npublic meta def x := 1\r\n"
        ),
        Some(CanonicalHeader {
            kind: HeaderKind::Module,
            text: "module\npublic import Std\nmeta import Lean\npublic meta import Init\n".to_owned(),
        })
    );
    assert_eq!(
        extract_canonical_header(b"module import Lean\ntheorem t : True := trivial\n"),
        Some(CanonicalHeader {
            kind: HeaderKind::Module,
            text: "module import Lean\n".to_owned(),
        })
    );

    // Leading trivia, comments, BOM, multi-line imports, tab-separated modifiers, double spaces,
    // invalid module modifiers, `import all`, and stray body imports MUST return None
    // (preventing 11x-13.8x PeakWS / 4.4x-9.4x latency mismatch explosions).
    for rejected in [
        b"-- leading comment\nimport Mathlib\ntheorem t : True := trivial\n".as_slice(),
        b"-- leading comment\nmodule\npublic import Mathlib\n".as_slice(),
        b"\nimport Mathlib\ntheorem t : True := trivial\n".as_slice(),
        b"  import Mathlib\ntheorem t : True := trivial\n".as_slice(),
        "\u{feff}import Mathlib\ntheorem t : True := trivial\n".as_bytes(),
        b"import Mathlib -- trailing comment\ntheorem t : True := trivial\n".as_slice(),
        b"import\nMathlib\ntheorem t : True := trivial\n".as_slice(),
        b"import Init\nimport\nMathlib\ntheorem t : True := trivial\n".as_slice(),
        b"import Init\npublic\timport Mathlib\ntheorem t : True := trivial\n".as_slice(),
        b"public\timport Mathlib\ntheorem t : True := trivial\n".as_slice(),
        b"module -- trailing comment\npublic import Mathlib\n".as_slice(),
        b"module\n\npublic import Mathlib\n".as_slice(),
        b"module\n-- comment\npublic import Mathlib\n".as_slice(),
        b"module\npublic  import Mathlib\n".as_slice(),
        b"module\nimport all Lean\ntheorem t : True := trivial\n".as_slice(),
        b"module\npublic import all Lean\ntheorem t : True := trivial\n".as_slice(),
        b"module\nprivate import Lean\ntheorem t : True := trivial\n".as_slice(),
        b"module\nmeta public import Lean\ntheorem t : True := trivial\n".as_slice(),
        b"module\ntheorem no_imports : True := trivial\n".as_slice(),
        b"module  import Lean\ntheorem t : True := trivial\n".as_slice(),
        b"prelude\nimport Init.Core\n".as_slice(),
        b"module\nprelude\npublic import Init.Core\n".as_slice(),
        b"/- block -/\nimport Mathlib\n".as_slice(),
        b"import Init\n\nimport Std\ntheorem t : True := trivial\n".as_slice(),
        b"module\npublic import Init\n\npublic import Std\n".as_slice(),
    ] {
        assert_eq!(
            extract_canonical_header(rejected),
            None,
            "must reject header: {:?}",
            String::from_utf8_lossy(rejected)
        );
    }

    // pch_cache_key must bind ALL -D options (order-independently) plus toolchain/pack/header.
    let k1 = pch_cache_key(
        "4.36.0",
        "bao_a",
        "import Mathlib\n",
        &["-DautoImplicit=false", "-DmaxHeartbeats=200000"],
    );
    let k1_reordered = pch_cache_key(
        "4.36.0",
        "bao_a",
        "import Mathlib\n",
        &["-DmaxHeartbeats=200000", "-DautoImplicit=false"],
    );
    assert_eq!(k1, k1_reordered, "-D option order must canonicalize");

    let k_hb = pch_cache_key(
        "4.36.0",
        "bao_a",
        "import Mathlib\n",
        &["-DautoImplicit=false", "-DmaxHeartbeats=400000"],
    );
    let k_async = pch_cache_key(
        "4.36.0",
        "bao_a",
        "import Mathlib\n",
        &[
            "-DautoImplicit=false",
            "-DmaxHeartbeats=200000",
            "-DElab.async=false",
        ],
    );
    let k_auto = pch_cache_key(
        "4.36.0",
        "bao_a",
        "import Mathlib\n",
        &["-DmaxHeartbeats=200000"],
    );
    let k_pack = pch_cache_key(
        "4.36.0",
        "bao_b",
        "import Mathlib\n",
        &["-DautoImplicit=false", "-DmaxHeartbeats=200000"],
    );
    assert_ne!(k1, k_hb, "maxHeartbeats must participate in PCH cache key");
    assert_ne!(k1, k_async, "Elab.async must participate in PCH cache key");
    assert_ne!(k1, k_auto, "autoImplicit must participate in PCH cache key");
    assert_ne!(
        k1, k_pack,
        "base pack bao_root must participate in PCH cache key"
    );

    assert!(is_light_submission(
        b"import Mathlib\ntheorem t : True := trivial\n"
    ));
    let heavy = (0..6)
        .map(|i| format!("theorem t{i} : True := trivial\n"))
        .collect::<String>();
    assert!(!is_light_submission(heavy.as_bytes()));
}

#[test]
fn pch_cache_warms_header_only_reuses_snapshot_and_poisons_on_crash() {
    use crate::pch_cache::{PchCache, PchCacheConfig, DEPS_OUTPUT_NAME, SNAP_OUTPUT_NAME};
    use std::sync::atomic::{AtomicUsize, Ordering};

    let bench = Bench::new();
    let pch_loads = Arc::new(AtomicUsize::new(0));
    let pch_loads_cb = Arc::clone(&pch_loads);

    let mut engine = bench.engine(
        move |spec, _| {
            if spec
                .args
                .iter()
                .any(|a| a.to_string_lossy().starts_with("--incr-header-save="))
            {
                // Invariant #4: header-only build must NEVER receive user proof body.
                assert_eq!(spec.stdin, b"import Lean\n");
                fs::write(spec.scratch.join(SNAP_OUTPUT_NAME), b"FAKE_OLEAN_V3_SNAP").unwrap();
                fs::write(
                    spec.scratch.join(DEPS_OUTPUT_NAME),
                    b"/toolchain/Lean.olean\n",
                )
                .unwrap();
                let mut r = report(Termination::Exited(0), "");
                r.outputs = vec![
                    PathBuf::from(SNAP_OUTPUT_NAME),
                    PathBuf::from(DEPS_OUTPUT_NAME),
                ];
                return r;
            }
            if spec
                .args
                .iter()
                .any(|a| a.to_string_lossy().starts_with("--incr-load="))
            {
                assert_eq!(
                    spec.env.get(&OsString::from("LEAN_IMPORT_WORKERS")),
                    Some(&OsString::from("4"))
                );
                let n = pch_loads_cb.fetch_add(1, Ordering::SeqCst);
                if n == 1 {
                    // Job 3: normal proof rejection must NOT poison healthy snapshot.
                    return report(
                        Termination::Exited(1),
                        &message("error", "type mismatch in user proof"),
                    );
                }
                if n == 2 {
                    // Job 4: simulated corrupt-snap SIGSEGV (0xC0000005 / Signal 11) must poison
                    // and trigger one automatic cold retry.
                    return report(Termination::Signaled(11), "");
                }
            }
            proved()
        },
        None,
        None,
    );
    let cache = PchCache::open(PchCacheConfig::new(bench.dir.path().join("pch"))).unwrap();
    engine.enable_pch_cache(cache);

    // Job 1 (1st hit < min_hits=2): cold run only.
    let job1 = draft("import Lean\ntheorem t : True := trivial\n");
    assert!(matches!(run(&engine, &job1), EdgeResult::DraftPassed(_)));
    assert_eq!(bench.runs().len(), 1);
    assert!(!bench.runs()[0]
        .args
        .iter()
        .any(|a| a.to_string_lossy().starts_with("--incr-")));

    // Job 2 (2nd hit): warms header-only snapshot, then immediately executes with --incr-load.
    let job2 = draft("import Lean\ntheorem t : 1 + 1 = 2 := rfl\n");
    assert!(matches!(run(&engine, &job2), EdgeResult::DraftPassed(_)));
    let runs = bench.runs();
    assert_eq!(runs.len(), 3);
    assert!(runs[1]
        .args
        .iter()
        .any(|a| a.to_string_lossy().starts_with("--incr-header-save=")));
    assert!(runs[2]
        .args
        .iter()
        .any(|a| a.to_string_lossy().starts_with("--incr-load=")));

    // Job 3 (user proof error): uses --incr-load, returns Failed, does NOT poison cache.
    let job3 = draft("import Lean\ntheorem t : 1 = 2 := rfl\n");
    assert!(matches!(run(&engine, &job3), EdgeResult::Failed(_)));
    assert_eq!(bench.runs().len(), 4);

    // Job 4 (SIGSEGV on --incr-load): poisons snapshot and automatically retries cold -> passes!
    let job4 = draft("import Lean\ntheorem t : 2 + 2 = 4 := rfl\n");
    assert!(matches!(run(&engine, &job4), EdgeResult::DraftPassed(_)));
    let runs = bench.runs();
    assert_eq!(runs.len(), 6);
    assert!(runs[4]
        .args
        .iter()
        .any(|a| a.to_string_lossy().starts_with("--incr-load=")));
    assert!(
        !runs[5]
            .args
            .iter()
            .any(|a| a.to_string_lossy().starts_with("--incr-")),
        "cold retry after SIGSEGV must not pass --incr-load"
    );

    // Job 5 (leading comment): zero-tolerance gate skips PCH completely.
    let commented = draft("-- leading comment\nimport Lean\ntheorem t : True := trivial\n");
    assert!(matches!(
        run(&engine, &commented),
        EdgeResult::DraftPassed(_)
    ));
    let runs = bench.runs();
    assert_eq!(runs.len(), 7);
    assert!(!runs[6]
        .args
        .iter()
        .any(|a| a.to_string_lossy().starts_with("--incr-")));
}

fn pch_conflict_engine(bench: &Bench) -> LeanEngine {
    use crate::pch_cache::{PchCache, PchCacheConfig};
    let tool = bench.dir.path().join("tool");
    fs::write(&tool, b"test").unwrap();
    let exporter =
        ExportTool::locate(&tool, &hex::encode(Sha256::digest(b"test")), "4.36.0").unwrap();
    let mut engine = bench.engine(
        |spec, _| {
            if spec.stdin.starts_with(b"import Lean\n") {
                for arg in &spec.args {
                    if let Some(path) = arg.to_string_lossy().strip_prefix("--incr-load=") {
                        let mut failed = report(Termination::Exited(1), "");
                        failed.stderr.bytes = format!(
                            "failed to read '{path}': region_reader: dep regions have overlapping `base_addr` ranges\n"
                        ).into_bytes();
                        return failed;
                    }
                }
            }
            let mut done = proved();
            for output in &spec.outputs {
                fs::write(spec.scratch.join(output), b"KPRF\x01fixture").unwrap();
                done.outputs.push(output.clone());
            }
            done
        },
        Some(Box::new(exporter)),
        None,
    );
    engine.enable_pch_cache(
        PchCache::open(PchCacheConfig::new(bench.dir.path().join("pch"))).unwrap(),
    );
    engine
}

#[track_caller]
fn assert_pch_round(bench: &Bench, start: &mut usize, expected: &[&str]) {
    let runs = bench.runs.lock().unwrap();
    let stages: Vec<_> = runs[*start..]
        .iter()
        .map(|spec| {
            if spec.program.ends_with("tool") {
                return "export";
            }
            for arg in &spec.args {
                let arg = arg.to_string_lossy();
                if arg.starts_with("--incr-header-save=") {
                    return "build";
                }
                if arg.starts_with("--incr-load=") {
                    return "load";
                }
            }
            "cold"
        })
        .collect();
    assert_eq!(stages, expected);
    *start = runs.len();
}

#[test]
fn pch_fixed_address_conflict_draft_retries_cold_once_then_skips_rebuilds() {
    let bench = Bench::new();
    let engine = pch_conflict_engine(&bench);
    let job = draft("import Lean\ntheorem t : True := trivial\n");
    let mut start = 0;
    // Keep checking for six more jobs after the conflict on the second job.
    for round in 1..=8 {
        assert!(matches!(run(&engine, &job), EdgeResult::DraftPassed(_)));
        let expected: &[&str] = match round {
            2 => &["build", "load", "cold"],
            _ => &["cold"],
        };
        assert_pch_round(&bench, &mut start, expected);
    }
}

#[test]
fn pch_fixed_address_conflict_retries_cold_once_then_spares_other_headers() {
    let bench = Bench::new();
    let engine = pch_conflict_engine(&bench);
    let job = formal("import Lean\ntheorem t : True := trivial\n");
    let mut start = 0;
    for round in 1..=6 {
        assert!(matches!(run(&engine, &job), EdgeResult::KproofUploaded(_)));
        let expected: &[&str] = match round {
            2 => &["build", "load", "cold", "export"],
            _ => &["cold", "export"],
        };
        assert_pch_round(&bench, &mut start, expected);
    }
    for expected in [&["cold"][..], &["build", "load"], &["load"]] {
        assert!(matches!(
            run(&engine, &draft("import Std\ntheorem t : True := trivial\n")),
            EdgeResult::DraftPassed(_)
        ));
        assert_pch_round(&bench, &mut start, expected);
    }
}
