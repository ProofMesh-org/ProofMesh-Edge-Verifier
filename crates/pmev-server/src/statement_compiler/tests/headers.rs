use super::*;

#[test]
fn extract_import_header_accepts_only_clean_contiguous_headers() {
    // Clean eligible headers (exact source order preserved, CRLF normalized).
    assert_eq!(
        extract_import_header("import Std\ntheorem t : 1 = 1 := rfl\n").as_deref(),
        Some("import Std\n")
    );
    assert_eq!(
        extract_import_header("import Std\r\nset_option maxHeartbeats 1000\r\n").as_deref(),
        Some("import Std\n")
    );
    assert_eq!(
        extract_import_header(
            "import Std.Data.HashMap\nimport Std.Sat.AIG\nnamespace ProofMesh.Shared\n"
        )
        .as_deref(),
        Some("import Std.Data.HashMap\nimport Std.Sat.AIG\n")
    );
    // Exact order matters: reversed imports produce a distinct header block (never sorted!).
    assert_ne!(
        extract_import_header("import A\nimport B\ndef x := 1\n"),
        extract_import_header("import B\nimport A\ndef x := 1\n")
    );
    // Commented-out `import` inside body must NOT trigger false rejection.
    assert_eq!(
        extract_import_header(
            "import Std\n-- import Mathlib\n/- import Init -/\ndef s := \"import X\"\n"
        )
        .as_deref(),
        Some("import Std\n")
    );

    // Every case proven to trigger Lean `--incr-load` fallback (~1.8x slower / +100% RAM)
    // or truncated-prefix mismatch MUST return `None` for safe cold compilation.
    for bad in [
        "",
        "theorem no_imports : 1 = 1 := rfl\n",
        "\u{feff}import Std\n",
        "\nimport Std\n",
        " import Std\n",
        "import\tStd\n",
        "-- leading line comment\nimport Std\n",
        "/- leading block comment -/\nimport Std\n",
        "prelude\nimport Std\n",
        "module\nimport Std\n",
        "public import Std\n",
        "meta import Std\n",
        "import all Std\n",
        "import Std -- trailing comment\n",
        "import Std /- trailing block -/\n",
        "import Std\nimport Std\n",
        "import A\n\nimport B\ndef x := 1\n",
        "import A\n-- comment between imports\nimport B\ndef x := 1\n",
        "import A\n/- block between imports -/\nimport B\ndef x := 1\n",
        "import A\n/--/ unclosed docstring\n",
        "import A\n/- unclosed block\n",
    ] {
        assert_eq!(
            extract_import_header(bad),
            None,
            "expected None (safe cold compile) for header: {bad:?}"
        );
    }
}

#[test]
fn header_key_covers_install_env_options_and_import_order() {
    let mut bench = bench(|_| {});
    let install = Arc::clone(&bench.compiler.installs["env-a"]);
    let k1 = bench
        .compiler
        .header_key(&install, "env-a", "import A\nimport B\n");
    let k_rev = bench
        .compiler
        .header_key(&install, "env-a", "import B\nimport A\n");
    let k_env = bench
        .compiler
        .header_key(&install, "env-b", "import A\nimport B\n");
    assert_ne!(k1, k_rev);
    assert_ne!(k1, k_env);

    // Changing any compiler limit reflected in `lean_args()` changes `header_key`.
    bench.compiler.limits.threads += 1;
    let k_thr = bench
        .compiler
        .header_key(&install, "env-a", "import A\nimport B\n");
    assert_ne!(k1, k_thr);

    // Changing any verified toolchain/library file changes `install.identity` -> `header_key`.
    bench.toy.write("extra/Lib/A.olean", "changed-lib");
    let changed = bench.toy.install();
    assert_ne!(
        k_thr,
        bench
            .compiler
            .header_key(&changed, "env-a", "import A\nimport B\n")
    );
}

#[test]
fn header_snapshot_cache_single_flight_bounded_seen_and_deferred_unlink() {
    let dir = tempfile::tempdir().unwrap();
    let make_handle = |name: &str| {
        let snap = dir.path().join(format!("{name}.snap"));
        let deps = dir.path().join(format!("{name}.snap.deps"));
        fs::write(&snap, b"snap").unwrap();
        fs::write(&deps, b"deps").unwrap();
        Arc::new(HeaderSnapHandle {
            snap_path: snap,
            deps_path: deps,
        })
    };

    let mut cache = HeaderSnapshotCache::new(1);
    let k1 = [1u8; 32];
    let k2 = [2u8; 32];

    // 1. 2-hit admission + single-flight deduplication while build is in flight.
    assert!(matches!(cache.lookup_or_claim(k1), LookupAction::Skip));
    assert!(matches!(cache.lookup_or_claim(k1), LookupAction::Build));
    assert!(matches!(cache.lookup_or_claim(k1), LookupAction::Skip));
    let h1 = make_handle("h1");
    let h1_snap = h1.snap_path.clone();
    let h1_deps = h1.deps_path.clone();
    cache.finish_build(k1, Some(h1));

    // 2. Reader acquires Arc clone before LRU eviction: files MUST stay intact until reader drops!
    let reader_clone = match cache.lookup_or_claim(k1) {
        LookupAction::Hit(h) => h,
        _ => panic!("expected cache hit"),
    };
    assert!(matches!(cache.lookup_or_claim(k2), LookupAction::Skip));
    assert!(matches!(cache.lookup_or_claim(k2), LookupAction::Build));
    cache.finish_build(k2, Some(make_handle("h2")));
    assert!(
        h1_snap.is_file() && h1_deps.is_file(),
        "evicted snap unlinked while reader active!"
    );
    drop(reader_clone);
    assert!(
        !h1_snap.exists() && !h1_deps.exists(),
        "evicted snap not unlinked after last Arc drop"
    );

    // 3. `seen_hits` stays strictly bounded at `MAX_HEADER_SEEN_KEYS` even under unique header flood.
    for i in 0..(MAX_HEADER_SEEN_KEYS + 250) {
        let mut k = [0u8; 32];
        k[..8].copy_from_slice(&(i as u64 + 100).to_le_bytes());
        let _ = cache.lookup_or_claim(k);
    }
    assert!(cache.seen_hits.len() <= MAX_HEADER_SEEN_KEYS);
}

#[test]
fn header_snapshot_bakes_lean_options_validates_outputs_and_recovers_from_crash() {
    let bench = bench(|_| {});

    // Helper for Fake runner to write all requested outputs (`.olean`, `.snap`, `.snap.deps`).
    let write_all_outputs = |spec: &ExecSpec, _: &AtomicBool| {
        for out in &spec.outputs {
            fs::write(spec.scratch.join(out), b"payload").unwrap();
        }
        Ok(report(Termination::Exited(0), spec.outputs.clone()))
    };

    // 1st compile of `import Std`: 1st hit -> cold compile (no snapshot build).
    bench.compile("env-a", "import Std\ndef a := 1\n").unwrap();
    assert_eq!(bench.fake.count(), 2);

    // 2nd compile of `import Std`: 2nd hit -> builds `.snap` (MUST include exact LEAN_OPTIONS!),
    // then compiles with `--incr-load=<snap>` and exports.
    bench.fake.then(write_all_outputs); // header snapshot build
    bench.compile("env-a", "import Std\ndef b := 2\n").unwrap();
    assert_eq!(bench.fake.count(), 5);
    {
        let runs = bench.fake.runs.lock().unwrap();
        let snap_build = &runs[2].0;
        let incr_compile = &runs[3].0;
        for (spec, limits) in &runs[2..=3] {
            assert!(spec.args.starts_with(&runs[0].0.args));
            assert_eq!(spec.args.len(), runs[0].0.args.len() + 1);
            assert_eq!(limits.memory_bytes, 4096 * MIB);
            assert_eq!(limits.swap_bytes, 0);
        }
        assert_eq!(snap_build.stdin, b"import Std\n");
        for opt in LEAN_OPTIONS {
            assert!(
                snap_build.args.iter().any(|a| a == opt),
                "snapshot build MUST bake in {opt} to match --incr-load options"
            );
        }
        assert!(snap_build
            .args
            .iter()
            .any(|a| a == "--incr-header-save=header.snap"));
        assert!(incr_compile
            .args
            .iter()
            .any(|a| a.to_string_lossy().starts_with("--incr-load=")));
    }

    // 3rd compile: simulate corrupted `.snap` causing SIGSEGV (Signaled(11)) during `--incr-load`.
    // CenterCompiler MUST invalidate the snapshot and transparently retry once cold!
    bench
        .fake
        .then(|_, _| Ok(report(Termination::Signaled(11), Vec::new())));
    bench.compile("env-a", "import Std\ndef c := 3\n").unwrap();
    {
        let runs = bench.fake.runs.lock().unwrap();
        let failed_incr = &runs[5].0;
        let cold_retry = &runs[6].0;
        assert_eq!(cold_retry.args, runs[0].0.args);
        assert_eq!(runs[6].1.memory_bytes, 4096 * MIB);
        assert_eq!(runs[6].1.swap_bytes, 0);
        assert!(failed_incr
            .args
            .iter()
            .any(|a| a.to_string_lossy().starts_with("--incr-load=")));
        assert!(
            !cold_retry
                .args
                .iter()
                .any(|a| a.to_string_lossy().starts_with("--incr-load=")),
            "cold retry after --incr-load crash must omit --incr-load"
        );
    }

    // 4th: snapshot build that omits `HEADER_DEPS` from `report.outputs` MUST be refused safely.
    bench.compile("env-a", "import Init\ndef x := 1\n").unwrap();
    bench.fake.then(|spec, _| {
        fs::write(spec.scratch.join(HEADER_SNAP), b"snap").unwrap();
        Ok(report(
            Termination::Exited(0),
            vec![OLEAN.into(), HEADER_SNAP.into()],
        ))
    });
    bench.compile("env-a", "import Init\ndef y := 2\n").unwrap();
    assert!(bench
        .compiler
        .header_cache
        .lock()
        .unwrap()
        .entries
        .is_empty());
}
