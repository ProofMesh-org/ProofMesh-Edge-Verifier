fn parse_header_imports(source: &str) -> Vec<&str> {
    let mut imports = Vec::new();
    for line in source.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("import ") {
            if let Some(module) = rest.split_whitespace().next() {
                imports.push(module);
            }
        } else if !trimmed.is_empty() && !trimmed.starts_with("--") {
            break;
        }
    }
    imports
}

/// Real cross-process full-Mathlib end-to-end test in D46 official-only mode (no `PMEV_SIEVE`):
/// - `pmev-worker` downloads signed Mathlib packs over HTTP, compiles real `p11.lean`
///   (`companionMat_apply_ite`) inside the Linux sandbox, exports `.kproof` via `kproof-export`,
///   and uploads it to `pmev-server`.
/// - `pmev-server` verifies via `guard_v2` + sandbox `CenterCompiler` + `statement_lock` +
///   official Lean 4.36.0 `kproof-replay` (preloaded with `Mathlib`) and signs a `Passed`
///   receipt validated by unmodified upstream `pm_host_judge::verify_signed_status`.
/// - Negative check on the same live Mathlib server: replaying the valid `p11` `.kproof`
///   against a mutated false Mathlib statement is rejected (`invalid` metric increments,
///   never signed `Passed`).
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs pmev-worker, a sandbox, PMEV_TEST_LEAN, PMEV_MATHLIB_PATH, PMEV_KPROOF_EXPORT and PMEV_REPLAY (about 12 GiB RAM)"]
async fn real_worker_real_lean_real_server_mathlib_official_only() {
    run_mathlib(false).await;
}

/// Same p11 pass and misbound replay, with private signed downloads and proof PUT.
/// Set PMEV_PRELOAD to the comma-separated p11 imports for a smaller preload.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs Linux user scopes, pmev-worker, PMEV_TEST_LEAN, PMEV_MATHLIB_PATH, PMEV_KPROOF_EXPORT and PMEV_REPLAY"]
async fn real_worker_real_lean_real_server_mathlib_r2_official_only() {
    run_mathlib(true).await;
}

async fn run_mathlib(private: bool) {
    let e2e_start = Instant::now();
    let mathlib_dirs: Vec<PathBuf> = std::env::split_paths(&setting("PMEV_MATHLIB_PATH")).collect();
    assert!(
        !mathlib_dirs.is_empty(),
        "PMEV_MATHLIB_PATH must contain at least one directory"
    );
    let preload: Vec<String> = std::env::var("PMEV_PRELOAD")
        .unwrap_or_else(|_| "Mathlib".into())
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    assert!(!preload.is_empty(), "PMEV_PRELOAD must not be empty");

    let cases_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../pmev-arbiter/src/final_review/tests/mathlib_cases");
    let p11_source = fs::read_to_string(cases_dir.join("p11.lean")).unwrap();
    let p11_signature = fs::read_to_string(cases_dir.join("p11.signature")).unwrap();
    let root_imports = parse_header_imports(&p11_source);
    assert!(
        !root_imports.is_empty(),
        "failed to parse imports from p11.lean"
    );

    // 1. Build signed Mathlib transitive-closure packs for the worker and serve them over HTTP.
    let pack_start = Instant::now();
    let published = publish_mathlib_closure(&mathlib_dirs, &root_imports, private).await;
    let pack_elapsed = pack_start.elapsed();
    println!(
        "[mathlib-e2e] worker closure: {} modules in {} signed packs ({:.1} MiB raw -> {:.1} MiB .lcas) in {:.1?}",
        published.module_count,
        published.packs.len(),
        published.raw_bytes as f64 / MIB_U64 as f64,
        published.packed_bytes as f64 / MIB_U64 as f64,
        pack_elapsed,
    );

    // 2. Build D46 official-only central.json referencing Lean + Mathlib directly (no copy).
    let dir = tempfile::tempdir().unwrap();
    let origin = identity_host().await;
    let central_dir = tempfile::tempdir().unwrap();
    let sign_start = Instant::now();
    let review = install_mathlib_official_only(
        central_dir.path(),
        "env-v1",
        TOOLCHAIN,
        &mathlib_dirs,
        &preload,
        &published.key,
    );
    let sign_elapsed = sign_start.elapsed();
    println!(
        "[mathlib-e2e] signed central manifests for {} Mathlib dirs + Lean stdlib (preload={preload:?}) in {:.1?}",
        mathlib_dirs.len(),
        sign_elapsed,
    );

    let trust = dir.path().join("trust.json");
    fs::write(&trust, published.root.to_string()).unwrap();
    let mut vars = edge_vars_packs(dir.path(), &origin, &published.packs);
    vars.insert(
        "PM_VERIFY_EDGE_PACK_TRUST_ROOT".into(),
        trust.to_str().unwrap().into(),
    );
    vars.insert(
        "PM_VERIFY_CENTRAL_REVIEW".into(),
        review.to_str().unwrap().into(),
    );

    // 3. Start REAL pmev-server (D46 official-only mode, inside delegated cgroup scope).
    let server_start = Instant::now();
    let server = if let Some(origin) = &published.private {
        let ids = published
            .packs
            .iter()
            .map(|p| p.pack_id.as_str())
            .collect::<Vec<_>>();
        origin.start_server(dir.path(), vars, &ids)
    } else {
        let mut server_cmd = sandboxing(&common::real_server_binary());
        server_cmd.envs(&vars);
        Process::spawn(server_cmd)
    };
    let monitor = ProcessTreeMonitor::start(server.child.id());

    let host = Host::new(server.address("L1"), SUBMIT);
    let edge_addr = server.address("edge");
    let admin = Host::new(server.address("admin"), ADMIN);

    // Wait for central review (LeanInstall::verify + BaseInventory::verify + kproof-replay
    // full Mathlib preload + 7 counterexample self-tests) to become ready.
    let ready_deadline = Instant::now() + Duration::from_secs(360);
    loop {
        let log = checked_log(&server);
        if log.contains("no central review;") {
            panic!("central review failed to initialize:\n{log}");
        }
        if log.contains("central review is ready") {
            break;
        }
        assert!(
            Instant::now() < ready_deadline,
            "central review did not become ready within 360s:\n{log}"
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    let central_ready_elapsed = server_start.elapsed();
    assert!(
        server
            .log()
            .contains("official-only mode without secondary kernel (D46)"),
        "expected D46 official-only startup notice in server log:\n{}",
        checked_log(&server)
    );
    println!(
        "[mathlib-e2e] pmev-server central review ready (preload={preload:?}) in {:.1?}",
        central_ready_elapsed,
    );

    // 4. Enqueue real Mathlib p11 formal job and start real pmev-worker.
    let mut good = payload_for("mathlib-p11-good", FORMAL, "env-v1", &p11_source);
    good["signatures"] = json!([p11_signature]);
    good["allowed_imports"] = json!([]);
    assert_eq!(host.enqueue(&good).await.0, 200);

    let home = tempfile::tempdir().unwrap();
    let config = home.path().join("worker.json");
    let exporter = setting("PMEV_KPROOF_EXPORT");
    let worker_cfg = json!({
        "server_url": format!("http://{edge_addr}"),
        "toolchains": { TOOLCHAIN: setting("PMEV_TEST_LEAN") },
        "pack_trust_root": published.root,
        "disk_reserve_gb": 1,
        "yield": { "when_active": false, "pause_on_battery": false, "min_battery_percent": 0 },
        "kproof_export": {
            "program": exporter,
            "sha256": sha256(&exporter),
            "lean_version": "4.36.0",
        },
    });
    fs::write(&config, worker_cfg.to_string()).unwrap();

    let worker_start = Instant::now();
    let worker = if let Some(origin) = &published.private {
        origin.start_worker(&worker_binary(), home.path(), &config, WORKER_TOKEN)
    } else {
        start_worker(home.path(), &config)
    };
    monitor.set_worker_pid(worker.child.id());
    let both = [&server, &worker];

    // Wait for the worker's real .kproof to arrive at the server.
    let attachments = dir.path().join("edge").join("attachments");
    let certificate = until(
        360,
        "worker did not deliver p11 certificate",
        both,
        async || find_certificate(&attachments),
    )
    .await;
    let worker_prove_elapsed = worker_start.elapsed();
    println!(
        "[mathlib-e2e] pmev-worker downloaded signed packs, compiled p11.lean, exported & uploaded .kproof ({} bytes) in {:.1?}",
        certificate.len(),
        worker_prove_elapsed,
    );

    // Wait for pmev-server to finish central review (guard_v2 + sandbox CenterCompiler +
    // statement_lock + official kproof-replay) and sign Passed.
    let review_start = Instant::now();
    let status = until(360, "no central verdict on mathlib p11", both, async || {
        let status = judged(&host, &good).await;
        (!matches!(status, TrustedJobStatus::Pending { .. })).then_some(status)
    })
    .await;
    let central_review_elapsed = review_start.elapsed();
    assert!(
        matches!(&status, TrustedJobStatus::Completed { outcome, verified: true, .. } if outcome == "passed"),
        "expected verified Passed on mathlib p11\nserver:\n{}\nworker:\n{}",
        checked_log(&server),
        checked_log(&worker),
    );
    println!(
        "[mathlib-e2e] pmev-server signed Passed (verified by pm_host_judge) in {:.1?}",
        central_review_elapsed,
    );

    if let Some(origin) = &published.private {
        // The replay below uses a separate protocol client and a second claim.
        // Account for only the real worker's positive job here.
        let counts = origin
            .expect_transfers(&admin, 1, published.packs.len())
            .await;
        println!("[mathlib-e2e] private p11 transfer {counts:?}");
    }
    let worker_log = checked_log(&worker);
    drop(worker);

    // 5. Negative case on the same live Mathlib server: mutate companionMat_apply_ite to a
    // well-typed false theorem and replay the valid p11 .kproof against it.
    let mutated_source = p11_source.replace(
        "if i.1 = j.1 + 1 then 1 else if",
        "if i.1 = j.1 + 1 then 2 else if",
    );
    let mutated_sig = p11_signature.replace(
        "if i.1 = j.1 + 1 then 1 else if",
        "if i.1 = j.1 + 1 then 2 else if",
    );
    assert_ne!(
        mutated_source, p11_source,
        "p11.lean mutation must take effect"
    );
    assert_ne!(
        mutated_sig, p11_signature,
        "p11.signature mutation must take effect"
    );
    let mut tampered = payload_for("mathlib-p11-tampered", FORMAL, "env-v1", &mutated_source);
    tampered["signatures"] = json!([mutated_sig]);
    tampered["allowed_imports"] = json!([]);
    assert_eq!(host.enqueue(&tampered).await.0, 200);

    let negative_start = Instant::now();
    Node::new(&server, OTHER_TOKEN).deliver(&certificate).await;
    let reject_deadline = Instant::now() + Duration::from_secs(180);
    loop {
        let (code, metrics) = admin.get("/metrics").await;
        assert_eq!(code, 200);
        check_redacted(&metrics);
        if metrics.contains("pmev_central_reviews_total{result=\"invalid\"} 1\n") {
            assert!(
                metrics.contains("pmev_central_reviews_total{result=\"passed\"} 1\n"),
                "passed metric must remain 1:\n{metrics}"
            );
            break;
        }
        assert!(
            Instant::now() < reject_deadline,
            "server did not reject tampered Mathlib proof:\n{}",
            checked_log(&server)
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let negative_elapsed = negative_start.elapsed();
    if let Some(origin) = &published.private {
        assert_eq!(origin.counts().rejected, 0);
    }
    let tampered_status = judged(&host, &tampered).await;
    assert!(
        matches!(tampered_status, TrustedJobStatus::Pending { .. }),
        "tampered Mathlib job must never be signed Passed:\n{}",
        checked_log(&server)
    );
    println!(
        "[mathlib-e2e] tampered Mathlib statement rejected (invalid=1, passed=1, never signed Passed) in {:.1?}",
        negative_elapsed,
    );

    let mem = monitor.finish();
    let total_elapsed = e2e_start.elapsed();
    println!(
        "[mathlib-e2e] SUMMARY:\n  \
         preload={preload:?}\n  \
         closure_pack={pack_elapsed:.1?} central_sign={sign_elapsed:.1?}\n  \
         server_ready={central_ready_elapsed:.1?} worker_prove={worker_prove_elapsed:.1?} \
         central_review={central_review_elapsed:.1?} negative_reject={negative_elapsed:.1?} \
         total={total_elapsed:.1?}\n  \
         peak_server_tree_rss={:.1} MiB peak_worker_tree_rss={:.1} MiB peak_combined_rss={:.1} MiB\n  \
         server_proc_hwm_mib={:?}\n  \
         worker_proc_hwm_mib={:?}",
        mem.peak_server_tree_kib as f64 / 1024.0,
        mem.peak_worker_tree_kib as f64 / 1024.0,
        mem.peak_combined_tree_kib as f64 / 1024.0,
        mem.server_by_name_hwm_kib
            .iter()
            .map(|(k, v)| (k.as_str(), *v / 1024))
            .collect::<BTreeMap<_, _>>(),
        mem.worker_by_name_hwm_kib
            .iter()
            .map(|(k, v)| (k.as_str(), *v / 1024))
            .collect::<BTreeMap<_, _>>(),
    );

    let server_log = checked_log(&server);
    assert!(
        !server_log.contains(WORKER_TOKEN)
            && !worker_log.contains(WORKER_TOKEN)
            && !server_log.contains(OTHER_TOKEN)
            && !worker_log.contains(OTHER_TOKEN),
        "secret token leaked into logs"
    );
}
