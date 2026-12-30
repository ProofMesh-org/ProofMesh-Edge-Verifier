#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs pmev-worker, a sandbox, PMEV_TEST_LEAN (a private copy of Lean 4.36.0), \
            PMEV_KPROOF_EXPORT, PMEV_SIEVE and PMEV_REPLAY"]
async fn real_worker_real_lean_real_server() {
    run_full_chain(true).await;
}

/// D46 (Route A): full real server + real worker + real Lean 4.36.0 + real `kproof-export` +
/// real official `kproof-replay` WITHOUT `PMEV_SIEVE`.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs pmev-worker, a sandbox, PMEV_TEST_LEAN (a private copy of Lean 4.36.0), \
            PMEV_KPROOF_EXPORT and PMEV_REPLAY (no PMEV_SIEVE)"]
async fn real_worker_real_lean_real_server_official_only() {
    run_full_chain(false).await;
}

/// Optional black-box integration. Only the test Host speaks the L1 protocol.
/// pg_virtualenv supplies a fresh local cluster. No deployed database or accounts.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires official-only full_chain tools, PG 16, PMEV_TEST_PM_HOST and PMEV_TEST_ORCHESTRATOR"]
async fn pm_host_native_relay() {
    let checkout = setting("PMEV_TEST_ORCHESTRATOR").canonicalize().unwrap();
    let binary = setting("PMEV_TEST_PM_HOST").canonicalize().unwrap();
    let rig = real_chain(false).await;
    let _first = start_worker(rig.home.path(), &rig.config);
    let other_home = tempfile::tempdir().unwrap();
    let config = other_home.path().join("worker.json");
    fs::copy(&rig.config, &config).unwrap();
    let _other = start_member(other_home.path(), &config, OTHER_TOKEN);
    let status = Command::new("pg_virtualenv")
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap())
        .env("HOME", rig.home.path())
        .env("LANG", "C.UTF-8")
        .env(
            "PM_VERIFY_URL",
            format!("http://{}", rig.server.address("L1")),
        )
        .env("PM_VERIFY_QUARANTINE_TOKEN", CALLBACK)
        .env("PM_VERIFY_SUBMIT_TOKEN", SUBMIT)
        .env("PM_VERIFY_RECEIPT_KEY", RECEIPT)
        .env("PM_VERIFY_ENVIRONMENT", "env-v1")
        .env("PM_VERIFY_WORKER_ID", "*")
        .env("PM_VERIFY_CAPABILITY", "lean4:l1")
        .current_dir(checkout)
        .args([
            "-t",
            "-v",
            "16",
            "python3",
            "-B",
            "-u",
            "tests/integration/native_relay.py",
        ])
        .arg(binary)
        .arg(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../deploy/pilot/consecutive/Consecutive.lean"),
        )
        .status()
        .unwrap();
    assert!(status.success(), "native relay failed");
}

async fn run_full_chain(with_sieve: bool) {
    let RealChain {
        server,
        host,
        dir,
        _central,
        home,
        config,
        ..
    } = real_chain(with_sieve).await;
    let two = "theorem Demo.ok : Chain.two + Chain.two = 4";
    let five = "theorem Demo.bad : Chain.two + Chain.two = 5";
    let base = ["Chain.Base"];
    let good_draft = job("good-draft", DRAFT, two, "rfl", &base);
    let bad_draft = job("bad-draft", DRAFT, five, "rfl", &base);
    let hollow_draft = job("hollow-draft", DRAFT, five, "sorry", &base);
    let good = job("good", FORMAL, two, "rfl", &base);
    let bad = job("bad", FORMAL, five, "rfl", &base);
    for job in [&good_draft, &bad_draft, &hollow_draft, &good, &bad] {
        assert_eq!(host.enqueue(job).await.0, 200);
    }

    let worker = start_worker(home.path(), &config);
    let both = [&server, &worker];
    let draft_worker = edge_worker_id(WORKER_TOKEN);
    for (job, expected, executor) in [
        (&good_draft, "passed", draft_worker.as_str()),
        (&bad_draft, "failed", draft_worker.as_str()),
        // The 0.2.0 enqueue guard rejects sorry before a lease can be sent.
        (&hollow_draft, "failed", "center-guard"),
    ] {
        let status = until(240, "no verdict on a draft", both, async || {
            let status = judged(&host, job).await;
            (!matches!(status, TrustedJobStatus::Pending { .. })).then_some(status)
        })
        .await;
        let TrustedJobStatus::DraftCompleted {
            outcome, worker_id, ..
        } = &status
        else {
            panic!("{status:?}");
        };
        assert_eq!(outcome, expected, "{status:?}\n{}", worker.log());
        assert_eq!(worker_id.as_deref(), Some(executor), "{status:?}");
    }

    // The certificate of the worker, seen on its way through the center.
    let attachments = dir.path().join("edge").join("attachments");
    let certificate = until(180, "no certificate", both, async || {
        find_certificate(&attachments)
    })
    .await;
    let status = until(400, "no verdict on a good proof", both, async || {
        assert!(!says_passed(&judged(&host, &bad).await));
        let status = judged(&host, &good).await;
        (!matches!(status, TrustedJobStatus::Pending { .. })).then_some(status)
    })
    .await;
    assert!(
        matches!(&status, TrustedJobStatus::Completed { outcome, .. } if outcome == "passed"),
        "{status:?}\n{}",
        server.log()
    );

    // A second member presents that valid certificate as proof of the false statement.
    Node::new(&server, OTHER_TOKEN).deliver(&certificate).await;
    let admin = Host::new(server.address("admin"), ADMIN);
    until(120, "the center did not refuse it", both, async || {
        let (status, metrics) = admin.get("/metrics").await;
        assert_eq!(status, 200);
        metrics
            .contains("pmev_central_reviews_total{result=\"invalid\"} 1\n")
            .then_some(())
    })
    .await;
    let status = judged(&host, &bad).await;
    assert!(
        matches!(status, TrustedJobStatus::Pending { .. }),
        "{status:?}\n{}",
        server.log()
    );
    println!("server:\n{}\nworker:\n{}", server.log(), worker.log());
    assert!(!server.log().contains(WORKER_TOKEN) && !worker.log().contains(WORKER_TOKEN));
}
