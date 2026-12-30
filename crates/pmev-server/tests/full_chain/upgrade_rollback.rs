/// An upgrade must retain an earlier member's vote. A rollback must see the
/// winning receipt and any jobs admitted by the candidate, even after a kill.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "set PMEV_PREVIOUS_SERVER and optionally PMEV_TEST_SERVER to published binaries"]
async fn upgrade_and_rollback_preserve_votes_receipts_and_queued_work() {
    let old = setting("PMEV_PREVIOUS_SERVER");
    let next = common::real_server_binary();
    assert_ne!(sha256(&old), sha256(&next), "need two distinct releases");
    let dir = tempfile::tempdir().unwrap();
    let vars = edge_vars(dir.path(), &identity_host().await, &unused_pack());
    let boot = |program: &Path| {
        let mut cmd = Command::new(program);
        cmd.envs(&vars);
        let server = Process::spawn(cmd);
        server.address("edge");
        let host = Host::new(server.address("L1"), SUBMIT);
        (server, host)
    };
    let wrong = wrong_job();
    let (server, host) = boot(&old);
    assert_eq!(host.enqueue(&wrong).await.1["status"], "enqueued");
    Node::new(&server, WORKER_TOKEN).claim_failure().await;
    assert!(matches!(
        judged(&host, &wrong).await,
        TrustedJobStatus::Pending { .. }
    ));
    drop(server);

    let (server, host) = boot(&next);
    assert_eq!(host.enqueue(&wrong).await.1["status"], "replayed");
    Node::new(&server, OTHER_TOKEN).claim_failure().await;
    let end = Instant::now() + Duration::from_secs(10);
    loop {
        match judged(&host, &wrong).await {
            TrustedJobStatus::Pending { .. } => {
                assert!(Instant::now() < end, "{}", server.log());
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            TrustedJobStatus::Completed { outcome, .. } if outcome == "failed" => break,
            other => panic!("unexpected verdict {other:?}"),
        }
    }
    let receipt = host.status("wrong").await;
    assert_eq!(receipt.0, 200);
    assert!(mac_is_valid(RECEIPT, &receipt.1["signed"]));
    let queued = job(
        "later",
        FORMAL,
        "theorem Demo.later : True",
        "by trivial",
        &[],
    );
    assert_eq!(host.enqueue(&queued).await.1["status"], "enqueued");
    let switch = Instant::now();
    drop(server);

    for binary in [&old, &next] {
        let (_server, host) = boot(binary);
        let ready = switch.elapsed();
        assert_eq!(host.status("wrong").await, receipt);
        assert!(matches!(
            judged(&host, &wrong).await,
            TrustedJobStatus::Completed { .. }
        ));
        if binary == &old {
            println!(
                "[rollback] ready_ms={} verified_ms={}",
                ready.as_millis(),
                switch.elapsed().as_millis()
            );
        }
        assert_eq!(host.enqueue(&queued).await.1["status"], "replayed");
        assert!(matches!(
            judged(&host, &queued).await,
            TrustedJobStatus::Pending { .. }
        ));
    }
}

/// R05 uses a synthetic silent client, never a signal against a service. The
/// successor and center perform a real formal review on an isolated loopback.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PMEV_PREVIOUS_SERVER, real worker, Lean, exporter, replay and 120s real lease expiry"]
async fn real_expiry_late_post_and_rollback_on_a_fresh_snapshot() {
    let previous = setting("PMEV_PREVIOUS_SERVER");
    assert_ne!(sha256(&previous), sha256(&common::real_server_binary()));
    let RealChain {
        server,
        host,
        dir,
        _central,
        home,
        config,
        ..
    } = real_chain(false).await;
    let good = job(
        "handover",
        FORMAL,
        "theorem Demo.ok : Chain.two + Chain.two = 4",
        "rfl",
        &["Chain.Base"],
    );
    assert_eq!(host.enqueue(&good).await.0, 200);
    let first = Node::new(&server, OTHER_TOKEN);
    let lease = first.begin().await;
    let silent = Instant::now();
    tokio::time::sleep(Duration::from_secs(121)).await;
    let worker = start_worker(home.path(), &config);
    let verdict = until(
        240,
        "successor did not finish",
        [&server, &worker],
        async || {
            let status = judged(&host, &good).await;
            (!matches!(status, TrustedJobStatus::Pending { .. })).then_some(status)
        },
    )
    .await;
    assert!(says_passed(&verdict));
    let elapsed = silent.elapsed();
    drop(worker);
    let before = host.status("handover").await;
    assert_eq!(before.0, 200);
    let check = |view: &Value| {
        assert!(mac_is_valid(RECEIPT, &view["signed"]));
        let payload: Value =
            serde_json::from_str(view["signed"]["payload"].as_str().unwrap()).unwrap();
        assert_eq!(payload.as_object().unwrap().len(), 19);
        assert_eq!(payload["worker_id"], edge_worker_id(WORKER_TOKEN));
        assert_eq!(payload["attempt"], view["attempts"]);
        assert_eq!(payload["content_sha256"], good["request"]["content_sha256"]);
        assert_eq!(payload["outcome"], "passed");
    };
    check(&before.1);
    let (code, reply) = first
        .try_submit(
            lease,
            EdgeResult::Failed(FailedReport {
                diagnostics: "late".into(),
            }),
            None,
        )
        .await;
    assert_eq!(code, 409);
    assert_eq!(
        serde_json::from_slice::<Value>(&reply).unwrap()["error"],
        "stale_lease"
    );
    assert_eq!(host.status("handover").await, before);

    // Quiescent test state. Build a consistent, independent SQLite image
    // without copying a live WAL or replacing files in the source directory.
    let snapshot = tempfile::tempdir().unwrap();
    let target = snapshot.path().join("store");
    fs::create_dir(&target).unwrap();
    let source = dir.path().join("store");
    let backup = Instant::now();
    {
        let db = rusqlite::Connection::open_with_flags(
            source.join(DATABASE),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        let (epoch, expired, winners):(i64,i64,i64)=db.query_row(
            "SELECT j.winner_epoch, SUM(l.lease_state='expired' AND l.reported_failure_class='timeout'), SUM(l.lease_id=j.winner_lease_id)
             FROM jobs j JOIN job_leases l USING(job_id) WHERE j.request_id='handover' GROUP BY j.job_id",[],
             |r| Ok((r.get(0)?, r.get(1)?,r.get(2)?))).unwrap();
        assert_eq!((epoch, expired, winners), (2, 1, 1));
        db.execute("VACUUM INTO ?1", [target.join(DATABASE).to_str().unwrap()])
            .unwrap();
    }
    let snapshot_time = backup.elapsed();
    {
        let db = rusqlite::Connection::open_with_flags(
            target.join(DATABASE),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        let result: String = db
            .query_row("PRAGMA integrity_check", [], |r| r.get(0))
            .unwrap();
        assert_eq!(result, "ok");
    }
    // Only the test store's sidecars accompany the copy. The old server
    // runs in status-only use, with no edge port or external callbacks.
    for entry in fs::read_dir(&source).unwrap() {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &target.join(entry.file_name()));
        }
    }
    let clock = Instant::now();
    drop(server);
    let mut cmd = Command::new(previous);
    cmd.env_clear().envs(common::vars(snapshot.path()));
    let old = Process::spawn(cmd);
    let restored = Host::new(old.address("L1"), SUBMIT);
    assert_eq!(restored.get("/healthz").await.0, 200);
    let ready = clock.elapsed();
    let after = restored.status("handover").await;
    assert_eq!(after, before);
    check(&after.1);
    assert!(says_passed(&judged(&restored, &good).await));
    println!(
        "[r05] lease_to_receipt_ms={} stale_status={code} sqlite_ms={} ready_ms={} verified_ms={}",
        elapsed.as_millis(),
        snapshot_time.as_millis(),
        ready.as_millis(),
        clock.elapsed().as_millis()
    );
}
