/// Settle as rejected with a lane receipt and return the recorded completion time.
fn reject(config: &ServerConfig, store: &Store, lane: &str, job: &ClaimedJob, detail: &str) -> u64 {
    let report = WorkerReport::Failed {
        detail: detail.into(),
        confirmations: 1,
    };
    submit(store, job, report);
    let lane = config.lanes.iter().find(|l| l.id == lane).unwrap();
    let mut lease = job.lease.execution_lease();
    if let Some(canonical) = &lane.canonical_worker_id {
        lease.worker_id = canonical.clone();
    }
    let receipt = Receipt::from_request_and_lease(
        &job.job.request,
        &lease,
        Outcome::Failed,
        Some(FailureClass::ProofRejected),
        true,
        Some(detail.into()),
    );
    let signed = lane_signer(&config.state_dir, lane)
        .unwrap()
        .issue(&receipt)
        .unwrap();
    let settled_at = now_ms();
    store
        .complete(
            &job.lease.lease_ref(),
            &job.lease.worker_id,
            Verdict::Signed(signed),
            settled_at,
        )
        .unwrap();
    settled_at
}

#[tokio::test]
async fn verdicts_survive_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let config = config(&vars(dir.path()));
    let running = Running::start(config.clone()).await;
    let detail = "error: unsolved goals";
    for id in ["req-done", "req-waiting"] {
        assert_eq!(running.host("L1").enqueue(&payload(id)).await.0, 200);
    }
    register(running.store(), "edge-1");
    let job = run_job(running.store(), "L1", "lean4:l1", "edge-1");
    assert_eq!(job.job.request.request_id, "req-done");
    let (_, leased) = running.host("L1").status("req-done").await;
    assert_eq!(
        (&leased["state"], &leased["signed"]),
        (&json!("leased"), &Value::Null)
    );
    reject(&config, running.store(), "L1", &job, detail);
    let before = running.host("L1").status("req-done").await;
    running.stop().await;

    let running = Running::start(config).await;
    let host = running.host("L1");
    let after = host.status("req-done").await;
    assert_eq!(after, before);
    let (status, view) = after;
    assert_eq!((status, &view["state"]), (200, &json!("completed")));
    assert!(mac_is_valid(RECEIPT, &view["signed"]));
    assert!(!mac_is_valid(AX_RECEIPT, &view["signed"]));
    assert_eq!(view["signed"]["kid"], "k1");
    let receipt: Value = serde_json::from_str(view["signed"]["payload"].as_str().unwrap()).unwrap();
    assert_eq!(receipt.as_object().unwrap().len(), 19);
    assert_eq!(receipt["attempt"], view["attempts"]);
    assert_eq!(receipt["worker_id"], "edge-1");
    assert_eq!(receipt["detail"], detail);

    assert_eq!(host.status("req-waiting").await.1["state"], "queued");
    assert_eq!(
        host.enqueue(&payload("req-done")).await.1["status"],
        "replayed"
    );
    let mut changed = payload("req-done");
    changed["request"]["work_version"] = json!(9);
    assert_eq!(host.enqueue(&changed).await.0, 409);
    running.stop().await;
}

#[tokio::test]
async fn settled_jobs_are_forgotten_only_after_the_retention_period() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = config(&vars(dir.path()));
    let running = Running::start(config.clone()).await;
    for id in ["req-done", "req-waiting"] {
        assert_eq!(running.host("L1").enqueue(&payload(id)).await.0, 200);
    }
    register(running.store(), "edge-1");
    let job = run_job(running.store(), "L1", "lean4:l1", "edge-1");
    let settled_at = reject(&config, running.store(), "L1", &job, "no");
    let receipts = || {
        std::fs::read_dir(dir.path().join("lanes/L1/signed_receipts"))
            .unwrap()
            .count()
    };
    let kept = receipts();
    assert_eq!(kept, 1);
    running.stop().await;

    // By default a restart removes nothing.
    let running = Running::start(config.clone()).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(running.host("L1").status("req-done").await.0, 200);
    assert_eq!(receipts(), kept);
    running.stop().await;

    // The startup sweep compares wall timestamps strictly. After a clock
    // step backwards the monotonic sleep above need not make the job old
    // enough. Establish that precondition before the single pruning restart.
    tokio::time::timeout(Duration::from_secs(10), async {
        while now_ms() <= settled_at {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("wall clock did not pass the job completion time");
    config.retention = Some(Duration::ZERO);
    let running = Running::start(config).await;
    let started = Instant::now();
    while running.host("L1").status("req-done").await.0 != 404 || receipts() == kept {
        assert!(started.elapsed() < Duration::from_secs(10), "not pruned");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    // A job without a verdict never expires.
    assert_eq!(running.host("L1").status("req-waiting").await.0, 200);
    running.stop().await;
}

#[tokio::test]
async fn lanes_do_not_share_tokens_scopes_or_jobs() {
    let dir = tempfile::tempdir().unwrap();
    let config = config(&vars(dir.path()));
    let running = Running::start(config.clone()).await;
    let (l1, axioms) = (running.host("L1"), running.host("AXIOMS"));

    // Tokens.
    let crossed = Host::new(running.address("AXIOMS"), SUBMIT);
    assert_eq!(crossed.enqueue(&axioms_payload("req-1")).await.0, 401);
    assert_eq!(crossed.get("/v1/stats").await.0, 401);
    // Scopes: capability, then environment.
    let scope = (422, error("scope_mismatch"));
    assert_eq!(l1.enqueue(&axioms_payload("req-1")).await, scope);
    assert_eq!(axioms.enqueue(&payload("req-1")).await, scope);
    let source = "theorem Demo.ok : True := trivial\n";
    let other_env = payload_for("req-1", "lean4:l1", "env-ax", source);
    assert_eq!(l1.enqueue(&other_env).await, scope);
    // Drafts belong to the L1 pool only.
    let draft = payload_for("req-draft", "lean4:l1-draft", "env-ax", source);
    assert_eq!(axioms.enqueue(&draft).await, scope);

    // The same id names different jobs in different lanes.
    assert_eq!(l1.enqueue(&payload("req-1")).await.0, 200);
    assert_eq!(axioms.status("req-1").await.0, 404);
    assert_eq!(
        axioms.enqueue(&axioms_payload("req-1")).await.1["status"],
        "enqueued"
    );
    assert_eq!(
        l1.status("req-1").await.1["request"]["capability"],
        "lean4:l1"
    );

    // Receipts of a specialized lane carry its key and its canonical worker.
    register(running.store(), "edge-1");
    let job = run_job(running.store(), "AXIOMS", "lean4:axioms", "edge-1");
    reject(&config, running.store(), "AXIOMS", &job, "forbidden axiom");
    let (_, view) = axioms.status("req-1").await;
    assert!(mac_is_valid(AX_RECEIPT, &view["signed"]));
    assert!(view["signed"].get("kid").is_none());
    let receipt: Value = serde_json::from_str(view["signed"]["payload"].as_str().unwrap()).unwrap();
    assert_eq!(receipt["worker_id"], "axioms-worker");
    assert_eq!(l1.status("req-1").await.1["state"], "queued");
    running.stop().await;
}

#[tokio::test]
async fn drafts_are_never_signed() {
    let dir = tempfile::tempdir().unwrap();
    let running = Running::start(config(&vars(dir.path()))).await;
    let host = running.host("L1");
    let source = "theorem Demo.ok : True := sorry\n";
    let mut draft = payload_for("req-draft", "lean4:l1-draft", "env-v1", source);
    draft["allow_sorry"] = json!(true);
    assert_eq!(host.enqueue(&draft).await.0, 200);

    register(running.store(), "edge-1");
    let job = run_job(running.store(), "L1", "lean4:l1-draft", "edge-1");
    let report = WorkerReport::DraftPassed {
        detail: Some("uses sorry".into()),
    };
    submit(running.store(), &job, report);
    let (status, view) = host.status("req-draft").await;
    assert_eq!((status, &view["state"]), (200, &json!("completed")));
    assert!(view.as_object().unwrap().contains_key("signed") && view["signed"].is_null());
    assert_eq!(
        view["draft_result"],
        json!({
            "outcome": "passed", "failure_class": null,
            "detail": "uses sorry", "worker_id": "edge-1",
        })
    );
    running.stop().await;
}

#[tokio::test]
async fn glue_checks_run_first() {
    let dir = tempfile::tempdir().unwrap();
    let running = Running::start(config(&vars(dir.path()))).await;
    let host = running.host("L1");
    assert_eq!(host.enqueue(&payload("req-leaf")).await.0, 200);
    let mut glue = payload("req-glue");
    glue["request"]["bench_id"] = json!("lean4-glue");
    assert_eq!(host.enqueue(&glue).await.0, 200);
    register(running.store(), "edge-1");
    let job = run_job(running.store(), "L1", "lean4:l1", "edge-1");
    assert_eq!(job.job.request.request_id, "req-glue");
    assert!(!job.job.schedule.escalation_allowed);
    assert_eq!(job.job.schedule.run_budget_ms, Some(18_000));
    register(running.store(), "edge-2");
    let job = run_job(running.store(), "L1", "lean4:l1", "edge-2");
    assert_eq!(job.job.request.request_id, "req-leaf");
    assert!(job.job.schedule.escalation_allowed);
    assert_eq!(job.job.schedule.run_budget_ms, Some(1_500_000));
    running.stop().await;
}
