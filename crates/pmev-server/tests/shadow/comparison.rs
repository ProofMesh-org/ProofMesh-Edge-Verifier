#[tokio::test]
async fn a_changed_verdict_is_kept_across_restarts() {
    let dir = tempfile::tempdir().unwrap();
    let (old, new) = (Fake::old().await, Fake::new().await);
    old.decide(REJECTED);
    let shadow = Shadow::between(dir.path(), &old, &new).await;
    let view = shadow.job("req-1").await;
    assert!(view["signed"]["payload"]
        .as_str()
        .unwrap()
        .contains("proof_rejected"));
    report(dir.path(), |r| r.compared() == 1).await;
    shadow.stop().await;

    let shadow = Shadow::between(dir.path(), &old, &new).await;
    // Reading the verdict again does not wash the divergence away.
    new.decide(REJECTED);
    shadow.job("req-1").await;
    shadow.stop().await;
    let report = Report::read(dir.path()).unwrap();
    assert_eq!(report.gate(1), Gate::Diverged);
    let found = &report.divergences[0];
    assert_eq!(
        (found.request_id.as_str(), found.kind.as_str()),
        ("req-1", "candidate_accepts")
    );
    assert_eq!(
        (found.primary.as_str(), found.candidate.as_str()),
        ("rejected", "passed")
    );
}

#[tokio::test]
async fn machine_faults_of_the_previous_verifier_are_expected() {
    let dir = tempfile::tempdir().unwrap();
    let (old, new) = (Fake::old().await, Fake::new().await);
    old.decide(TIMEOUT);
    let shadow = Shadow::between(dir.path(), &old, &new).await;
    shadow.job("req-1").await;
    let report = report(dir.path(), |r| r.compared() == 1).await;
    assert_eq!(
        kinds(&report, "job"),
        [("expected".into(), "primary_undecided".into(), 1)]
    );
    assert_eq!(report.gate(1), Gate::Passed);
}

#[tokio::test]
async fn receipts_the_host_would_refuse_are_divergences() {
    for (fault, kind) in [
        (Fault::Forged, "candidate_receipt_signature"),
        (Fault::LostJobs, "candidate_lost_job"),
        (Fault::OtherWorker, "candidate_receipt_worker"),
        (Fault::OtherRequest, "candidate_request_binding"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let (old, new) = (Fake::old().await, Fake::new().await);
        new.fail(fault);
        let mut vars = shadow_vars(dir.path(), old.address, new.address);
        vars.insert("PM_SHADOW_L1_WORKER_ID".into(), "trusted".into());
        let shadow = Shadow::start(shadow_config(&vars)).await;
        shadow.job("req-1").await;
        let report = report(dir.path(), |r| r.compared() == 1).await;
        assert_eq!(
            kinds(&report, "job"),
            [("divergence".into(), kind.into(), 1)]
        );
        assert_eq!(report.gate(1), Gate::Diverged);
    }
}

/// Our own server as the new verifier.
#[tokio::test]
async fn the_new_server_agrees_with_a_scripted_previous_one() {
    let (dir, state) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let old = Fake::old().await;
    old.decide(REJECTED);
    let server_config = config(&vars(state.path()));
    let running = Running::start(server_config.clone()).await;
    let new = running.address("L1");
    let shadow = Shadow::start(shadow_config(&shadow_vars(dir.path(), old.address, new))).await;
    shadow.job("req-1").await;
    report(dir.path(), |r| r.count("submission", Class::Match) == 1).await;

    let store = running.store();
    register(store, "edge-1");
    let job = run_job(store, "L1", "lean4:l1", "edge-1");
    let failed = WorkerReport::Failed {
        detail: "type mismatch".into(),
        confirmations: 1,
    };
    submit(store, &job, failed);
    let lane = &server_config.lanes[0];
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
        Some("type mismatch".into()),
    );
    let signer = lane_signer(&server_config.state_dir, lane).unwrap();
    let verdict = Verdict::Signed(signer.issue(&receipt).unwrap());
    let lease = job.lease.lease_ref();
    store
        .complete(&lease, &job.lease.worker_id, verdict, now_ms())
        .unwrap();

    let report = report(dir.path(), |r| r.compared() == 1).await;
    assert_eq!(
        kinds(&report, "job"),
        [("match".into(), "verdict".into(), 1)]
    );
    assert_eq!(report.gate(1), Gate::Passed);
    shadow.stop().await;
    running.stop().await;
}
