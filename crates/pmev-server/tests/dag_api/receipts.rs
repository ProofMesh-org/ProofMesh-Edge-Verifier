/// Drives a DAG as the center will, with a restart after every step: Defs is sealed, A
/// rejected. The Host then reads one signed rejection of the whole.
#[tokio::test]
async fn a_rejected_module_ends_the_dag_with_one_receipt() {
    let dir = tempfile::tempdir().unwrap();
    let rig = rig(dir.path()).await;
    assert_eq!(
        rig.host.post("/v1/enqueue-dag", &body("dag-1")).await.0,
        200
    );
    let store = &rig.store;
    let step = |change: &dyn Fn(&Plan, &mut Progress)| {
        let record = store.dag(LANE, "dag-1").unwrap().unwrap();
        let plan = Plan::parse(&record.payload.source).unwrap();
        let mut progress = Progress::from_json(&plan, &record.progress).unwrap();
        change(&plan, &mut progress);
        let (revision, text) = (record.revision, progress.to_json());
        let saved = store.save_dag(LANE, "dag-1", revision, text.clone(), now_ms());
        assert_eq!(saved.unwrap(), revision + 1);
        // A second driver that read the same revision is held off.
        let late = store.save_dag(LANE, "dag-1", revision, text, now_ms());
        assert!(matches!(late, Err(StoreError::RevisionConflict)));
        progress.outcome(&plan)
    };
    let defs = |artifact: &str| Certificate {
        module_name: "Big.Defs".into(),
        artifact_sha256: sha(artifact),
        dependencies: Default::default(),
        theorems: Default::default(),
        axioms: Default::default(),
        assumed: Default::default(),
    };
    step(&|plan, progress| progress.start(plan, "Big.Defs").unwrap());
    step(&|plan, progress| progress.seal(plan, &defs("olean")).unwrap());
    step(&|plan, progress| {
        // Another build of the same module cannot replace the sealed one.
        let forged = progress.seal(plan, &defs("forged"));
        assert_eq!(forged, Err(ProgressError::Conflict));
        assert_eq!(progress.ready(plan), ["Big.A", "Big.B"]);
        progress.start(plan, "Big.A").unwrap();
    });
    let parent = store.dag(LANE, "dag-1").unwrap().unwrap().payload;
    let outcome = step(&|plan, progress| {
        let order = progress.order(plan, "Big.A").unwrap();
        let digest = &plan.module("Big.A").unwrap().source_sha256;
        let source = store.dag_source(LANE, "dag-1", digest).unwrap();
        let job = module_payload(plan, &parent, &order, &source).unwrap();
        assert_eq!(job.request.capability, MODULE_CAPABILITY);
        progress
            .fail(plan, "Big.A", FailureClass::ProofRejected, "error: no")
            .unwrap();
    });
    let module = "Big.A".to_owned();
    assert_eq!(outcome, Some(DagOutcome::Rejected { module }));
    assert_eq!(rig.host.status("dag-1").await.1["signed"], Value::Null);

    // The receipt is for the last lease; an earlier one no longer counts.
    let stale = store
        .settle_dag(LANE, "dag-1", "dag-center", now_ms())
        .unwrap();
    let lease = store
        .settle_dag(LANE, "dag-1", "dag-center", now_ms())
        .unwrap();
    let signer = lane_signer(dir.path(), &lane_config(dir.path())).unwrap();
    let sign = |lease: &pmev_store::JobLease| {
        let receipt = Receipt::from_request_and_lease(
            &parent.request,
            &lease.execution_lease(),
            Outcome::Failed,
            Some(FailureClass::ProofRejected),
            true,
            Some("module Big.A was rejected".into()),
        );
        let verdict = Verdict::Signed(signer.sign(&receipt).unwrap());
        store.complete(&lease.lease_ref(), "dag-center", verdict, now_ms())
    };
    assert!(sign(&stale).is_err());
    sign(&lease).unwrap();
    let (code, view) = rig.host.status("dag-1").await;
    assert_eq!((code, &view["state"]), (200, &json!("completed")));
    assert!(mac_is_valid(RECEIPT, &view["signed"]));
    let receipt: Value = serde_json::from_str(view["signed"]["payload"].as_str().unwrap()).unwrap();
    assert_eq!(receipt["outcome"], "failed");
    assert_eq!(
        receipt["content_sha256"],
        json!(parent.request.content_sha256)
    );
    assert!(store.open_dags(LANE, 10).unwrap().is_empty());
    let (_, ack) = rig.host.post("/v1/enqueue-dag", &body("dag-1")).await;
    assert_eq!(ack["status"], "replayed");
}

/// The store has no certificate for a DAG yet, so nobody can sign `passed` by mistake.
#[tokio::test]
async fn a_dag_cannot_be_passed_yet() {
    let dir = tempfile::tempdir().unwrap();
    let rig = rig(dir.path()).await;
    assert_eq!(
        rig.host.post("/v1/enqueue-dag", &body("dag-1")).await.0,
        200
    );
    let request = rig
        .store
        .dag(LANE, "dag-1")
        .unwrap()
        .unwrap()
        .payload
        .request;
    let lease = rig
        .store
        .settle_dag(LANE, "dag-1", "dag-center", now_ms())
        .unwrap();
    let lane = lane_config(dir.path());
    let receipt = Receipt::from_request_and_lease(
        &request,
        &lease.execution_lease(),
        Outcome::Passed,
        None,
        true,
        None,
    );
    let signed = lane_signer(dir.path(), &lane)
        .unwrap()
        .sign(&receipt)
        .unwrap();
    let refused = rig.store.complete(
        &lease.lease_ref(),
        "dag-center",
        Verdict::Signed(signed),
        now_ms(),
    );
    assert!(refused.is_err());
    assert_eq!(rig.host.status("dag-1").await.1["signed"], Value::Null);
}
