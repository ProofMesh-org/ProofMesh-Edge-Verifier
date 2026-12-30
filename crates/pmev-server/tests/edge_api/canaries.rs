const PROVEN: &str = "theorem Demo.ok (p q : Prop) (h : p ∧ q) : p := h.1\n";

/// Stands in for the central kernel. It accepts the original proof and nothing else.
struct Kernel;

impl TrustedChecker for Kernel {
    fn environment_fingerprint(&self) -> String {
        "snapshot-1".into()
    }

    fn check(&mut self, task: &EdgeTask) -> CheckVerdict {
        if task.source == PROVEN {
            return CheckVerdict::Accepted;
        }
        CheckVerdict::Rejected {
            errors: vec!["type mismatch".into()],
        }
    }
}

/// A job with identifiers of the kind the Host makes.
fn real_job(number: u8) -> LeanPayload {
    let tail = format!("{number:02x}").repeat(15) + "af";
    let mut payload = lean_payload(&format!("pmjob-{tail}"), "lean4:l1", PROVEN);
    payload.request.delivery_id = format!("vj_{tail}");
    payload.request.work_id = format!("work-{number}");
    payload.signatures = vec!["theorem Demo.ok (p q : Prop) (h : p ∧ q) : p".into()];
    payload
}

/// A state directory in which the center has accepted one proof.
fn with_a_passed_job() -> Arc<TempDir> {
    let dir = TempDir::new().unwrap();
    let store = Store::open(&dir.path().join("store"), StoreOptions::default()).unwrap();
    common::register(&store, "seed");
    let job = NewJob {
        lane_id: "L1".into(),
        payload: real_job(0xee),
        request_envelope: None,
        schedule: JobSchedule::default(),
    };
    store.enqueue(job, now_ms()).unwrap();
    let claimed = common::run_job(&store, "L1", "lean4:l1", "seed");
    let report = WorkerReport::KproofUploaded {
        sha256: sha(b"proof"),
        size_bytes: 5,
    };
    common::submit(&store, &claimed, report);
    let lease = &claimed.lease;
    let receipt = Receipt::from_request_and_lease(
        &claimed.job.request,
        &lease.execution_lease(),
        Outcome::Passed,
        None,
        true,
        None,
    );
    let verdict = Verdict::Signed(signer(&dir).sign(&receipt).unwrap());
    store
        .complete(&lease.lease_ref(), &lease.worker_id, verdict, now_ms())
        .unwrap();
    Arc::new(dir)
}

/// With one canary in stock.
async fn canary_rig() -> Rig {
    let mut hooks = EdgeHooks::default();
    hooks.checkers.insert(ENVIRONMENT.into(), Box::new(Kernel));
    let rig = rig_in(with_a_passed_job(), hooks, |_| {}).await;
    let ready = "pmev_canaries_ready{lane=\"L1\"} 1\n";
    rig.eventually("a canary in stock", |rig| rig.rendered().contains(ready))
        .await;
    rig
}

/// The answer without what names the job or the time, the format of which is checked.
/// The rest has to be equal for a canary and a real job.
fn shape(answer: &Answer) -> (u16, Value) {
    let mut body: Value = serde_json::from_slice(&answer.1).unwrap_or_default();
    if body.get("lease").is_some() {
        let id = body["lease"]["request_id"].as_str().unwrap();
        assert!(is_valid_job_handle(id), "{id}");
        let packed = &body["target_payload"]["assembled_lean_source_zst_b64"];
        let packed = STANDARD.decode(packed.as_str().unwrap()).unwrap();
        let source = zstd::bulk::decompress(&packed, 1 << 20).unwrap();
        assert!(String::from_utf8(source).unwrap().contains("Demo.ok"));
        for name in ["lease_id", "request_id", "expires_at_ms"] {
            assert!(body["lease"][name].is_string() || body["lease"][name].is_u64());
            body["lease"][name] = json!(0);
        }
        assert_eq!(body["lease"]["epoch"], 1);
        assert_eq!(body["lease"]["attempt"], 1);
        body["target_payload"]["assembled_lean_source_zst_b64"] = json!(0);
    }
    if body.get("expires_at_ms").is_some() {
        body["expires_at_ms"] = json!(0);
    }
    (answer.0, body)
}

#[tokio::test]
async fn a_canary_looks_like_any_other_job() {
    let rig = canary_rig().await;
    let node = rig.node(1).await;
    // A job that comes while nothing is queued would be suspicious.
    assert_eq!(node.claim_for(1, "lean4:l1").await.0, 204);
    rig.enqueue_as(real_job(1), JobSchedule::default());
    let mut journeys = Vec::new();
    for canary in [true, false] {
        let claimed = node.claim_for(10, "lean4:l1").await;
        let lease = lease_of(&ClaimAssignment::decode(&claimed.1).unwrap());
        let (id, is_canary) = rig.behind(&lease);
        assert_eq!(is_canary, canary);
        // Nothing the Host could be asked about.
        let text = String::from_utf8(claimed.1.clone()).unwrap();
        let request = rig.store.job("L1", &id).unwrap().unwrap().request;
        for secret in [
            &id,
            &request.delivery_id,
            &request.work_id,
            &request.project_id,
        ] {
            assert!(!text.contains(secret.as_str()), "{secret}");
        }
        assert!(!text.contains("canary"));
        let bad = uploaded(b"KPRF", b"KPRF", BlobEncoding::Identity);
        // Too large for one request, so the whole path of large certificates as well.
        let large = report_of(&large_kproof());
        let first = vec![9; KPROOF_CHUNK_BYTES as usize];
        let answers = [
            claimed,
            node.chunk(&lease, &large, None).await,
            node.renew(&lease).await,
            node.start(&lease).await,
            node.start(&lease).await,
            node.decline(&lease).await,
            node.chunk(&lease, &large, None).await,
            node.chunk(&lease, &large, Some((0, &first))).await,
            node.submit(&lease, EdgeResult::KproofUploaded(large.clone()), &[])
                .await,
            node.submit(&lease, bad, &[(PART_KPROOF, b"XXXX")]).await,
            node.submit(&lease, failed("error: no"), &[]).await,
            node.submit(&lease, failed("error: no"), &[]).await,
            node.submit(&lease, failed("other"), &[]).await,
            node.renew(&lease).await,
            node.chunk(&lease, &large, None).await,
            node.heartbeat(true).await,
        ];
        assert_eq!(answers[7].0, 200, "{:?}", code(&answers[7]));
        assert_eq!(answers[10].0, 200, "{:?}", code(&answers[10]));
        journeys.push(answers.iter().map(shape).collect::<Vec<_>>());
        rig.eventually("a verdict", |rig| rig.metrics.canaries_caught.get() == 1)
            .await;
    }
    assert_eq!(journeys[0], journeys[1]);
    let worker = rig.store.worker(&node.worker_id).unwrap().unwrap();
    assert_eq!((worker.canary_passed, worker.canary_failed), (1, 0));
}

#[tokio::test]
async fn a_false_pass_quarantines_and_takes_the_work_back() {
    let rig = canary_rig().await;
    let node = rig.node(1).await;
    rig.enqueue_as(real_job(1), JobSchedule::default());
    let canary = node.begin().await;
    let (canary_id, is_canary) = rig.behind(&canary);
    assert!(is_canary);
    // The canary runs already, so the same node gets real work beside it.
    let real = node.begin().await;
    let (real_id, is_canary) = rig.behind(&real);
    assert!(!is_canary);

    let plain = kproof(100);
    let pass = uploaded(&plain, &plain, BlobEncoding::Identity);
    let answer = node
        .submit(&canary, pass.clone(), &[(PART_KPROOF, &plain)])
        .await;
    // The same as for a real job.
    let answer = SubmitResultResponse::decode(&answer.1).unwrap();
    assert_eq!(answer.disposition, SubmitDisposition::VerifyingCentral);
    rig.eventually("a quarantine", |rig| {
        rig.metrics.canaries_false_pass.get() == 1
    })
    .await;
    let worker = rig.store.worker(&node.worker_id).unwrap().unwrap();
    assert_eq!(worker.trust_state, TrustState::Quarantined);

    // Its running work is void and goes to someone else.
    assert_eq!(rig.state(&real_id), InternalJobState::Queued);
    let late = node.submit(&real, pass, &[(PART_KPROOF, &plain)]).await;
    refused(&late, 409, "stale_lease");
    refused(
        &node.claim_for(1, "lean4:l1").await,
        403,
        "worker_quarantined",
    );
    assert!(
        HeartbeatResponse::decode(&node.heartbeat(false).await.1)
            .unwrap()
            .drain
    );
    let other = rig.node(2).await;
    assert_eq!(rig.behind(&other.begin().await).0, real_id);

    // The Host is told through the outbox. The canary never gets a receipt.
    let reports = rig.store.due_quarantine_reports(now_ms(), 10).unwrap();
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].member_id, "member-1");
    assert_eq!(reports[0].reason, "CANARY_FALSE_PASS");
    assert_eq!(
        reports[0].sample_request_id.as_deref(),
        Some(&canary_id[..])
    );
    let view = rig.store.job_status("L1", &canary_id).unwrap();
    assert!(view.is_none_or(|status| status.view.signed.is_none()));
}

#[tokio::test]
async fn declining_does_not_get_rid_of_a_canary() {
    let rig = canary_rig().await;
    let node = rig.node(1).await;
    rig.enqueue_as(real_job(1), JobSchedule::default());
    let first = lease_of(&node.claim().await);
    let (canary, is_canary) = rig.behind(&first);
    assert!(is_canary);
    let mut busy = decline_request(&node.worker_id, &first);
    busy.reason = DeclineReason::HostBusy;
    assert_eq!(node.json(PATH_DECLINE, &busy).await.0, 204);
    // Like a real job, it does not come back at once.
    let next = lease_of(&node.claim().await);
    assert!(!rig.behind(&next).1);
    let worker = rig.store.worker(&node.worker_id).unwrap().unwrap();
    assert!(worker.canary_due);
    let waiting = rig
        .store
        .outstanding_canary(&node.worker_id, "L1", "lean4:l1", ENVIRONMENT)
        .unwrap()
        .unwrap();
    assert_eq!(waiting.request_id, canary);
}

#[tokio::test]
async fn without_a_checker_there_are_no_canaries_and_the_metrics_say_so() {
    let rig = rig_in(with_a_passed_job(), EdgeHooks::default(), |_| {}).await;
    let node = rig.node(1).await;
    rig.enqueue_as(real_job(1), JobSchedule::default());
    assert!(!rig.behind(&node.begin().await).1);
    let text = rig.rendered();
    assert!(
        text.contains("pmev_canary_checker_attached{lane=\"L1\"} 0\n"),
        "{text}"
    );
    assert!(
        text.contains("pmev_canaries_ready{lane=\"L1\"} 0\n"),
        "{text}"
    );
    let stock = rig
        .store
        .ready_canaries("L1", "lean4:l1", ENVIRONMENT, 10)
        .unwrap();
    assert!(stock.is_empty());
}

#[tokio::test]
async fn late_attached_canary_checker_forges_dispatches_and_quarantines_false_pass() {
    let rig = rig_in(with_a_passed_job(), EdgeHooks::default(), |_| {}).await;
    let before = rig.rendered();
    assert!(
        before.contains("pmev_canary_checker_attached{lane=\"L1\"} 0\n"),
        "{before}"
    );
    assert!(
        before.contains("pmev_canaries_ready{lane=\"L1\"} 0\n"),
        "{before}"
    );

    // Dynamically attach the trusted checker after startup, just as `central_setup` does.
    rig.canaries.attach(ENVIRONMENT, Box::new(Kernel));
    let attached = rig.rendered();
    assert!(
        attached.contains("pmev_canary_checker_attached{lane=\"L1\"} 1\n"),
        "{attached}"
    );

    // Poking the stock task immediately forges a canary from the completed job.
    let ready = "pmev_canaries_ready{lane=\"L1\"} 1\n";
    rig.eventually("canary forged after late attach", |rig| {
        rig.rendered().contains(ready)
    })
    .await;

    let node = rig.node(1).await;
    rig.enqueue_as(real_job(1), JobSchedule::default());
    let claimed = node.claim_for(10, "lean4:l1").await;
    assert_eq!(claimed.0, 200, "{:?}", code(&claimed));
    let text = String::from_utf8(claimed.1.clone()).unwrap();
    assert!(!text.contains("canary"));
    let assignment = ClaimAssignment::decode(&claimed.1).unwrap();
    assert!(is_valid_job_handle(&assignment.lease.request_id));
    assert_eq!((assignment.lease.epoch, assignment.lease.attempt), (1, 1));
    let lease = lease_of(&assignment);
    let (canary_id, is_canary) = rig.behind(&lease);
    assert!(is_canary);
    assert_eq!(node.start(&lease).await.0, 200);

    // A dishonest worker falsely reports passing on the confirmed-failing canary.
    let plain = kproof(100);
    let pass = uploaded(&plain, &plain, BlobEncoding::Identity);
    let answer = node.submit(&lease, pass, &[(PART_KPROOF, &plain)]).await;
    assert_eq!(answer.0, 200, "{:?}", code(&answer));
    let reply = SubmitResultResponse::decode(&answer.1).unwrap();
    assert_eq!(reply.disposition, SubmitDisposition::VerifyingCentral);

    rig.eventually("false pass quarantined", |rig| {
        rig.metrics.canaries_false_pass.get() == 1
    })
    .await;
    let worker = rig.store.worker(&node.worker_id).unwrap().unwrap();
    assert_eq!(worker.trust_state, TrustState::Quarantined);
    assert!(
        HeartbeatResponse::decode(&node.heartbeat(false).await.1)
            .unwrap()
            .drain
    );

    let reports = rig.store.due_quarantine_reports(now_ms(), 10).unwrap();
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].member_id, "member-1");
    assert_eq!(reports[0].reason, "CANARY_FALSE_PASS");
    assert_eq!(
        reports[0].sample_request_id.as_deref(),
        Some(&canary_id[..])
    );
}
