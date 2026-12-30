#[tokio::test]
async fn a_reported_pass_waits_for_the_central_review() {
    let rig = rig().await;
    let node = rig.node(1).await;
    rig.enqueue("r1");
    let assignment = node.claim().await;
    let spec = &assignment.execution_spec;
    assert_eq!(spec.environment_id, ENVIRONMENT);
    assert_eq!(spec.toolchain, "leanprover/lean4:v4.36.0");
    assert_eq!(spec.delivery_mode, DeliveryMode::KproofUploadUnder16Mb);
    assert!(!spec.allow_sorry);
    // Never more than the node offered, half of its memory or 60 % of what is free.
    assert!(spec.memory_cap_mb <= 7_200, "{}", spec.memory_cap_mb);
    assert_eq!(
        assignment.dependency_plan.base_packs[0].pack_id,
        "mathlib-base"
    );
    assert!(assignment
        .target_payload
        .frozen_type_check_snippet
        .is_some());

    let lease = lease_of(&assignment);
    assert_eq!(node.renew(&lease).await.0, 200);
    assert_eq!(node.start(&lease).await.0, 200);
    let plain = kproof(300_000);
    let packed = zstd::bulk::compress(&plain, 3).unwrap();
    let result = uploaded(&plain, &packed, BlobEncoding::Zstd);
    let files = [(PART_KPROOF, &packed[..])];
    let first = node.submit(&lease, result.clone(), &files).await;
    assert_eq!(first.0, 200, "{:?}", code(&first));
    let answer = SubmitResultResponse::decode(&first.1).unwrap();
    assert_eq!(answer.disposition, SubmitDisposition::VerifyingCentral);
    assert_eq!(rig.state("r1"), InternalJobState::VerifyingCentral);

    // The certificate is stored unpacked, under the hash the job refers to.
    let mut kept = Vec::new();
    std::io::Read::read_to_end(&mut rig.vault.read(&sha(&plain)).unwrap(), &mut kept).unwrap();
    assert!(kept == plain);
    assert_eq!(rig.staged(), 0);

    // The answer was lost: the same content gets the same bytes, other content nothing.
    assert_eq!(node.submit(&lease, result, &files).await, first);
    refused(
        &node.submit(&lease, failed("changed my mind"), &[]).await,
        409,
        "stale_lease",
    );

    // Nobody reviews, so nothing ever says passed.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let view = rig.store.job_status("L1", "r1").unwrap().unwrap().view;
    assert_ne!(view.state, JobState::Completed);
    assert!(view.signed.is_none());
}

#[tokio::test]
async fn a_failure_counts_after_a_second_member_confirms_it() {
    let rig = rig().await;
    let (one, two) = (rig.node(1).await, rig.node(2).await);
    rig.enqueue("r1");
    let lease = one.begin().await;
    let first = one
        .submit(&lease, failed("error: type mismatch"), &[])
        .await;
    assert_eq!(first.0, 200);
    let disposition = SubmitResultResponse::decode(&first.1).unwrap().disposition;
    assert_eq!(disposition, SubmitDisposition::Accepted);
    let view = rig.store.job_status("L1", "r1").unwrap().unwrap().view;
    assert!(view.signed.is_none());
    // The same member cannot confirm itself.
    assert_eq!(one.claim_for(1, "lean4:l1").await.0, 204);

    let lease = two.begin().await;
    let second = two
        .submit(&lease, failed("error: type mismatch"), &[])
        .await;
    assert_eq!(second.0, 200, "{:?}", code(&second));
    rig.until("r1", InternalJobState::Completed).await;
    let view = rig.store.job_status("L1", "r1").unwrap().unwrap().view;
    let signed = serde_json::to_value(view.signed.unwrap()).unwrap();
    assert!(mac_is_valid(RECEIPT, &signed));
    let receipt: Value = serde_json::from_str(signed["payload"].as_str().unwrap()).unwrap();
    assert_eq!(receipt["outcome"], "failed");
    assert_eq!(receipt["trusted"], true);
    assert_eq!(receipt["failure_class"], "proof_rejected");
    assert_eq!(receipt["attempt"], json!(view.attempts));
    // A late repetition still gets its answer.
    assert_eq!(
        two.submit(&lease, failed("error: type mismatch"), &[])
            .await,
        second
    );
}

/// Decision D41: members who agree with each other cannot fail a good proof.
#[tokio::test]
async fn a_failure_is_decided_by_the_center_when_there_is_one() {
    let central = |c: &mut EdgeConfig| c.central_members = ["member-3".to_owned()].into();
    let rig = rig_with(EdgeHooks::default(), central).await;
    let (one, two, center) = (rig.node(1).await, rig.node(2).await, rig.node(3).await);
    // It asked for work, so it is known to be there.
    assert_eq!(center.claim_for(1, "lean4:l1").await.0, 204);
    rig.enqueue("r1");
    for node in [&one, &two] {
        let lease = node.begin().await;
        let answer = node.submit(&lease, failed("error: no"), &[]).await;
        assert_eq!(answer.0, 200, "{:?}", code(&answer));
    }
    assert_eq!(rig.state("r1"), InternalJobState::Queued);
    // Nobody else may have it now.
    let other = rig.node(4).await;
    assert_eq!(other.claim_for(1, "lean4:l1").await.0, 204);
    let lease = center.begin().await;
    assert_eq!(rig.behind(&lease).0, "r1");
    let answer = center.submit(&lease, failed("error: no"), &[]).await;
    assert_eq!(answer.0, 200, "{:?}", code(&answer));
    rig.until("r1", InternalJobState::Completed).await;
    let view = rig.store.job_status("L1", "r1").unwrap().unwrap().view;
    let receipt: Value = serde_json::from_str(&view.signed.unwrap().payload).unwrap();
    assert_eq!(receipt["outcome"], "failed");
}

#[tokio::test]
async fn only_configured_members_count_as_the_center() {
    let central = |c: &mut EdgeConfig| c.central_members = ["member-2".to_owned()].into();
    let rig = rig_with(EdgeHooks::default(), central).await;
    assert!(rig.rendered().contains("pmev_central_members 1\n"));
    common::register(&rig.store, "seed");
    let job = NewJob {
        lane_id: "L1".into(),
        payload: lean_payload("r1", "lean4:l1", GOOD),
        request_envelope: None,
        schedule: JobSchedule::default(),
    };
    rig.store.enqueue(job, now_ms()).unwrap();
    let claimed = common::run_job(&rig.store, "L1", "lean4:l1", "seed");
    let report = WorkerReport::OomExceededTier {
        detail: "out of memory".into(),
        next: ResourceDecision::Retry {
            min_tier: MemoryTier::T1_16G,
            min_offer_mb: 0,
            preferred_tier: MemoryTier::T1_16G,
            trusted_only: true,
        },
        exclude_member: true,
        state: "{}".into(),
    };
    common::submit(&rig.store, &claimed, report);
    // Both have the same role at the Host.
    let (node, center) = (rig.node(1).await, rig.node(2).await);
    assert_eq!(node.claim_for(1, "lean4:l1").await.0, 204);
    let lease = lease_of(&center.claim().await);
    assert_eq!(rig.behind(&lease).0, "r1");
}

#[tokio::test]
async fn verdicts_left_unsigned_are_signed_before_anything_else() {
    let dir = Arc::new(TempDir::new().unwrap());
    {
        let store = Store::open(&dir.path().join("store"), StoreOptions::default()).unwrap();
        for worker in ["one", "two"] {
            common::register(&store, worker);
        }
        let job = NewJob {
            lane_id: "L1".into(),
            payload: lean_payload("r1", "lean4:l1", GOOD),
            request_envelope: None,
            schedule: JobSchedule::default(),
        };
        store.enqueue(job, now_ms()).unwrap();
        for worker in ["one", "two"] {
            let claimed = common::run_job(&store, "L1", "lean4:l1", worker);
            let report = WorkerReport::Failed {
                detail: "error: no".into(),
                confirmations: 2,
            };
            common::submit(&store, &claimed, report);
        }
        assert_eq!(
            store.job("L1", "r1").unwrap().unwrap().state,
            InternalJobState::VerifyingCentral
        );
    }
    // The process ended before it signed. No request and no timer is needed now.
    let rig = rig_in(dir, EdgeHooks::default(), |_| {}).await;
    assert_eq!(rig.state("r1"), InternalJobState::Completed);
}
