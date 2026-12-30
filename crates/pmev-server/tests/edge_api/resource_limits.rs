fn allocation_failure() -> EdgeResult {
    EdgeResult::InfraFault(InfraFaultReport {
        failure_class: FailureClass::ResourceLimit,
        detail: Some("Lean reported memory exhaustion".into()),
    })
}

fn memory_max(peak_rss_mb: u32) -> EdgeResult {
    EdgeResult::OomExceededTier(OomReport {
        trigger: OomTrigger::MemoryMax,
        peak_rss_mb,
        peak_zram_mb: 0,
        samples: vec![MemorySample {
            at_ms: 1,
            rss_mb: peak_rss_mb,
        }],
    })
}

async fn resource_rig() -> Rig {
    let rig = rig_with(EdgeHooks::default(), |c| {
        c.central_members = ["member-3".to_owned()].into();
    })
    .await;
    assert_eq!(rig.node(3).await.claim_for(1, "lean4:l1").await.0, 204);
    rig
}

#[tokio::test]
async fn resource_check_cannot_reserve_a_job_for_its_submitter() {
    let rig = resource_rig().await;
    let (edge, other, center) = (rig.node(1).await, rig.node(2).await, rig.node(3).await);
    for (id, report) in [
        ("legacy", memory_max(5000)),
        ("modern", allocation_failure()),
    ] {
        let mut payload = lean_payload(id, "lean4:l1", GOOD);
        payload.submitter_member_id = Some("MEMBER-3".into());
        rig.enqueue_as(payload, JobSchedule::default());
        assert_eq!(edge.submit(&edge.begin().await, report, &[]).await.0, 200);
        assert_eq!(center.claim_for(1, "lean4:l1").await.0, 204);
        let lease = other.begin().await;
        assert_eq!(rig.behind(&lease).0, id);
        let plain = kproof(100);
        let pass = uploaded(&plain, &plain, BlobEncoding::Identity);
        assert_eq!(
            other.submit(&lease, pass, &[(PART_KPROOF, &plain)]).await.0,
            200
        );
        assert_eq!(rig.state(id), InternalJobState::VerifyingCentral);
    }
}

#[tokio::test]
async fn resource_check_leaves_a_second_rejection_vote_to_an_independent_member() {
    let rig = resource_rig().await;
    let (edge, other, center) = (rig.node(1).await, rig.node(2).await, rig.node(3).await);
    for (id, report) in [
        ("legacy", memory_max(5000)),
        ("modern", allocation_failure()),
    ] {
        rig.enqueue(id);
        assert_eq!(edge.submit(&edge.begin().await, report, &[]).await.0, 200);
        let check = center.begin().await;
        assert_eq!(
            center.submit(&check, failed("type mismatch"), &[]).await.0,
            200
        );
        assert_eq!(rig.state(id), InternalJobState::Queued);
        assert_eq!(center.claim_for(1, "lean4:l1").await.0, 204);
        let vote = other.begin().await;
        assert_eq!(rig.behind(&vote).0, id);
        assert_eq!(
            other.submit(&vote, failed("type mismatch"), &[]).await.0,
            200
        );
        rig.until(id, InternalJobState::Completed).await;
        let view = rig.store.job_status("L1", id).unwrap().unwrap().view;
        let receipt: Value = serde_json::from_str(&view.signed.unwrap().payload).unwrap();
        assert_eq!(receipt["failure_class"], "proof_rejected");
    }
}

#[tokio::test]
async fn resource_check_allows_a_t2_edge_after_center_promotion() {
    let rig = resource_rig().await;
    let (edge, center) = (rig.node(1).await, rig.node(3).await);
    let large = rig.stranger(4, "trusted_verifier");
    let mut hello = heartbeat(&large.worker_id, true);
    let profile = hello.profile.as_mut().unwrap();
    profile.memory_tier = MemoryTier::T2_32G;
    profile.total_ram_mb = 32_768;
    profile.sandbox_cap_ram_mb = 16_384;
    assert_eq!(large.json(PATH_HEARTBEAT, &hello).await.0, 200);
    for (id, report, attempts) in [
        ("legacy", memory_max(5000), 0),
        ("modern", allocation_failure(), 1),
    ] {
        rig.enqueue(id);
        assert_eq!(edge.submit(&edge.begin().await, report, &[]).await.0, 200);
        let check = center.begin().await;
        assert_eq!(center.submit(&check, memory_max(7000), &[]).await.0, 200);
        let job = rig.store.job("L1", id).unwrap().unwrap();
        assert_eq!(job.schedule.min_memory_tier, MemoryTier::T2_32G);
        assert_eq!((job.attempts, job.oom_escalations), (attempts, 1));
        let mut request = claim_request(&large.worker_id, 2, "lean4:l1");
        request.memory_tier = MemoryTier::T2_32G;
        request.free_ram_mb = 32_768;
        let reply = large.json(PATH_CLAIM, &request).await;
        assert_eq!(reply.0, 200);
        let lease = lease_of(&ClaimAssignment::decode(&reply.1).unwrap());
        assert_eq!(rig.behind(&lease).0, id);
        assert_eq!(large.start(&lease).await.0, 200);
        let plain = kproof(100);
        let pass = uploaded(&plain, &plain, BlobEncoding::Identity);
        assert_eq!(
            large.submit(&lease, pass, &[(PART_KPROOF, &plain)]).await.0,
            200
        );
    }
}

#[tokio::test]
async fn resource_faults_get_one_center_run_and_separate_signed_receipts() {
    let rig = resource_rig().await;
    let (edge, other, center) = (rig.node(1).await, rig.node(2).await, rig.node(3).await);
    for (id, report, attempts) in [
        ("legacy", memory_max(5000), 1),
        ("modern", allocation_failure(), 2),
    ] {
        rig.enqueue(id);
        let first = edge.begin().await;
        assert_eq!(edge.submit(&first, report, &[]).await.0, 200);
        assert_eq!(rig.state(id), InternalJobState::Queued);
        assert_eq!(other.claim_for(1, "lean4:l1").await.0, 204);
        let confirmation = center.begin().await;
        let reply = center
            .submit(&confirmation, allocation_failure(), &[])
            .await;
        assert_eq!(reply.0, 200);
        assert_eq!(
            SubmitResultResponse::decode(&reply.1).unwrap().disposition,
            SubmitDisposition::Accepted
        );
        rig.until(id, InternalJobState::Completed).await;
        assert_eq!(rig.store.lease_history("L1", id).unwrap().len(), 2);
        let view = rig.store.job_status("L1", id).unwrap().unwrap().view;
        assert_eq!(view.attempts, attempts);
        let signed = serde_json::to_value(view.signed.unwrap()).unwrap();
        assert!(mac_is_valid(RECEIPT, &signed));
        let receipt: Value = serde_json::from_str(signed["payload"].as_str().unwrap()).unwrap();
        assert_eq!(receipt["request_id"], id);
        assert_eq!(receipt["attempt"], attempts);
        assert_eq!(receipt["outcome"], "infra_fault");
        assert_eq!(receipt["failure_class"], "resource_limit");
    }
    rig.enqueue("repeat");
    assert_eq!(center.claim_for(1, "lean4:l1").await.0, 204);
    assert_eq!(edge.claim_for(1, "lean4:l1").await.0, 204);
    let view = rig.store.job_status("L1", "repeat").unwrap().unwrap().view;
    assert_eq!((view.attempts, view.signed), (0, None));
}

#[tokio::test]
async fn faults_and_memory_limits_go_back_to_the_queue() {
    let bell = Arc::new(Bell(AtomicUsize::new(0)));
    let hooks = EdgeHooks {
        review: Some(bell.clone()),
        ..EdgeHooks::default()
    };
    let rig = rig_with(hooks, |_| {}).await;
    let node = rig.node(1).await;
    let disposition =
        |answer: &Answer| SubmitResultResponse::decode(&answer.1).unwrap().disposition;
    rig.enqueue("fault");
    let lease = node.begin().await;
    let fault = EdgeResult::InfraFault(InfraFaultReport {
        failure_class: FailureClass::Environment,
        detail: Some("disk full".into()),
    });
    let answer = node.submit(&lease, fault, &[]).await;
    assert_eq!(disposition(&answer), SubmitDisposition::Requeued);
    let history = rig.store.lease_history("L1", "fault").unwrap();
    assert_eq!(history[0].state, LeaseState::Faulted);
    assert_eq!(history[0].reported_outcome, Some(Outcome::InfraFault));

    rig.enqueue("memory");
    let lease = loop {
        let lease = node.begin().await;
        if rig.behind(&lease).0 == "memory" {
            break lease;
        }
        // The faulted job came first. Get it out of the way.
        let plain = kproof(100);
        let pass = uploaded(&plain, &plain, BlobEncoding::Identity);
        let answer = node.submit(&lease, pass, &[(PART_KPROOF, &plain)]).await;
        assert_eq!(disposition(&answer), SubmitDisposition::VerifyingCentral);
        assert_eq!(bell.0.load(Ordering::SeqCst), 1);
    };
    let oom = EdgeResult::OomExceededTier(OomReport {
        trigger: OomTrigger::MemoryMax,
        peak_rss_mb: 7_000,
        peak_zram_mb: 0,
        samples: vec![MemorySample {
            at_ms: 1,
            rss_mb: 7_000,
        }],
    });
    let answer = node.submit(&lease, oom, &[]).await;
    assert_eq!(answer.0, 200, "{:?}", code(&answer));
    assert_eq!(disposition(&answer), SubmitDisposition::Escalated);
    // The job now needs a larger node.
    assert_eq!(node.claim_for(1, "lean4:l1").await.0, 204);
}
