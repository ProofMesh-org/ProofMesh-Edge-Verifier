#[path = "claims_and_leases/withdraw.rs"]
mod claim_withdraw;

#[tokio::test]
async fn a_lease_works_only_for_its_holder_and_only_while_it_lives() {
    let rig = rig().await;
    let (owner, other) = (rig.node(1).await, rig.node(2).await);
    rig.enqueue("r1");
    let lease = lease_of(&owner.claim().await);
    let plain = kproof(100);
    let files = [(PART_KPROOF, &plain[..])];
    let pass = uploaded(&plain, &plain, BlobEncoding::Identity);
    for answer in [
        other.start(&lease).await,
        other.renew(&lease).await,
        other.decline(&lease).await,
        other.submit(&lease, pass.clone(), &files).await,
    ] {
        refused(&answer, 409, "stale_lease");
    }
    // A certificate of a refused submission is not kept.
    assert!(rig.vault.read(&sha(&plain)).is_err());
    assert_eq!(rig.staged(), 0);

    for wrong in [
        LeaseRef {
            epoch: lease.epoch + 1,
            ..lease.clone()
        },
        LeaseRef {
            attempt: lease.attempt + 1,
            ..lease.clone()
        },
        LeaseRef {
            request_id: format!("job-{}", "0".repeat(48)),
            ..lease.clone()
        },
        LeaseRef {
            lease_id: "lease-00000000deadbeef".into(),
            ..lease.clone()
        },
    ] {
        refused(&owner.start(&wrong).await, 409, "stale_lease");
        refused(
            &owner.submit(&wrong, pass.clone(), &files).await,
            409,
            "stale_lease",
        );
    }
    refused(
        &owner.submit(&lease, failed("too early"), &[]).await,
        409,
        "not_started",
    );
    assert_eq!(owner.start(&lease).await.0, 200);
    refused(&owner.decline(&lease).await, 409, "already_started");

    // Time is up.
    rig.store.reap_expired(now_ms() + 3_600_000, 10).unwrap();
    refused(&owner.renew(&lease).await, 409, "stale_lease");
    refused(
        &owner.submit(&lease, pass, &files).await,
        409,
        "stale_lease",
    );
    assert_eq!(rig.staged(), 0);
}

#[tokio::test]
async fn a_long_poll_wakes_up_for_a_new_job() {
    let rig = rig().await;
    let node = rig.node(1).await;
    let begun = Instant::now();
    assert_eq!(node.claim_for(1, "lean4:l1").await.0, 204);
    assert!(begun.elapsed() >= Duration::from_millis(900));
    let (assignment, ()) = tokio::join!(node.claim(), async {
        tokio::time::sleep(Duration::from_millis(200)).await;
        rig.enqueue("r1");
    });
    assert_eq!(rig.behind(&lease_of(&assignment)).0, "r1");
}

#[tokio::test]
async fn a_vanished_poll_does_not_hold_a_job() {
    let rig = rig().await;
    let (gone, node) = (rig.node(1).await, rig.node(2).await);
    let poll = gone.claim_for(20, "lean4:l1");
    assert!(tokio::time::timeout(Duration::from_millis(300), poll)
        .await
        .is_err());
    let begun = Instant::now();
    rig.enqueue("r1");
    let assignment = node.claim().await;
    assert_eq!(rig.behind(&lease_of(&assignment)).0, "r1");
    assert!(begun.elapsed() < Duration::from_secs(5));
    // Coming and going costs no attempt.
    assert_eq!(assignment.lease.attempt, 1);
}

#[tokio::test]
async fn jobs_that_cannot_be_handed_out_reach_an_end() {
    let rig = rig().await;
    let node = rig.node(1).await;
    let mut modules = lean_payload("modules", "lean4:l1", GOOD);
    modules.required_modules = ["Project.Base".to_owned()].into();
    modules.allowed_imports = Some(["Project.Base".to_owned()].into());
    rig.enqueue_as(modules, JobSchedule::default());
    let forbidden = "axiom cheat : False\ntheorem Demo.ok : True := trivial\n";
    rig.enqueue_as(
        lean_payload("axiom", "lean4:l1", forbidden),
        JobSchedule::default(),
    );
    assert_eq!(node.claim_for(2, "lean4:l1").await.0, 204);
    rig.until("axiom", InternalJobState::Completed).await;
    let view = rig.store.job_status("L1", "axiom").unwrap().unwrap().view;
    let receipt: Value = serde_json::from_str(&view.signed.unwrap().payload).unwrap();
    assert_eq!(receipt["outcome"], "failed");
    let end = Instant::now() + Duration::from_secs(10);
    let receipt = loop {
        let view = rig.store.job_status("L1", "modules").unwrap().unwrap().view;
        if let Some(signed) = view.signed {
            break serde_json::from_str::<Value>(&signed.payload).unwrap();
        }
        assert!(Instant::now() < end, "the job has no end: {view:?}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert_eq!(receipt["outcome"], "infra_fault");
    assert_eq!(receipt["failure_class"], "environment");
    assert_eq!(receipt["detail"], "dependency_unavailable");
}

#[tokio::test]
async fn a_running_job_survives_a_restart_of_the_listener() {
    let old = rig().await;
    let node = old.node(1).await;
    old.enqueue("r1");
    let lease = node.begin().await;
    let dir = old.dir.clone();
    old.shutdown().await;
    let new = rig_in(dir, EdgeHooks::default(), |_| {}).await;
    let node = new.node(1).await;
    assert_eq!(node.renew(&lease).await.0, 200);
    assert_eq!(node.submit(&lease, failed("error: no"), &[]).await.0, 200);
}

#[tokio::test]
async fn jobs_go_only_to_nodes_with_their_toolchain() {
    let nodes = |count| format!("pmev_toolchain_nodes{{toolchain=\"{TOOLCHAIN}\"}} {count}\n");
    let rig = rig().await;
    let node = rig.node(1).await;
    rig.enqueue("r1");
    let mut request = claim_request(&node.worker_id, 1, "lean4:l1");
    request.toolchains = ["leanprover/lean4:v4.37.0".to_owned()].into();
    assert_eq!(node.json(PATH_CLAIM, &request).await.0, 204);
    // Jobs wait for a toolchain no node has, and that can be seen.
    assert!(rig.rendered().contains(&nodes(0)), "{}", rig.rendered());
    request.toolchains.insert(TOOLCHAIN.to_owned());
    assert_eq!(node.json(PATH_CLAIM, &request).await.0, 200);
    assert!(rig.rendered().contains(&nodes(1)), "{}", rig.rendered());
}

#[tokio::test]
async fn a_job_that_was_tried_before_works_like_a_new_one() {
    let rig = rig().await;
    let (one, two) = (rig.node(1).await, rig.node(2).await);
    rig.enqueue("r1");
    let lease = one.begin().await;
    let fault = EdgeResult::InfraFault(InfraFaultReport {
        failure_class: FailureClass::Environment,
        detail: Some("disk full".into()),
    });
    assert_eq!(one.submit(&lease, fault, &[]).await.0, 200);
    let real = |lease: &LeaseRef| {
        rig.store
            .find_lease(&lease.lease_id)
            .unwrap()
            .unwrap()
            .lease
    };

    let lease = lease_of(&two.claim().await);
    assert_eq!((lease.epoch, lease.attempt), (1, 1));
    let held = real(&lease);
    assert!(held.attempt > 1 && held.epoch > 1, "{held:?}");
    // The real numbers are no secret worth accepting.
    for (epoch, attempt) in [
        (held.epoch, 1),
        (1, held.attempt),
        (held.epoch, held.attempt),
    ] {
        let wrong = LeaseRef {
            epoch,
            attempt,
            ..lease.clone()
        };
        refused(&two.start(&wrong).await, 409, "stale_lease");
        refused(&two.renew(&wrong).await, 409, "stale_lease");
        refused(&two.decline(&wrong).await, 409, "stale_lease");
        let answer = two.submit(&wrong, failed("error: no"), &[]).await;
        refused(&answer, 409, "stale_lease");
    }
    let mut busy = decline_request(&two.worker_id, &lease);
    busy.reason = DeclineReason::HostBusy;
    assert_eq!(two.json(PATH_DECLINE, &busy).await.0, 204);

    let three = rig.node(3).await;
    let lease = lease_of(&three.claim().await);
    assert!(real(&lease).attempt > 1);
    assert_eq!(three.renew(&lease).await.0, 200);
    assert_eq!(three.start(&lease).await.0, 200);
    assert_eq!(three.renew(&lease).await.0, 200);
    let plain = kproof(100);
    let pass = uploaded(&plain, &plain, BlobEncoding::Identity);
    let answer = three.submit(&lease, pass, &[(PART_KPROOF, &plain)]).await;
    assert_eq!(answer.0, 200, "{:?}", code(&answer));
    assert_eq!(rig.state("r1"), InternalJobState::VerifyingCentral);
}

#[tokio::test]
async fn overlapping_claims_respect_the_negotiated_last_slot() {
    let rig = rig().await;
    let node = rig.node(1).await;
    let report = CapacityReport {
        configured_slots: 2,
        effective_slots: 1,
        active_slots: 0,
        available_slots: 1,
        capabilities: [DRAFT_CAPABILITY.to_owned()].into(),
        toolchains: [TOOLCHAIN.to_owned()].into(),
        private_packs: false,
        capacity_reason: "ok".into(),
    };
    let (answer, accepted) = node.heartbeat_report(false, Some(&report)).await;
    assert_eq!(answer.0, 200);
    assert_eq!(accepted.as_deref(), Some(ACCEPT_CAPACITY_REPORT_VALUE));
    for id in ["first", "second"] {
        rig.enqueue_as(
            lean_payload(id, DRAFT_CAPABILITY, GOOD),
            JobSchedule::default(),
        );
    }
    let (a, b) = tokio::join!(
        node.claim_for(2, DRAFT_CAPABILITY),
        node.claim_for(2, DRAFT_CAPABILITY),
    );
    assert!(matches!((a.0, b.0), (200, 204) | (204, 200)));
    assert_eq!(rig.store.active_leases(&node.worker_id, now_ms()), Ok(1));
    assert_eq!(
        rig.store.lane_stats("L1", now_ms()).unwrap().draft.queued,
        1
    );
    rig.shutdown().await;
}
