#[tokio::test]
async fn frequent_faults_pause_formal_work_but_not_for_the_center() {
    let faults = |count| format!("pmev_members_without_formal_jobs{{reason=\"faults\"}} {count}\n");
    let central = |c: &mut EdgeConfig| c.central_members = ["member-2".to_owned()].into();
    let rig = rig_with(EdgeHooks::default(), central).await;
    let (node, center) = (rig.node(1).await, rig.node(2).await);
    for (who, member, limited) in [(&node, "member-1", true), (&center, "member-2", false)] {
        let mut runs = 0;
        loop {
            let recent = rig.store.member_faults(member, 0).unwrap();
            assert_eq!((recent.runs, recent.faults), (runs, runs));
            if fault_rate_exceeded(recent.runs, recent.faults) {
                break;
            }
            // A pause that comes early shows up here as a missing job.
            rig.enqueue(&format!("{member}-{runs}"));
            let lease = who.begin().await;
            let fault = EdgeResult::InfraFault(InfraFaultReport {
                failure_class: FailureClass::Environment,
                detail: None,
            });
            assert_eq!(who.submit(&lease, fault, &[]).await.0, 200);
            runs += 1;
        }
        assert!(runs > 1);
        let fresh = format!("{member}-fresh");
        rig.enqueue(&fresh);
        let expected = if limited { 204 } else { 200 };
        let answer = who.claim_for(1, "lean4:l1").await;
        assert_eq!(answer.0, expected, "{member}");
        assert!(rig.rendered().contains(&faults(1)), "{}", rig.rendered());
    }
}

#[tokio::test]
async fn repeated_invalid_certificates_pause_formal_work() {
    let limited = |count| {
        format!("pmev_members_without_formal_jobs{{reason=\"invalid_certificates\"}} {count}\n")
    };
    let rig = rig().await;
    let (node, other) = (rig.node(1).await, rig.node(2).await);
    for n in 0..4 {
        rig.enqueue(&format!("r{n}"));
    }
    let plain = kproof(100);
    for _ in 0..3 {
        let lease = node.begin().await;
        let pass = uploaded(&plain, &plain, BlobEncoding::Identity);
        let answer = node.submit(&lease, pass, &[(PART_KPROOF, &plain)]).await;
        assert_eq!(answer.0, 200, "{:?}", code(&answer));
        let real = rig
            .store
            .find_lease(&lease.lease_id)
            .unwrap()
            .unwrap()
            .lease;
        rig.store
            .reject_evidence(&real.lease_ref(), &node.worker_id, "forged", now_ms())
            .unwrap();
    }
    assert!(rig.rendered().contains(&limited(0)));
    // A fourth job waits, but not for this member.
    assert_eq!(node.claim_for(1, "lean4:l1").await.0, 204);
    assert!(rig.rendered().contains(&limited(1)), "{}", rig.rendered());
    assert_eq!(other.claim_for(5, "lean4:l1").await.0, 200);
    // Drafts prove nothing and stay available.
    let draft = lean_payload("draft", DRAFT_CAPABILITY, GOOD);
    rig.enqueue_as(draft, JobSchedule::default());
    assert_eq!(node.claim_for(5, DRAFT_CAPABILITY).await.0, 200);
}

#[tokio::test]
async fn grayhat_40pct_dropper_loses_w8_cap_on_first_fault_and_is_paused_by_d33() {
    async fn register_32core(rig: &Rig, number: u8) -> Node<'_> {
        let node = rig.stranger(number, "trusted_verifier");
        let mut hb = heartbeat(&node.worker_id, true);
        hb.profile.as_mut().unwrap().cpu_logical_cores = 32;
        assert_eq!(node.json(PATH_HEARTBEAT, &hb).await.0, 200);
        node
    }
    fn settle_passed(rig: &Rig, lease_id: &str) {
        let real = rig.store.find_lease(lease_id).unwrap().unwrap().lease;
        let job = rig.store.job("L1", &real.request_id).unwrap().unwrap();
        let receipt = Receipt::from_request_and_lease(
            &job.request,
            &real.execution_lease(),
            Outcome::Passed,
            None,
            true,
            None,
        );
        let verdict = Verdict::Signed(signer(&rig.dir).sign(&receipt).unwrap());
        rig.store
            .complete(&real.lease_ref(), &real.worker_id, verdict, now_ms())
            .unwrap();
    }

    let rig = rig().await;
    let plain = kproof(100);
    let gray = register_32core(&rig, 1).await;
    let honest = rig.node(2).await;

    // 1. Warm gray-hat 32-core donor with 10 clean passes so it initially earns W8 cap = 16.
    for n in 0..10 {
        rig.enqueue(&format!("gh-warm-{n}"));
        let lease = gray.begin().await;
        let pass = uploaded(&plain, &plain, BlobEncoding::Identity);
        assert_eq!(
            gray.submit(&lease, pass, &[(PART_KPROOF, &plain)]).await.0,
            200
        );
        settle_passed(&rig, &lease.lease_id);
    }

    // 2. First countable fault (`faults = 1 < 5`): MUST immediately revoke W8 cap back to 4
    //    without banning formal claims below 4 pending certs.
    rig.enqueue("gh-fault-0");
    let f0 = gray.begin().await;
    let fault = EdgeResult::InfraFault(InfraFaultReport {
        failure_class: FailureClass::Environment,
        detail: None,
    });
    assert_eq!(gray.submit(&f0, fault, &[]).await.0, 200);

    for n in 0..5 {
        rig.enqueue(&format!("gh-pend-{n}"));
    }
    let mut pend_ids = Vec::new();
    for _ in 0..4 {
        let lease = gray.begin().await;
        let pass = uploaded(&plain, &plain, BlobEncoding::Identity);
        assert_eq!(
            gray.submit(&lease, pass, &[(PART_KPROOF, &plain)]).await.0,
            200
        );
        pend_ids.push(lease.lease_id);
    }
    assert_eq!(rig.store.pending_certificates("member-1"), Ok(4));
    assert_eq!(
        gray.claim_for(1, "lean4:l1").await.0,
        204,
        "1st countable fault must immediately strip W8 adaptive cap back to 4"
    );
    for lid in &pend_ids {
        settle_passed(&rig, lid);
    }

    // 3. Push gray-hat from 1/15 to 6/20 (30.0% fault rate: strictly inside the 25%..50% band
    //    that escaped the old >=50% threshold) -> hardened D33 MUST pause formal work!
    for k in 1..=4 {
        rig.enqueue(&format!("gh-fault-{k}"));
        let fk = gray.begin().await;
        let fault = EdgeResult::InfraFault(InfraFaultReport {
            failure_class: FailureClass::Environment,
            detail: None,
        });
        assert_eq!(gray.submit(&fk, fault, &[]).await.0, 200);
    }
    let recent = rig.store.member_faults("member-1", 0).unwrap();
    assert_eq!(recent.faults, 5);
    assert!(
        recent.faults * 4 > recent.runs && recent.faults * 2 < recent.runs,
        "must sit strictly in the 25%..50% gray-hat band: {recent:?}"
    );
    rig.enqueue("gh-after-ban");
    assert_eq!(
        gray.claim_for(1, "lean4:l1").await.0,
        204,
        "gray-hat in 25%..50% fault band MUST be paused by hardened D33"
    );

    // 4. Honest co-located worker (`member-2`) with 1 transient fault (<5) suffers 0 false ban.
    let hf = honest.begin().await;
    let fault = EdgeResult::InfraFault(InfraFaultReport {
        failure_class: FailureClass::Environment,
        detail: None,
    });
    assert_eq!(honest.submit(&hf, fault, &[]).await.0, 200);
    rig.enqueue("honest-still-ok");
    assert_eq!(
        honest.claim_for(1, "lean4:l1").await.0,
        200,
        "honest worker with 1 transient fault must continue receiving formal work"
    );
}

#[tokio::test]
async fn central_member_keeps_formal_claims_past_invalid_certificate_threshold() {
    let central = |c: &mut EdgeConfig| c.central_members = ["member-1".to_owned()].into();
    let rig = rig_with(EdgeHooks::default(), central).await;
    let center = rig.node(1).await;
    for n in 0..4 {
        rig.enqueue(&format!("c{n}"));
    }
    let plain = kproof(100);
    for _ in 0..3 {
        let lease = center.begin().await;
        let pass = uploaded(&plain, &plain, BlobEncoding::Identity);
        let answer = center.submit(&lease, pass, &[(PART_KPROOF, &plain)]).await;
        assert_eq!(answer.0, 200, "{:?}", code(&answer));
        let real = rig
            .store
            .find_lease(&lease.lease_id)
            .unwrap()
            .unwrap()
            .lease;
        rig.store
            .reject_evidence(&real.lease_ref(), &center.worker_id, "bad-file", now_ms())
            .unwrap();
    }
    assert_eq!(rig.store.invalid_certificates("member-1", 0), Ok(3));
    // Central member MUST NOT be locked out of formal claims after 3 invalid certificates.
    assert_eq!(center.claim_for(5, "lean4:l1").await.0, 200);
}
