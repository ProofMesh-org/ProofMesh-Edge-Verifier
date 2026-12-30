async fn fill_pending_certificates(rig: &Rig, node: &Node<'_>) -> Vec<String> {
    let plain = kproof(100);
    let mut leases = Vec::new();
    for n in 0..4 {
        rig.enqueue(&format!("u{n}"));
        let lease = node.begin().await;
        let pass = uploaded(&plain, &plain, BlobEncoding::Identity);
        let answer = node.submit(&lease, pass, &[(PART_KPROOF, &plain)]).await;
        assert_eq!(answer.0, 200, "{:?}", code(&answer));
        leases.push(lease.lease_id);
    }
    leases
}

async fn release_during_poll(
    node: &Node<'_>,
    request: &ClaimRequest,
    release: impl FnOnce(),
) -> Duration {
    let began = Instant::now();
    assert!(!node.rig.metrics.formal_limited("member-1"));
    let (answer, ()) = tokio::join!(
        tokio::time::timeout(Duration::from_secs(5), node.json(PATH_CLAIM, request)),
        async {
            node.rig
                .eventually("formal limit", |r| r.metrics.formal_limited("member-1"))
                .await;
            release();
        }
    );
    assert_eq!(answer.expect("stuck at the old cap").0, 204);
    assert!(node.rig.metrics.formal_limited("member-1"));
    began.elapsed()
}

#[tokio::test]
async fn pending_certificates_release_only_ends_the_old_poll() {
    for mixed in [false, true] {
        let rig = rig().await;
        let node = rig.node(1).await;
        let leases = fill_pending_certificates(&rig, &node).await;
        rig.enqueue("waiting");
        let mut request = claim_request(&node.worker_id, 25, "lean4:l1");
        if mixed {
            request.capabilities.insert(DRAFT_CAPABILITY.into());
        }
        let elapsed =
            release_during_poll(&node, &request, || settle_passed(&rig, &leases[0])).await;
        assert!(elapsed >= Duration::from_millis(900));
        assert_eq!(rig.state("waiting"), InternalJobState::Queued);
        assert_eq!(rig.behind(&lease_of(&node.claim().await)).0, "waiting");
        assert!(!rig.metrics.formal_limited("member-1"));
    }
}

#[tokio::test]
async fn pending_certificates_release_ignores_draft_only_polls() {
    let rig = rig().await;
    let node = rig.node(1).await;
    let leases = fill_pending_certificates(&rig, &node).await;
    let request = claim_request(&node.worker_id, 2, DRAFT_CAPABILITY);
    let elapsed = release_during_poll(&node, &request, || settle_passed(&rig, &leases[0])).await;
    assert!(elapsed >= Duration::from_millis(1900));
}

#[tokio::test]
async fn pending_certificates_mixed_poll_still_replaces_and_takes_drafts() {
    let rig = rig().await;
    let node = rig.node(1).await;
    fill_pending_certificates(&rig, &node).await;
    rig.enqueue("waiting");
    let mut request = claim_request(&node.worker_id, 25, "lean4:l1");
    request.capabilities.insert(DRAFT_CAPABILITY.into());
    let (old, new) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(
            async {
                let old = node.json(PATH_CLAIM, &request).await;
                // The replacement must remain in the queue across its first recheck.
                tokio::time::sleep(Duration::from_millis(1500)).await;
                let draft = lean_payload("draft", DRAFT_CAPABILITY, GOOD);
                rig.enqueue_as(draft, JobSchedule::default());
                old
            },
            async {
                rig.eventually("formal limit", |r| r.metrics.formal_limited("member-1"))
                    .await;
                node.json(PATH_CLAIM, &request).await
            }
        )
    })
    .await
    .expect("old waiter revived or draft missed");
    assert_eq!(old.0, 204);
    assert_eq!(new.0, 200);
    let assignment = ClaimAssignment::decode(&new.1).unwrap();
    assert_eq!(rig.behind(&lease_of(&assignment)).0, "draft");
    assert_eq!(rig.state("waiting"), InternalJobState::Queued);
    assert_eq!(rig.store.active_leases(&node.worker_id, now_ms()), Ok(1));
}

#[tokio::test]
async fn pending_unverified_certificates_cap_pauses_untrusted_formal_claims_only() {
    let central = |c: &mut EdgeConfig| c.central_members = ["member-2".to_owned()].into();
    let rig = rig_with(EdgeHooks::default(), central).await;
    let (untrusted, trusted_center) = (rig.node(1).await, rig.node(2).await);
    let capacity = CapacityReport {
        configured_slots: 2,
        effective_slots: 2,
        active_slots: 0,
        available_slots: 2,
        capabilities: ["lean4:l1".to_owned(), DRAFT_CAPABILITY.to_owned()].into(),
        toolchains: [TOOLCHAIN.to_owned()].into(),
        private_packs: false,
        capacity_reason: "ok".into(),
    };
    let (heartbeat, accepted) = untrusted.heartbeat_report(false, Some(&capacity)).await;
    assert_eq!(heartbeat.0, 200);
    assert_eq!(accepted.as_deref(), Some(ACCEPT_CAPACITY_REPORT_VALUE));
    let plain = kproof(100);

    // 1. Untrusted member-1 uploads 4 unverified certificates (without center review).
    fill_pending_certificates(&rig, &untrusted).await;
    rig.enqueue("u4");
    assert_eq!(rig.store.pending_certificates("member-1"), Ok(4));

    // 5th formal claim from untrusted member-1 MUST be paused (MAX_PENDING_CERTS_PER_MEMBER = 4).
    assert_eq!(untrusted.claim_for(1, "lean4:l1").await.0, 204);
    assert!(rig.metrics.formal_limited("member-1"));

    // Drafts remain available for member-1.
    let draft = lean_payload("u-draft", DRAFT_CAPABILITY, GOOD);
    rig.enqueue_as(draft, JobSchedule::default());
    assert_eq!(untrusted.claim_for(5, DRAFT_CAPABILITY).await.0, 200);
    assert!(rig.metrics.formal_limited("member-1"));
    let (heartbeat, _) = untrusted.heartbeat_report(false, Some(&capacity)).await;
    assert_eq!(heartbeat.0, 200);
    assert!(rig.metrics.formal_limited("member-1"));

    // 2. Trusted central member-2 is NEVER capped even past 4 pending unverified certs.
    for n in 0..5 {
        rig.enqueue(&format!("c{n}"));
    }
    for _ in 0..5 {
        let lease = trusted_center.begin().await;
        let pass = uploaded(&plain, &plain, BlobEncoding::Identity);
        let answer = trusted_center
            .submit(&lease, pass, &[(PART_KPROOF, &plain)])
            .await;
        assert_eq!(answer.0, 200, "{:?}", code(&answer));
    }
    assert_eq!(rig.store.pending_certificates("member-2"), Ok(5));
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

#[tokio::test]
async fn adaptive_donor_pending_cert_cap_4_quadrants_and_first_offense_breaker() {
    async fn register_32core(rig: &Rig, number: u8) -> Node<'_> {
        let node = rig.stranger(number, "trusted_verifier");
        let mut hb = heartbeat(&node.worker_id, true);
        hb.profile.as_mut().unwrap().cpu_logical_cores = 32;
        assert_eq!(node.json(PATH_HEARTBEAT, &hb).await.0, 200);
        node
    }

    let rig = rig().await;
    let plain = kproof(100);

    // Quadrant 1: Brand-new 32-core Sybil (0 verified accepted certs) stays pinned at 4.
    let donor = register_32core(&rig, 1).await;
    for n in 0..5 {
        rig.enqueue(&format!("syb-{n}"));
    }
    let mut syb_leases = Vec::new();
    for _ in 0..4 {
        let lease = donor.begin().await;
        let pass = uploaded(&plain, &plain, BlobEncoding::Identity);
        assert_eq!(
            donor.submit(&lease, pass, &[(PART_KPROOF, &plain)]).await.0,
            200
        );
        syb_leases.push(lease.lease_id);
    }
    assert_eq!(donor.claim_for(1, "lean4:l1").await.0, 204);

    // Quadrant 2: Settle those 4 + 6 more (total = 10 centrally-verified accepted formal certs).
    // Clean 32-core donor (slots = 16) MUST expand cap to `clamp(16 * 2, 4, 16) = 16`.
    for lid in &syb_leases {
        settle_passed(&rig, lid);
    }
    for n in 0..6 {
        rig.enqueue(&format!("warm-{n}"));
        let lease = donor.begin().await;
        let pass = uploaded(&plain, &plain, BlobEncoding::Identity);
        assert_eq!(
            donor.submit(&lease, pass, &[(PART_KPROOF, &plain)]).await.0,
            200
        );
        settle_passed(&rig, &lease.lease_id);
    }
    // Drain the 1 remaining queued job `syb-4` first so the queue is empty and clean.
    let extra = donor.begin().await;
    let pass = uploaded(&plain, &plain, BlobEncoding::Identity);
    assert_eq!(
        donor.submit(&extra, pass, &[(PART_KPROOF, &plain)]).await.0,
        200
    );
    settle_passed(&rig, &extra.lease_id);

    for n in 0..17 {
        rig.enqueue(&format!("burst-{n}"));
    }
    let mut burst_leases = Vec::new();
    for _ in 0..16 {
        let lease = donor.begin().await;
        let pass = uploaded(&plain, &plain, BlobEncoding::Identity);
        assert_eq!(
            donor.submit(&lease, pass, &[(PART_KPROOF, &plain)]).await.0,
            200
        );
        burst_leases.push(lease.lease_id);
    }
    assert_eq!(rig.store.pending_certificates("member-1"), Ok(16));

    // Quadrant 3: First-offense circuit-breaker — rejecting 1 forged cert immediately drops
    // the donor's cap back from 16 to 4 (even after draining pending certs down to 4).
    let bad = rig
        .store
        .find_lease(&burst_leases[0])
        .unwrap()
        .unwrap()
        .lease;
    // Only the 17th poll ends when the count falls to 15. A new claim must apply the new cap.
    let request = claim_request(&donor.worker_id, 25, "lean4:l1");
    release_during_poll(&donor, &request, || {
        rig.store
            .reject_evidence(&bad.lease_ref(), &donor.worker_id, "forged", now_ms())
            .unwrap();
    })
    .await;
    assert_eq!(rig.store.pending_certificates("member-1"), Ok(15));
    assert_eq!(donor.claim_for(1, "lean4:l1").await.0, 204);
    for lid in &burst_leases[1..12] {
        settle_passed(&rig, lid);
    }
    assert_eq!(rig.store.pending_certificates("member-1"), Ok(4));
    assert_eq!(rig.store.invalid_certificates("member-1", 0), Ok(1));
    assert_eq!(
        donor.claim_for(1, "lean4:l1").await.0,
        204,
        "first invalid cert must immediately trip circuit-breaker back to cap = 4"
    );

    // Quadrant 4: Cooldown / slow-lane member (0 invalid certs, 10 accepted certs, 32 cores,
    // but 1 unconfirmed timeout awaiting center adjudication) MUST stay pinned at cap = 4.
    let cooldown = register_32core(&rig, 2).await;
    // Drain the 2 leftover jobs (`burst-16` + rejected `burst-0`) via `cooldown` first.
    for _ in 0..2 {
        let lease = cooldown.begin().await;
        let pass = uploaded(&plain, &plain, BlobEncoding::Identity);
        assert_eq!(
            cooldown
                .submit(&lease, pass, &[(PART_KPROOF, &plain)])
                .await
                .0,
            200
        );
        settle_passed(&rig, &lease.lease_id);
    }
    for n in 0..8 {
        rig.enqueue(&format!("cd-ok-{n}"));
        let lease = cooldown.begin().await;
        let pass = uploaded(&plain, &plain, BlobEncoding::Identity);
        assert_eq!(
            cooldown
                .submit(&lease, pass, &[(PART_KPROOF, &plain)])
                .await
                .0,
            200
        );
        settle_passed(&rig, &lease.lease_id);
    }
    assert_eq!(
        rig.store
            .has_verified_accepted_certificates("member-2", 0, 10),
        Ok(true)
    );
    // Inject 1 wall-clock-elapsed unconfirmed timeout (timeout_secs = 1 -> >= 900 ms elapsed).
    let to_sched = JobSchedule {
        timeout_secs: 1,
        ..JobSchedule::default()
    };
    rig.enqueue_as(lean_payload("cd-to", "lean4:l1", GOOD), to_sched);
    let to_lease = cooldown.begin().await;
    let to_real = rig
        .store
        .find_lease(&to_lease.lease_id)
        .unwrap()
        .unwrap()
        .lease;
    rig.store
        .submit(
            pmev_store::Submission {
                lease: to_real.lease_ref(),
                worker_id: cooldown.worker_id.clone(),
                digest: sha(b"cd-timeout"),
                report: WorkerReport::InfraFault {
                    failure_class: FailureClass::Timeout,
                    detail: Some("timed out".into()),
                },
            },
            now_ms() + 1_000,
        )
        .unwrap();
    assert_eq!(
        rig.store
            .member_fault_status("member-2", 0, 5)
            .unwrap()
            .unconfirmed_timeouts,
        1
    );
    // Cooldown member may upload up to base cap 4, and MUST pause on the 5th.
    for n in 0..5 {
        rig.enqueue(&format!("cd-pend-{n}"));
    }
    for _ in 0..4 {
        let lease = cooldown.begin().await;
        let pass = uploaded(&plain, &plain, BlobEncoding::Identity);
        assert_eq!(
            cooldown
                .submit(&lease, pass, &[(PART_KPROOF, &plain)])
                .await
                .0,
            200
        );
    }
    assert_eq!(rig.store.pending_certificates("member-2"), Ok(4));
    assert_eq!(
        cooldown.claim_for(1, "lean4:l1").await.0,
        204,
        "member in cooldown watch must NOT receive adaptive expansion"
    );
}
