use super::*;

#[test]
fn round_robin_fairness_interleaves_members_on_single_thread() {
    let mut center = Center::new();
    center.attach_with_threads(1);
    center.wait_ready();

    // Deliver 3 certificates from member-a first, then 2 from member-b.
    for id in ["a1", "a2", "a3"] {
        center.enqueue(id);
        assert!(center.deliver("a", id, PROOF));
    }
    for id in ["b1", "b2"] {
        center.enqueue(id);
        assert!(center.deliver("b", id, PROOF));
    }

    let mut dispatched_members = Vec::new();
    for step in 0..5 {
        center.review.pass().unwrap();
        let active: Vec<(String, String)> = lock(&center.review.state)
            .reviewing
            .iter()
            .map(|(req, work)| (req.clone(), work.member_id.clone()))
            .collect();
        assert_eq!(active.len(), 1, "step {step}: {active:?}");
        dispatched_members.push(active[0].1.clone());

        let deadline = Instant::now() + Duration::from_secs(30);
        while lock(&center.review.inbox.results).is_empty() {
            assert!(Instant::now() < deadline, "step {step} never finished");
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    // Record the final result.
    center.review.pass().unwrap();
    for id in ["a1", "a2", "a3", "b1", "b2"] {
        assert_eq!(center.state(id), COMPLETED, "{id}");
    }
    // Strict member alternation: A, B, A, B, A instead of A, A, A, B, B.
    assert_eq!(
        dispatched_members,
        vec!["member-a", "member-b", "member-a", "member-b", "member-a"]
    );
}

#[test]
fn slow_member_does_not_starve_other_member_with_multiple_threads() {
    let mut center = Center::new();
    // Add a second worker belonging to the SAME member (mixed case to test normalization).
    center
        .store
        .register_worker(
            WorkerProfile {
                worker_id: "worker-a2".into(),
                member_id: "MEMBER-A".into(),
                display_name: None,
                memory_tier: MemoryTier::T1_16G,
                total_ram_mb: 16_384,
                sandbox_cap_ram_mb: 8_192,
                zram_cap_mb: 0,
                cpu_logical_cores: 8,
                nat_type: NatType::Cone,
                uplink_kbps: 20_000,
                isp_region_tag: "test".into(),
                iroh_node_id: None,
            },
            now_ms(),
        )
        .unwrap();

    center.attach_with_threads(2);
    center.wait_ready();

    // Hold sieve so member-a's first certificate stays active on thread 1.
    let hold = center.sieve.dir.path().join("hold");
    fs::write(&hold, "").unwrap();

    center.enqueue("a1");
    assert!(center.deliver("a", "a1", PROOF));
    assert!(
        !center.review.pass().unwrap(),
        "the first certificate must not be waiting for kernel startup"
    );

    let deadline = Instant::now() + Duration::from_secs(30);
    while center.sieve.checks() < 1 {
        assert!(Instant::now() < deadline, "a1 never reached sieve");
        std::thread::sleep(Duration::from_millis(10));
    }

    // Queue a second certificate for member-a (via worker-a2 / MEMBER-A) and one for member-b.
    center.enqueue("a2");
    assert!(center.deliver("a2", "a2", PROOF));
    center.enqueue("b1");
    assert!(center.deliver("b", "b1", PROOF));

    // Even if the round-robin cursor currently favors member-a next, per_member_cap = 1
    // prevents member-a from taking the second thread while member-b is waiting.
    lock(&center.review.state)
        .last_member
        .insert("env-v1".into(), "member-b".into());

    center.review.pass().unwrap();
    let active: BTreeSet<String> = lock(&center.review.state)
        .reviewing
        .keys()
        .cloned()
        .collect();
    assert_eq!(
        active,
        BTreeSet::from(["a1".to_owned(), "b1".to_owned()]),
        "member-b must get the second thread instead of member-a's second cert"
    );

    // Release sieve and let all three finish cleanly.
    fs::remove_file(&hold).unwrap();
    center.until("all certificates complete", |c| {
        ["a1", "a2", "b1"].iter().all(|id| c.state(id) == COMPLETED)
    });
    for id in ["a1", "a2", "b1"] {
        assert_eq!(center.receipt(id).outcome, Outcome::Passed);
    }
}

#[test]
fn single_waiting_member_uses_all_threads_without_wasting_capacity() {
    let mut center = Center::new();
    center.attach_with_threads(2);
    center.wait_ready();

    let hold = center.sieve.dir.path().join("hold");
    fs::write(&hold, "").unwrap();

    for id in ["a1", "a2"] {
        center.enqueue(id);
        assert!(center.deliver("a", id, PROOF));
    }
    center.review.pass().unwrap();
    let active: BTreeSet<String> = lock(&center.review.state)
        .reviewing
        .keys()
        .cloned()
        .collect();
    assert_eq!(
        active,
        BTreeSet::from(["a1".to_owned(), "a2".to_owned()]),
        "solo waiting member should utilize all available review threads"
    );

    fs::remove_file(&hold).unwrap();
    center.until("both complete", |c| {
        ["a1", "a2"].iter().all(|id| c.state(id) == COMPLETED)
    });
}

#[test]
fn is_fast_certificate_treats_none_and_large_as_slow() {
    let make = |size: Option<u64>| PendingVerification {
        lane_id: "L1".into(),
        lease: JobLease {
            lease_id: "lease-0000000000000001".into(),
            request_id: "req".into(),
            worker_id: "worker-a".into(),
            epoch: 1,
            attempt: 1,
            acquired_at_ms: 1,
            expires_at_ms: 2,
        },
        reported_outcome: Outcome::Passed,
        reported_failure_class: None,
        reported_detail: None,
        kproof_sha256: Some(digest(PROOF)),
        kproof_size_bytes: size,
        mode: pmev_store::VerificationMode::KproofCentral,
        has_quorum: false,
    };
    assert!(!is_fast_certificate(&make(None)));
    assert!(is_fast_certificate(&make(Some(0))));
    assert!(is_fast_certificate(&make(Some(FAST_KPROOF_BYTES))));
    assert!(!is_fast_certificate(&make(Some(FAST_KPROOF_BYTES + 1))));
}

#[test]
fn wfq_7_to_1_prioritizes_small_certificates_without_starving_large_ones() {
    let mut center = Center::new();
    center.attach_with_threads(1);
    center.wait_ready();

    // Deliver a 2 MiB slow certificate FIRST, followed by 9 small (4 KiB) fast certificates.
    center.enqueue("slow-1");
    assert!(center.deliver_with_declared_size("a", "slow-1", PROOF, 2 * 1024 * 1024));
    for i in 1..=9 {
        let id = format!("f{i}");
        center.enqueue(&id);
        assert!(center.deliver_with_declared_size("a", &id, PROOF, 4 * 1024));
    }

    let mut dispatched = Vec::new();
    for step in 0..10 {
        center.review.pass().unwrap();
        let active: Vec<String> = lock(&center.review.state)
            .reviewing
            .keys()
            .cloned()
            .collect();
        assert_eq!(active.len(), 1, "step {step}: {active:?}");
        dispatched.push(active[0].clone());

        let deadline = Instant::now() + Duration::from_secs(30);
        while lock(&center.review.inbox.results).is_empty() {
            assert!(Instant::now() < deadline, "step {step} never finished");
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    center.review.pass().unwrap();

    // 7:1 WFQ: first 7 fast certs jump ahead of the 2 MiB slow cert, then slow-1 is
    // guaranteed slot 8 (zero starvation), followed by f8 and f9.
    assert_eq!(
        dispatched,
        vec!["f1", "f2", "f3", "f4", "f5", "f6", "f7", "slow-1", "f8", "f9"]
    );
    for id in dispatched {
        assert_eq!(center.state(&id), COMPLETED, "{id}");
    }
}

#[test]
fn suspect_member_loses_fast_lane_priority_to_honest_certificates() {
    let mut center = Center::new();
    center.attach_with_threads(1);
    center.wait_ready();

    // 1. member-a submits 1 worthless certificate -> rejected (invalid_certificates == 1).
    center.enqueue("bad-a");
    assert!(center.deliver("a", "bad-a", STATEMENTS));
    center.until("bad-a rejected", |c| c.state("bad-a") == QUEUED);
    assert_eq!(center.store.invalid_certificates("member-a", 0), Ok(1));

    // 2. Now suspect member-a delivers two tiny 4 KiB certs FIRST, followed by clean
    //    member-b delivering one tiny 4 KiB cert.
    for id in ["a-small-1", "a-small-2"] {
        center.enqueue(id);
        assert!(center.deliver_with_declared_size("a", id, PROOF, 4 * 1024));
    }
    center.enqueue("b-honest");
    assert!(center.deliver_with_declared_size("b", "b-honest", PROOF, 4 * 1024));

    let mut dispatched = Vec::new();
    for step in 0..3 {
        center.review.pass().unwrap();
        let active: Vec<String> = lock(&center.review.state)
            .reviewing
            .keys()
            .cloned()
            .collect();
        assert_eq!(active.len(), 1, "step {step}: {active:?}");
        dispatched.push(active[0].clone());

        let deadline = Instant::now() + Duration::from_secs(30);
        while lock(&center.review.inbox.results).is_empty() {
            assert!(Instant::now() < deadline, "step {step} never finished");
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    center.review.pass().unwrap();

    // Clean member-b's fast cert MUST jump ahead of suspect member-a's demoted certs,
    // while member-a's valid certs still complete in the slow lane (no starvation).
    assert_eq!(dispatched, vec!["b-honest", "a-small-1", "a-small-2"]);
    for id in dispatched {
        assert_eq!(center.state(&id), COMPLETED, "{id}");
    }
}

#[test]
fn central_member_is_exempt_from_suspect_slow_lane_demotion() {
    let mut center = Center::new();
    center.review.know_center(crate::edge_api::Center {
        members: ["member-center".to_owned()].into(),
        can_run: Box::new(|environment, _| environment == "env-v1"),
    });
    center.attach();
    center.enqueue("bad-evidence");
    assert!(center.deliver("center", "bad-evidence", STATEMENTS));
    center.until("bad evidence requeued", |c| {
        c.state("bad-evidence") == QUEUED
    });
    assert_eq!(center.store.invalid_certificates("member-center", 0), Ok(1));

    let mut cache = HashMap::new();
    assert!(
        !center
            .review
            .is_suspect_member(&mut cache, "member-center", now_ms())
            .unwrap(),
        "central members must never be demoted into the suspect slow lane"
    );
}
