#[test]
fn pending_certificates_cap_and_reject_evidence_unified_blame() {
    let f = Fixture::new();
    // Register a second worker under the SAME member ("member-a") to prove
    // `pending_certificates` aggregates across Sybil workers of the same member.
    let mut a2 = profile("a2", MemoryTier::T1_16G);
    a2.member_id = "MEMBER-A".into();
    f.store.register_worker(a2, T0).unwrap();

    for id in ["p1", "p2", "p3"] {
        f.enqueue(id);
    }
    let l1 = f.run("a", T0);
    f.submit(&l1, kproof(), T0 + 1_000).unwrap();
    let l2 = f.run("a2", T0 + 1_001);
    f.submit(&l2, kproof(), T0 + 2_000).unwrap();
    assert_eq!(f.store.pending_certificates("member-a"), Ok(2));
    assert_eq!(f.store.pending_certificates("member-b"), Ok(0));

    // Rejecting one forged certificate both decrements `pending_certificates` and records
    // unified D33 blame (`fault = 1`), closing hybrid split-budget evasion while leaving
    // the job's authoritative attempt count untouched (`0`).
    f.store
        .reject_evidence(&l1.lease_ref(), "a", "forged proof", T0 + 3_000)
        .unwrap();
    assert_eq!(f.store.pending_certificates("member-a"), Ok(1));
    assert_eq!(f.store.invalid_certificates("member-a", 0), Ok(1));
    assert_eq!(f.attempts("p1"), 0);
    assert_eq!(
        f.store.member_faults("member-a", 0),
        Ok(MemberFaults { runs: 2, faults: 1 }),
        "reject_evidence must set fault = 1 so forged certs count toward D33"
    );

    // Settling the remaining certificate clears pending count to 0.
    f.settle(&l2, Outcome::Passed, None, T0 + 4_000).unwrap();
    assert_eq!(f.store.pending_certificates("member-a"), Ok(0));
}

#[test]
fn verified_accepted_certificates_enforces_exact_threshold_window_and_exclusions() {
    let f = Fixture::new();
    let mut a2 = profile("a2", MemoryTier::T1_16G);
    a2.member_id = "MEMBER-A".into();
    f.store.register_worker(a2, T0).unwrap();

    // 1. Draft passes and pending/unverified or rejected formal certs must NOT count.
    for i in 0..4 {
        let id = format!("draft-{i}");
        f.store.enqueue(job(&id, DRAFT), T0 + i).unwrap();
        let l = f.run("a", T0 + i);
        f.submit(&l, WorkerReport::DraftPassed { detail: None }, T0 + i + 100)
            .unwrap();
    }
    f.enqueue("pending-only");
    let lp = f.run("a", T0 + 500);
    f.submit(&lp, kproof(), T0 + 600).unwrap();
    f.enqueue("rejected-cert");
    let lr = f.run("a", T0 + 700);
    f.submit(&lr, kproof(), T0 + 800).unwrap();
    f.store
        .reject_evidence(&lr.lease_ref(), "a", "forged", T0 + 900)
        .unwrap();
    assert_eq!(
        f.store
            .has_verified_accepted_certificates("member-a", T0, 1),
        Ok(false)
    );

    // 2. Complete 9 accepted formal certs across workers `a` and `a2` (still below 10).
    for i in 0..9u64 {
        let id = format!("ok-{i}");
        f.enqueue(&id);
        let worker = if i % 2 == 0 { "a" } else { "a2" };
        let l = f.run(worker, T0 + 10_000 + i * 1_000);
        f.submit(&l, kproof(), T0 + 10_100 + i * 1_000).unwrap();
        f.settle(&l, Outcome::Passed, None, T0 + 10_200 + i * 1_000)
            .unwrap();
    }
    assert_eq!(
        f.store
            .has_verified_accepted_certificates("member-a", T0, 10),
        Ok(false),
        "9 accepted certificates must stay below threshold 10"
    );
    assert_eq!(
        f.store
            .has_verified_accepted_certificates("MEMBER-A", T0, 9),
        Ok(true)
    );

    // 3. 10th accepted formal cert crosses the threshold; aging out the first drops it back.
    f.enqueue("ok-9");
    let l10 = f.run("a", T0 + 20_000);
    f.submit(&l10, kproof(), T0 + 20_100).unwrap();
    f.settle(&l10, Outcome::Passed, None, T0 + 20_200).unwrap();
    assert_eq!(
        f.store
            .has_verified_accepted_certificates("member-a", T0, 10),
        Ok(true)
    );
    assert_eq!(
        f.store
            .has_verified_accepted_certificates("member-a", T0 + 10_500, 10),
        Ok(false),
        "oldest cert aged outside window must drop count back below 10"
    );
}
