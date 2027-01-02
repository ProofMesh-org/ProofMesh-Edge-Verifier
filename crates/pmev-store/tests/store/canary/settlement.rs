#[test]
fn a_report_waits_for_its_judgement_across_restarts() {
    let f = Fixture::new();
    give(&f, "c", "a");
    let lease = run(&f, "c", "a", T0);
    let early = f.store.settle_canary("c", T0, |_| panic!("no result yet"));
    assert!(matches!(early, Err(StoreError::VerdictNotPermitted(_))));
    f.submit(&lease, kproof(), T0).unwrap();
    let f = f.reopen();
    f.store.reap_expired(T0 + 1_000 * TTL, 10).unwrap();
    let reported = f.store.reported_canaries(10).unwrap();
    assert_eq!(
        reported,
        [ReportedCanary {
            canary_id: "c".into(),
            record: "record c".into(),
            worker_id: "a".into(),
            member_id: "member-a".into(),
            lane_id: LANE.into(),
            environment_id: "lean436".into(),
            is_draft_probe: false,
            is_formal_probe: false,
            kproof_sha256: Some(sha("kproof")),
            kproof_size_bytes: Some(10),
            submitted_at_ms: T0,
            lease_issued_at_ms: T0,
            lease: lease.lease_ref(),
            outcome: Outcome::Passed,
        }]
    );
    let state = outstanding(&f, "a").unwrap().state;
    assert_eq!(state, InternalJobState::VerifyingCentral);

    let judged = f.store.settle_canary("c", T0, |trust| {
        trust.canary_passed += 1;
        trust.canary_due = false;
        trust.state = TrustState::Active;
        None
    });
    assert_eq!(judged, Ok(true));
    let again = f.store.settle_canary("c", T0, |_| panic!("judged twice"));
    assert_eq!(again, Ok(false));
    let trust = f.store.worker("a").unwrap().unwrap();
    assert_eq!((trust.canary_passed, trust.canary_due), (1, false));
    assert_eq!(trust.trust_state, TrustState::Active);
    assert_eq!(f.store.reported_canaries(10).unwrap(), []);
    assert_eq!(outstanding(&f, "a"), None);
    let old = f.store.find_lease(&lease.lease_id).unwrap().unwrap();
    assert!(old.canary, "finished leases can still be found");
}

#[test]
fn a_conviction_takes_everything_unverified_from_the_worker() {
    let f = Fixture::new();
    give(&f, "c", "a");
    f.enqueue("submitted");
    let submitted = f.run("a", T0);
    f.submit(&submitted, kproof(), T0).unwrap();
    f.enqueue("running");
    let running = f.run("a", T0);
    let lease = run(&f, "c", "a", T0);
    f.submit(&lease, kproof(), T0).unwrap();
    assert_eq!(f.store.pending_verifications(None, 10).unwrap().len(), 1);

    assert_eq!(convict(&f, "c", "a"), Ok(true));
    assert_eq!(convict(&f, "c", "a"), Ok(false), "counted once");
    let worker = f.store.worker("a").unwrap().unwrap();
    assert_eq!(worker.trust_state, TrustState::Quarantined);
    assert_eq!(worker.quarantined_by.as_deref(), Some("c"));
    assert_eq!((worker.canary_failed, worker.canary_due), (1, false));
    let due = f.store.due_quarantine_reports(T0, 10).unwrap();
    assert_eq!(due.len(), 1);

    // Both real jobs are back, and neither lost an attempt.
    assert_eq!(f.store.pending_verifications(None, 10).unwrap(), []);
    for (id, old) in [("submitted", &submitted), ("running", &running)] {
        let view = f.store.job_status(LANE, id).unwrap().unwrap().view;
        assert_eq!((view.state, view.attempts), (JobState::Queued, 0), "{id}");
        stale(f.settle(old, Outcome::Passed, None, T0));
    }
    for _ in 0..2 {
        let next = f.run("b", T0);
        assert_eq!((next.attempt, next.epoch), (1, 2));
        f.submit(&next, kproof(), T0).unwrap();
        f.settle(&next, Outcome::Passed, None, T0).unwrap();
    }
}

#[test]
fn a_bad_or_panicking_judge_changes_nothing() {
    let f = Fixture::new();
    give(&f, "c", "a");
    let lease = run(&f, "c", "a", T0);
    f.submit(&lease, kproof(), T0).unwrap();
    let before = f.store.worker("a").unwrap();
    // Quarantined without an order, an order against someone else, and a panic.
    let silent = f.store.settle_canary("c", T0, |trust| {
        trust.state = TrustState::Quarantined;
        None
    });
    assert!(matches!(silent, Err(StoreError::Invalid(_))), "{silent:?}");
    let other = f.store.settle_canary("c", T0, |trust| {
        trust.canary_failed += 1;
        Some(order("b"))
    });
    assert!(matches!(other, Err(StoreError::Invalid(_))), "{other:?}");
    let panicked = f.store.settle_canary("c", T0, |trust| {
        trust.canary_failed += 1;
        panic!("judge failed")
    });
    assert_eq!(panicked, Err(StoreError::Panicked));
    assert_eq!(f.store.worker("a").unwrap(), before);
    assert_eq!(f.store.reported_canaries(10).unwrap().len(), 1);
    assert_eq!(convict(&f, "c", "a"), Ok(true), "the store still works");
}

#[test]
fn withdrawing_ends_the_lease() {
    let f = Fixture::new();
    give(&f, "c", "a");
    let lease = run(&f, "c", "a", T0);
    assert_eq!(f.store.conclude_canary("c", T0), Ok(true));
    assert_eq!(f.store.conclude_canary("c", T0), Ok(false));
    stale(f.submit(&lease, kproof(), T0));
    let judged = Arc::new(AtomicBool::new(false));
    let flag = judged.clone();
    let settled = f.store.settle_canary("c", T0, move |_| {
        flag.store(true, Ordering::SeqCst);
        None
    });
    assert_eq!(settled, Ok(false));
    assert!(!judged.load(Ordering::SeqCst));
    assert_eq!(outstanding(&f, "a"), None);
    insert(&f, "d");
    assert_eq!(f.store.conclude_canary("d", T0), Ok(true));
    assert_eq!(f.store.assign_canary("d", "a", T0), Ok(false));
    assert_eq!(
        f.store.conclude_canary("none", T0),
        Err(StoreError::UnknownJob)
    );
}

#[test]
fn a_wrong_conviction_can_be_undone_once() {
    for told in [false, true] {
        let f = Fixture::new();
        give(&f, "c", "a");
        let lease = run(&f, "c", "a", T0);
        f.submit(&lease, kproof(), T0).unwrap();
        convict(&f, "c", "a").unwrap();
        let report = f.store.due_quarantine_reports(T0, 10).unwrap()[0].report_id;
        if told {
            f.store.quarantine_report_done(report, T0).unwrap();
        }
        assert_eq!(f.store.rescind_quarantine("a", "other", T0), Ok(None));
        assert_eq!(
            f.store.rescind_quarantine("a", "c", T0),
            Ok(Some(RescindOutcome {
                host_may_know: told
            }))
        );
        assert_eq!(f.store.rescind_quarantine("a", "c", T0), Ok(None));
        let worker = f.store.worker("a").unwrap().unwrap();
        assert_eq!(worker.trust_state, TrustState::Probation);
        assert_eq!((worker.canary_failed, worker.canary_due), (0, true));
        assert_eq!(worker.quarantined_by, None);
        assert_eq!(f.store.due_quarantine_reports(T0, 10).unwrap(), []);
        f.enqueue("r");
        f.claim("a", T0);
    }
}

#[test]
fn a_quarantine_for_another_reason_is_not_undone_by_a_canary() {
    let f = Fixture::new();
    give(&f, "c", "a");
    let lease = run(&f, "c", "a", T0);
    f.submit(&lease, kproof(), T0).unwrap();
    f.store.quarantine_worker(order("a"), T0).unwrap();
    assert_eq!(convict(&f, "c", "a"), Ok(false), "its canary went with it");
    assert_eq!(f.store.rescind_quarantine("a", "c", T0), Ok(None));
    let worker = f.store.worker("a").unwrap().unwrap();
    assert_eq!(worker.trust_state, TrustState::Quarantined);
}
