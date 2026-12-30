#[test]
fn leases_that_never_started_cost_nothing() {
    let f = Fixture::new();
    f.enqueue("r");
    let mut now = T0;
    for _ in 0..5 {
        let lease = f.claim("a", now);
        assert_eq!(lease.attempt, 1);
        f.store.give_back(&lease.lease_ref(), "a", 10, now).unwrap();
        f.store.give_back(&lease.lease_ref(), "a", 10, now).unwrap();
        assert_eq!(f.try_claim("a", now + 9), None, "backing off");
        now += 10;
    }
    for _ in 0..5 {
        f.claim("b", now);
        now += TTL;
        assert_eq!(f.store.reap_expired(now, 10).unwrap().requeued.len(), 1);
        assert_eq!(f.try_claim("b", now), None, "backing off");
        // The whole member waits from the second time on, see decision D35.
        now += 600_000;
    }
    assert_eq!(f.attempts("r"), 0);
    assert_eq!(f.store.worker("b").unwrap().unwrap().unstarted_leases, 5);
    let lease = f.claim("a", now);
    f.store.decline(&lease.lease_ref(), "a", None, now).unwrap();
    assert_eq!(f.try_claim("a", now + 1_000 * TTL), None, "never again");
}

#[test]
fn a_lease_cannot_be_renewed_forever_without_a_start() {
    let options = StoreOptions {
        max_unstarted_ms: 2 * TTL,
        ..StoreOptions::default()
    };
    let f = Fixture::with(options);
    f.enqueue("r");
    let lease = f.claim("a", T0).lease_ref();
    let renew = |now| f.store.renew(&lease, "a", TTL, now);
    assert_eq!(renew(T0 + 50_000), Ok(T0 + 110_000));
    assert_eq!(renew(T0 + 100_000), Ok(T0 + 2 * TTL));
    stale(renew(T0 + 2 * TTL));
}

#[test]
fn a_run_cannot_be_renewed_past_its_timeout() {
    let options = StoreOptions {
        run_grace_ms: 1_000,
        ..StoreOptions::default()
    };
    let f = Fixture::with(options);
    let mut new = job("r", FORMAL);
    new.schedule.timeout_secs = 100;
    f.store.enqueue(new, T0).unwrap();
    let lease = f.claim("a", T0).lease_ref();
    let start = T0 + 5;
    assert_eq!(
        f.store.start(&lease, "a", 24 * 3_600_000, start),
        Ok(start + 101_000)
    );
    assert_eq!(f.store.active_leases("a", start), Ok(1));
    let renew = |now| f.store.renew(&lease, "a", TTL, now);
    assert_eq!(renew(start + 10_000), Ok(start + 70_000));
    assert_eq!(renew(start + 60_000), Ok(start + 101_000));
    stale(renew(start + 101_000));
    assert_eq!(f.store.active_leases("a", start + 101_000), Ok(0));
}

#[test]
fn memory_escalation_is_free_and_ends_at_the_top_tier() {
    let f = Fixture::new();
    let tiers = ["a", "m2", "m3", "m4"].into_iter().zip(MemoryTier::ALL);
    for (name, tier) in tiers.clone() {
        f.store.register_worker(profile(name, tier), T0).unwrap();
    }
    f.enqueue("r");
    for (name, tier) in tiers {
        let lease = f.run(name, T0);
        assert_eq!(lease.attempt, 1);
        let outcome = f.submit(&lease, oom(tier.next()), T0).unwrap();
        let Some(next) = tier.next() else {
            let class = FailureClass::ResourceLimit;
            assert_eq!(
                outcome,
                SubmitOutcome::NeedsReceipt {
                    outcome: Outcome::InfraFault,
                    failure_class: class
                }
            );
            f.settle(&lease, Outcome::InfraFault, Some(class), T0)
                .unwrap();
            break;
        };
        assert_eq!(outcome, SubmitOutcome::Escalated { tier: next });
        assert_eq!(f.try_claim(name, T0), None, "too small now");
        assert_eq!(f.attempts("r"), 0);
    }
    let job = f.store.job(LANE, "r").unwrap().unwrap();
    assert_eq!((job.attempts, job.oom_escalations), (1, 3));
    f.store
        .job_status(LANE, "r")
        .unwrap()
        .unwrap()
        .view
        .validate()
        .unwrap();
}

#[test]
fn glue_jobs_go_first_and_do_not_escalate() {
    let f = Fixture::new();
    f.enqueue("leaf");
    let mut glue = job("glue", "lean4:l1-glue");
    glue.schedule.priority = 9;
    glue.schedule.escalation_allowed = false;
    f.store.enqueue(glue, T0 + 5).unwrap();
    let mut wants = filter("a");
    wants.capabilities.push("lean4:l1-glue".into());
    let order: Vec<_> = f.store.candidates(&wants, T0 + 5, 10).unwrap();
    assert_eq!(order[0].request_id, "glue");
    assert_eq!(order[1].request_id, "leaf");
    let lease = f.store.claim(wants, T0 + 5).unwrap().unwrap().lease;
    assert_eq!(lease.request_id, "glue");
    f.store.start(&lease.lease_ref(), "a", TTL, T0 + 5).unwrap();
    assert!(matches!(
        f.submit(&lease, oom(Some(MemoryTier::T2_32G)), T0 + 5),
        Err(StoreError::Invalid(_))
    ));
    assert!(matches!(
        f.submit(&lease, oom(None), T0 + 5),
        Ok(SubmitOutcome::NeedsReceipt { .. })
    ));
}

#[test]
fn workers_get_only_environments_they_can_run() {
    let f = Fixture::new();
    for n in 0..50 {
        let mut new = job(&format!("old{n}"), FORMAL);
        new.payload.request.environment_id = "lean435".into();
        f.store.enqueue(new, T0).unwrap();
    }
    f.store.enqueue(job("new", FORMAL), T0 + 1).unwrap();

    let mut wants = filter("a");
    wants.request_id = Some("old0".into());
    assert_eq!(f.store.claim(wants.clone(), T0 + 1), Ok(None), "by name");
    wants.request_id = None;
    // Older jobs it cannot run are not in the way, even with a limit of one.
    let found = f.store.candidates(&wants, T0 + 1, 1).unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].request_id, "new");
    assert_eq!(f.claim("a", T0 + 1).request_id, "new");
    assert_eq!(f.try_claim("a", T0 + 1), None);

    wants.environment_ids.clear();
    assert_eq!(f.store.claim(wants.clone(), T0 + 1), Ok(None));
    wants.environment_ids = vec!["lean436".into(), "lean435".into()];
    assert!(f.store.claim(wants.clone(), T0 + 1).unwrap().is_some());
    wants.environment_ids = vec!["\"]".into()];
    assert!(matches!(
        f.store.claim(wants, T0 + 1),
        Err(StoreError::Invalid(_))
    ));
}

#[test]
fn submitters_do_not_verify_their_own_work() {
    let f = Fixture::new();
    let mut own = job("own", FORMAL);
    own.payload.submitter_member_id = Some("MEMBER-A".into());
    f.store.enqueue(own, T0).unwrap();
    assert_eq!(f.try_claim("a", T0), None);
    let mut named = filter("a");
    named.request_id = Some("own".into());
    assert_eq!(f.store.claim(named, T0), Ok(None));
    assert_eq!(
        f.try_claim("b", T0)
            .unwrap()
            .job
            .submitter_member_id
            .unwrap(),
        "MEMBER-A"
    );

    // Unknown is reported as such, not as "somebody else".
    let mut unknown = job("unknown", FORMAL);
    unknown.payload.submitter_member_id = None;
    f.store.enqueue(unknown, T0).unwrap();
    assert_eq!(f.try_claim("a", T0).unwrap().job.submitter_member_id, None);
}

/// Decision D36: more time for a large certificate, granted once by its size.
#[test]
fn an_upload_extends_the_run_once() {
    let options = StoreOptions {
        run_grace_ms: 1_000,
        ..StoreOptions::default()
    };
    let f = Fixture::with(options);
    f.enqueue("r");
    let lease = f.claim("a", T0);
    let reference = lease.lease_ref();
    let extend = |f: &Fixture, ms, now| f.store.extend_for_upload(&reference, "a", ms, now);
    assert_eq!(extend(&f, 5_000, T0), Err(StoreError::NotStarted));
    f.store.start(&reference, "a", TTL, T0).unwrap();
    let cap = T0 + 180_000 + 1_000;
    let late = T0 + TTL - 1;
    assert_eq!(f.store.renew(&reference, "a", 10 * TTL, late), Ok(cap));
    assert!(matches!(
        extend(&f, 86_400_001, late),
        Err(StoreError::Invalid(_))
    ));
    for other in altered(&reference) {
        let result = f.store.extend_for_upload(&other, "a", 5_000, late);
        stale(result);
    }
    stale(f.store.extend_for_upload(&reference, "b", 5_000, late));
    assert_eq!(extend(&f, 5_000, late), Ok(cap + 5_000));
    assert_eq!(extend(&f, 80_000_000, late), Ok(cap + 5_000), "only once");
    assert_eq!(
        f.store.renew(&reference, "a", 10 * TTL, late),
        Ok(cap + 5_000)
    );

    // The default grace applies after reopening, the extension is still there.
    let f = f.reopen();
    let cap = T0 + 180_000 + 600_000 + 5_000;
    assert_eq!(extend(&f, 1, late), Ok(cap));
    assert_eq!(f.store.renew(&reference, "a", 100 * TTL, late), Ok(cap));
    stale(extend(&f, 1, cap));
    // Who stops sending is not renewed, and the job goes on elsewhere.
    assert_eq!(f.store.reap_expired(cap, 10).unwrap().requeued.len(), 1);
    f.run("b", cap);
}
