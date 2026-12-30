#[test]
fn exclusion_and_trusted_only_survive_a_restart() {
    let f = Fixture::new();
    // The same member once more, and a big machine of another member.
    for (name, member, tier) in [("a2", "MEMBER-A", T2), ("big", "member-big", T2)] {
        let mut twin = profile(name, tier);
        twin.member_id = member.into();
        f.store.register_worker(twin, T0).unwrap();
    }
    f.enqueue("r");
    let fresh = f.store.escalation(LANE, "r").unwrap().unwrap();
    assert_eq!((fresh.state, fresh.trusted_only), (None, false));
    let lease = f.run("a", T0);
    f.submit(&lease, report(T2, false, true, "one"), T0)
        .unwrap();

    let f = f.reopen();
    let after = f.store.escalation(LANE, "r").unwrap().unwrap();
    assert_eq!(
        after,
        JobEscalation {
            first_started_at_ms: Some(T0),
            min_tier: T1,
            preferred_tier: T2,
            escalations: 1,
            escalation_allowed: true,
            trusted_only: false,
            excluded_members: vec!["member-a".into()],
            state: Some("one".into()),
        }
    );
    assert_eq!(f.try_claim("a2", T0), None, "same member");
    let lease = f.run("big", T0);
    assert_eq!(lease.attempt, 1, "escalation is free");
    f.submit(&lease, report(T2, true, true, "two"), T0).unwrap();

    let f = f.reopen();
    let mut fresh = profile("new", T3);
    fresh.member_id = "member-new".into();
    f.store.register_worker(fresh, T0).unwrap();
    assert_eq!(f.try_claim("new", T0), None, "needs a trusted node");
    let mut named = filter("new");
    named.request_id = Some("r".into());
    assert_eq!(f.store.claim(named, T0), Ok(None), "also by name");
    // Exclusion does not bind trusted nodes.
    let lease = f.store.claim(trusted("a2"), T0).unwrap().unwrap().lease;
    assert_eq!((lease.attempt, lease.epoch), (1, 3));
    let state = f.store.escalation(LANE, "r").unwrap().unwrap();
    assert_eq!(
        (state.escalations, state.state.as_deref()),
        (1, Some("two"))
    );
    assert_eq!(state.excluded_members, ["member-a", "member-big"]);
}

#[test]
fn decisions_can_only_tighten() {
    let f = Fixture::new();
    let mut machine = profile("t2", T2);
    machine.sandbox_cap_ram_mb = T2.sandbox_ram_mb();
    f.store.register_worker(machine, T0).unwrap();
    f.enqueue("r");
    let tiers = || {
        let state = f.store.escalation(LANE, "r").unwrap().unwrap();
        (state.min_tier, state.preferred_tier, state.escalations)
    };
    let refused = |lease: &JobLease, report| {
        let result = f.submit(lease, report, T0);
        assert!(matches!(result, Err(StoreError::Invalid(_))), "{result:?}");
    };
    let lease = run_full_t1(&f, "a");
    refused(&lease, report(T3, false, true, "s"));
    refused(&lease, report(T2, false, true, ""));
    refused(&lease, report(T2, false, true, &"s".repeat(16 * 1_024 + 1)));
    refused(&lease, decide(T2, T2, false, true, "s"));
    f.submit(&lease, report(T2, true, false, "s"), T0).unwrap();
    assert_eq!(tiers(), (T1, T2, 1));

    let lease = f.run_trusted("t2", T0);
    refused(&lease, report(T1, true, false, "s"));
    refused(&lease, report(T3, false, false, "s"));
    refused(&lease, decide(T3, T2, true, false, "s"));
    // The center's first T2 lease is only 4096 MiB. Even a trusted node
    // cannot use one small slot to rule out the entire tier.
    refused(&lease, decide(T3, T3, true, false, "small"));
    // The same again: free, but not at once for the same worker.
    f.submit(&lease, report(T2, true, false, "s2"), T0).unwrap();
    assert_eq!(f.store.claim(trusted("t2"), T0), Ok(None), "backing off");
    assert_eq!(tiers(), (T1, T2, 1));

    // A trusted node with the full T2 budget needs no second reporter.
    let mut whole = trusted("t2");
    whole.memory_cap_mb = T2.sandbox_ram_mb();
    let lease = f.store.claim(whole, T0 + TTL).unwrap().unwrap().lease;
    f.store
        .start(&lease.lease_ref(), "t2", TTL, T0 + TTL)
        .unwrap();
    f.submit(&lease, decide(T3, T3, true, false, "s3"), T0 + TTL)
        .unwrap();
    assert_eq!(tiers(), (T3, T3, 2));
    let state = f.store.escalation(LANE, "r").unwrap().unwrap();
    assert_eq!(state.excluded_members, [""; 0]);
    assert_eq!(f.attempts("r"), 0);
}

#[test]
fn a_small_and_a_full_offer_on_different_tiers_do_not_rule_out_t1() {
    for reverse in [false, true] {
        let f = Fixture::new();
        f.store
            .register_worker(profile("small-t2", T2), T0)
            .unwrap();
        f.enqueue("r");
        let start = |small| {
            if small {
                f.run("small-t2", T0)
            } else {
                run_full_t1(&f, "a")
            }
        };
        let first = start(reverse);
        f.submit(&first, report(T2, false, true, "first"), T0)
            .unwrap();
        let second = start(!reverse);
        assert!(matches!(
            f.submit(&second, decide(T2, T2, false, true, "second"), T0),
            Err(StoreError::Invalid(_))
        ));
        let mut keep = report(T2, false, true, "second");
        if let WorkerReport::OomExceededTier {
            next: ResourceDecision::Retry { min_offer_mb, .. },
            ..
        } = &mut keep
        {
            *min_offer_mb = 4_097;
        }
        f.submit(&second, keep, T0).unwrap();
        let after = &waiting(&f, T0)[0];
        assert_eq!((after.min_tier, after.est_peak_ram_mb), (T1, 4_097));
        assert_eq!(f.attempts("r"), 0);
    }
}

/// Decision D35. One false report used to take the job from everybody of that tier.
#[test]
fn one_member_cannot_move_a_job_out_of_reach() {
    let f = Fixture::new();
    let mut twin = profile("a2", T1);
    twin.member_id = "MEMBER-A".into();
    f.store.register_worker(twin, T0).unwrap();
    f.enqueue("r");
    let lease = run_full_t1(&f, "a");
    let answer = f.submit(&lease, report(T2, false, true, "s"), T0);
    assert_eq!(answer, Ok(SubmitOutcome::Escalated { tier: T2 }));
    let f = f.reopen();
    let job = &waiting(&f, T0)[0];
    assert_eq!((job.min_tier, job.preferred_tier), (T1, T2));
    assert_eq!(f.try_claim("a2", T0 + 1_000 * TTL), None, "excluded");

    // Another honest node of the same size may try, and confirm.
    let lease = run_full_t1(&f, "b");
    f.submit(&lease, decide(T2, T2, false, true, "s"), T0)
        .unwrap();
    let job = &waiting(&f, T0)[0];
    assert_eq!((job.min_tier, job.preferred_tier), (T2, T2));
    assert_eq!(job.oom_escalations, 1, "it is the same step");
    assert_eq!(f.try_claim("c", T0), None);
}

#[test]
fn a_member_does_not_confirm_itself() {
    let f = Fixture::new();
    let mut twin = profile("a2", T1);
    twin.member_id = "MEMBER-A".into();
    f.store.register_worker(twin, T0).unwrap();
    f.enqueue("r");
    let lease = run_full_t1(&f, "a");
    f.submit(&lease, report(T2, false, false, "s"), T0).unwrap();
    let lease = run_full_t1(&f, "a2");
    let answer = f.submit(&lease, decide(T2, T2, false, true, "s"), T0);
    assert!(matches!(answer, Err(StoreError::Invalid(_))), "{answer:?}");
}

#[test]
fn a_confirmed_offer_floor_is_fenced_and_checked_before_the_claim_limit() {
    let f = Fixture::new();
    f.enqueue("r");
    let floor = |min_offer_mb| WorkerReport::OomExceededTier {
        detail: "oom".into(),
        next: ResourceDecision::Retry {
            min_tier: T1,
            min_offer_mb,
            preferred_tier: T2,
            trusted_only: false,
        },
        exclude_member: true,
        state: "s".into(),
    };
    let lease = f.run("a", T0);
    assert!(matches!(
        f.submit(&lease, floor(4_097), T0),
        Err(StoreError::Invalid(_))
    ));
    f.submit(&lease, floor(0), T0).unwrap();
    let lease = f.run("b", T0);
    // Neither lease was large enough to rule out T1 or even a 4097 MiB offer.
    for invalid in [decide(T2, T2, false, true, "s"), floor(4_098)] {
        assert!(matches!(
            f.submit(&lease, invalid, T0),
            Err(StoreError::Invalid(_))
        ));
    }
    f.submit(&lease, floor(4_097), T0).unwrap();
    let f = f.reopen();
    assert_eq!(waiting(&f, T0)[0].est_peak_ram_mb, 4_097);
    assert!(f.try_claim("c", T0).is_none());
    let mut named = trusted("c");
    named.request_id = Some("r".into());
    assert!(f.store.claim(named.clone(), T0).unwrap().is_none());
    assert_eq!(f.store.claim_and_start(named.clone(), TTL, T0), Ok(None));
    assert_eq!(f.attempts("r"), 0);
    f.enqueue("fits");
    let jobs = f.store.candidates(&filter("c"), T0, 1).unwrap();
    assert_eq!(jobs[0].request_id, "fits");
    let started = f
        .store
        .claim_and_start(filter("d"), TTL, T0)
        .unwrap()
        .unwrap();
    assert_eq!(started.lease.request_id, "fits");
    assert_eq!(f.attempts("fits"), 1);
    named.memory_cap_mb = 4_097;
    let job = f.store.claim(named, T0).unwrap().unwrap();
    assert_eq!((job.lease.request_id.as_str(), job.lease.attempt), ("r", 1));
    assert_eq!(job.lease.epoch, 3);
}

#[test]
fn a_repeated_resource_report_changes_the_state_once() {
    let f = Fixture::new();
    f.enqueue("r");
    let lease = f.run("a", T0);
    let first = submission(&lease, report(T2, false, true, "one"));
    let mut again = submission(&lease, report(T2, true, true, "other"));
    again.digest = first.digest.clone();
    let answer = f.store.submit(first, T0).unwrap();
    let repeated = f.store.submit(again, T0).unwrap();
    assert_eq!(repeated.outcome, answer.outcome);
    assert!(repeated.replayed && !answer.replayed);
    let state = f.store.escalation(LANE, "r").unwrap().unwrap();
    assert_eq!(state.state.as_deref(), Some("one"));
    assert!(!state.trusted_only);
}

#[test]
fn leases_remember_the_limit_they_were_given() {
    let f = Fixture::new();
    f.enqueue("r");
    let mut zero = filter("a");
    zero.memory_cap_mb = 0;
    assert!(matches!(
        f.store.claim(zero, T0),
        Err(StoreError::Invalid(_))
    ));
    let mut wants = filter("a");
    wants.memory_cap_mb = 7_001;
    let lease = f.store.claim(wants, T0).unwrap().unwrap().lease;
    f.store.reap_expired(T0 + TTL, 10).unwrap();
    let found = f.store.find_lease(&lease.lease_id).unwrap().unwrap();
    assert_eq!((found.memory_cap_mb, found.worker_tier), (7_001, T1));
    assert_eq!(f.store.find_lease("lease-00000000deadbeef"), Ok(None));
}
