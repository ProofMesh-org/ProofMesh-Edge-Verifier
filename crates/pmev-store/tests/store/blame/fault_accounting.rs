/// By faults or by silence, and under any worker ID.
#[test]
fn one_member_cannot_use_up_the_attempts() {
    for silent in [false, true] {
        let f = Fixture::new();
        add_worker(&f, "a2", "MEMBER-A");
        f.enqueue("r");
        let lease = f.run("a", T0);
        let now = if silent {
            f.store.reap_expired(T0 + TTL, 10).unwrap();
            T0 + TTL
        } else {
            f.submit(&lease, fault(), T0).unwrap();
            T0
        };
        for worker in ["a", "a2"] {
            assert_eq!(f.try_claim(worker, now + MEMBER_BACKOFF - 1), None);
        }
        let waiting = f.store.waiting_jobs(LANE, None, 10, now).unwrap();
        assert_eq!(waiting[0].spent_members, ["member-a"]);
        assert_eq!(state(&f, "r"), (JobState::Queued, 1));
        // Others are not held up, and with few nodes the member gets another chance.
        let lease = f.claim("b", now);
        f.store
            .decline(&lease.lease_ref(), "b", Some(0), now)
            .unwrap();
        assert_eq!(f.claim("a2", now + MEMBER_BACKOFF).attempt, 2);
    }
}

#[test]
fn machines_of_the_center_take_a_short_break() {
    let f = Fixture::new();
    add_worker(&f, "a2", "member-a");
    f.enqueue("r");
    let lease = f.store.claim(trusted("a"), T0).unwrap().unwrap().lease;
    f.store.start(&lease.lease_ref(), "a", TTL, T0).unwrap();
    f.submit(&lease, fault(), T0).unwrap();
    assert_eq!(f.store.claim(trusted("a"), T0 + 29_999), Ok(None));
    let other = f.store.claim(trusted("a2"), T0).unwrap().unwrap().lease;
    f.store
        .decline(&other.lease_ref(), "a2", Some(0), T0)
        .unwrap();
    assert!(f.store.claim(trusted("a"), T0 + 30_000).unwrap().is_some());
}

#[test]
fn a_worthless_certificate_bars_the_member_for_good() {
    let f = Fixture::new();
    for n in 0..4 {
        add_worker(&f, &format!("m{n}"), "Mallory");
        f.enqueue(&format!("r{n}"));
    }
    for n in 0..3 {
        let lease = f.run("m0", T0 + n);
        f.submit(&lease, kproof(), T0 + n).unwrap();
        f.store
            .reject_evidence(&lease.lease_ref(), "m0", "garbage", T0 + n)
            .unwrap();
        assert_eq!(lease.request_id, format!("r{n}"));
        assert_eq!(f.attempts(&lease.request_id), 0);
    }
    for n in 0..4 {
        let mut wants = trusted(&format!("m{n}"));
        wants.request_id = Some("r0".into());
        assert_eq!(f.store.claim(wants, T0 + LONG), Ok(None), "m{n}");
    }
    let count = |since| f.store.invalid_certificates("mallory", since).unwrap();
    assert_eq!([count(0), count(T0 + 1), count(T0 + 3)], [3, 2, 0]);
    assert_eq!(f.store.invalid_certificates("member-a", 0), Ok(0));
    assert_eq!(f.claim("a", T0 + LONG).request_id, "r0");
}

#[test]
fn a_refuted_job_ends_in_one_step() {
    let f = Fixture::new();
    f.enqueue("r");
    f.store.enqueue(job("d", DRAFT), T0 + 1).unwrap();
    let reject = |lease: &JobLease| f.store.reject(&lease.lease_ref(), "a", "axiom", T0 + 1);
    let formal = f.claim("a", T0 + 1);
    let class = FailureClass::ProofRejected;
    assert_eq!(
        reject(&formal),
        Ok(SubmitOutcome::NeedsReceipt {
            outcome: Outcome::Failed,
            failure_class: class
        })
    );
    stale(reject(&formal));
    f.settle(&formal, Outcome::Failed, Some(class), T0 + 1)
        .unwrap();
    let draft = f.claim("a", T0 + 1);
    assert_eq!(reject(&draft), Ok(SubmitOutcome::DraftCompleted));
    for id in ["r", "d"] {
        assert_eq!(state(&f, id), (JobState::Completed, 1));
    }
}

/// One page full of certificates must not hide a verdict that lacks its signature.
#[test]
fn pending_work_can_be_paged() {
    let f = Fixture::new();
    let mut leases = Vec::new();
    for n in 0..5 {
        f.enqueue(&format!("r{n}"));
        let lease = f.run("a", T0);
        f.submit(&lease, kproof(), T0).unwrap();
        leases.push(lease.lease_id);
    }
    let mut seen: Vec<String> = Vec::new();
    loop {
        let after = seen.last().map(String::as_str);
        let page = f.store.pending_verifications(after, 2).unwrap();
        if page.is_empty() {
            break;
        }
        seen.extend(page.into_iter().map(|p| p.lease.lease_id));
    }
    assert_eq!(seen, leases);
}

/// Two members have to lack memory where it is needed now, and no center decides.
#[test]
fn a_job_nobody_has_the_memory_for_says_so() {
    let report = |trusted_only| WorkerReport::OomExceededTier {
        detail: "oom".into(),
        next: ResourceDecision::Retry {
            min_tier: T1,
            min_offer_mb: 0,
            preferred_tier: T1,
            trusted_only,
        },
        exclude_member: true,
        state: "state".into(),
    };
    let end = |members: &[&str], trusted_only| {
        let f = Fixture::new();
        add_worker(&f, "a2", "Member-A");
        let mut new = job("r", FORMAL);
        new.schedule.run_budget_ms = Some(TTL);
        f.store.enqueue(new, T0).unwrap();
        for member in members {
            let lease = if *member == "a2" {
                f.run_trusted(member, T0)
            } else {
                f.run(member, T0)
            };
            f.submit(&lease, report(trusted_only && *member == "b"), T0 + 1)
                .unwrap();
        }
        let waiting = f.store.reap_expired(T0 + TTL - 1, 10).unwrap();
        assert_eq!(waiting, ReapSummary::default());
        f.store.reap_expired(T0 + TTL, 10).unwrap();
        let pending = f.store.pending_verifications(None, 10).unwrap();
        pending.first().and_then(|p| p.reported_failure_class)
    };
    assert_eq!(end(&["a"], false), None);
    assert_eq!(end(&["a", "a2"], false), None, "the same member");
    assert_eq!(end(&["a", "b"], true), None, "the center decides");
    assert_eq!(end(&["a", "b"], false), Some(FailureClass::ResourceLimit));
}

#[test]
fn a_member_is_charged_once_per_job() {
    let f = Fixture::new();
    add_worker(&f, "a2", "MEMBER-A");
    f.enqueue("r");
    let mut now = T0;
    for n in 0..12 {
        let lease = f.run(["a", "a2"][n % 2], now);
        assert_eq!(lease.attempt, 1 + u32::from(n > 0));
        if n % 3 == 0 {
            now += TTL;
            f.store.reap_expired(now, 10).unwrap();
        } else {
            f.submit(&lease, fault(), now).unwrap();
        }
        assert_eq!(state(&f, "r"), (JobState::Queued, 1));
        now += MEMBER_BACKOFF;
    }
    let lease = f.run("b", now);
    f.submit(&lease, fault(), now).unwrap();
    assert_eq!(state(&f, "r"), (JobState::Queued, 2));
}

#[test]
fn trouble_of_the_center_is_counted_apart_and_isolates_the_job() {
    let f = Fixture::with(StoreOptions {
        max_transient_failures: 3,
        ..StoreOptions::default()
    });
    f.enqueue("r");
    let postpone = |f: &Fixture, now| {
        let lease = f.claim("a", now).lease_ref();
        let answer = f.store.postpone(&lease, "a", 10, now);
        assert_eq!(f.store.postpone(&lease, "a", 10, now), answer, "repeated");
        answer
    };
    assert_eq!(postpone(&f, T0), Ok(Postponed::Again { count: 1 }));
    assert_eq!(f.try_claim("b", T0 + 9), None, "held back for all");
    assert_eq!(f.store.waiting_jobs(LANE, None, 10, T0 + 9), Ok(vec![]));
    assert_eq!(postpone(&f, T0 + 10), Ok(Postponed::Again { count: 2 }));

    // A start proves that the job can be served.
    let lease = f.run("b", T0 + 20);
    let late = f.store.postpone(&lease.lease_ref(), "b", 10, T0 + 20);
    assert_eq!(late, Err(StoreError::AlreadyStarted));
    f.submit(&lease, fault(), T0 + 20).unwrap();
    assert_eq!(postpone(&f, T0 + 20), Ok(Postponed::Again { count: 1 }));
    assert_eq!(postpone(&f, T0 + 30), Ok(Postponed::Again { count: 2 }));
    assert_eq!(f.store.isolated_count(), Ok(0));
    assert_eq!(postpone(&f, T0 + 40), Ok(Postponed::Isolated));

    // It waits for an operator, not for a deadline.
    let f = f.reopen();
    let key = (LANE.to_owned(), "r".to_owned());
    assert_eq!(f.store.isolated_jobs(10), Ok(vec![key]));
    assert_eq!(f.store.isolated_count(), Ok(1));
    assert_eq!(f.store.claim(trusted("c"), T0 + LONG), Ok(None));
    let day = T0 + 2 * 86_400_000;
    assert_eq!(
        f.store.reap_expired(day, 10).unwrap(),
        ReapSummary::default()
    );
    assert_eq!(state(&f, "r"), (JobState::Queued, 1));
    assert_eq!(f.store.release_isolated(LANE, "r", day), Ok(true));
    assert_eq!(f.store.release_isolated(LANE, "r", day), Ok(false));
    assert_eq!(
        f.store.reap_expired(day, 10).unwrap(),
        ReapSummary::default()
    );
    assert_eq!(f.claim("a", day).attempt, 2);
}

#[test]
fn faults_of_a_member_are_counted_across_jobs() {
    let f = Fixture::new();
    add_worker(&f, "a2", "MEMBER-A");
    for n in 0..6 {
        f.enqueue(&format!("r{n}"));
    }
    f.store.enqueue(job("draft", DRAFT), T0 + 1).unwrap();
    let proven = f.run("a", T0);
    f.submit(&proven, kproof(), T0).unwrap();
    let broken = f.run("a", T0 + 1);
    f.submit(&broken, fault(), T0 + 1).unwrap();
    let small = f.run("a2", T0 + 2);
    f.submit(&small, oom(Some(T2)), T0 + 2).unwrap();
    f.run("a2", T0 + 3); // goes silent
    f.claim("a", T0 + 3); // never starts
    f.store.reap_expired(T0 + 3 + TTL, 10).unwrap();
    let mut wants = filter("a");
    wants.capabilities = vec![DRAFT.into()];
    let draft = f.store.claim(wants, T0 + 4).unwrap().unwrap().lease;
    f.store.start(&draft.lease_ref(), "a", TTL, T0 + 4).unwrap();
    f.submit(&draft, fault(), T0 + 4).unwrap();
    // The center gives up on the certificate: not the fault of the member.
    for _ in 0..6 {
        f.store
            .begin_verification(&proven.lease_ref(), "a", T0 + 5)
            .unwrap();
    }

    let count = |member, since| f.store.member_faults(member, since).unwrap();
    assert_eq!(count("member-A", 0), MemberFaults { runs: 4, faults: 2 });
    assert_eq!(
        count("member-a", T0 + 2),
        MemberFaults { runs: 2, faults: 1 }
    );
    assert_eq!(count("member-b", 0), MemberFaults::default());
}
