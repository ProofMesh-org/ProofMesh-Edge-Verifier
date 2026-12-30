#[test]
fn a_certificate_outlives_any_downtime() {
    let f = Fixture::new();
    f.enqueue("r");
    for worker in ["a", "b"] {
        let lease = f.run(worker, T0);
        f.submit(&lease, fault(), T0).unwrap();
    }
    let last = f.run("c", T0);
    f.submit(&last, kproof(), T0).unwrap();
    let f = f.reopen();
    assert_eq!(
        f.store.reap_expired(T0 + LONG, 256).unwrap(),
        ReapSummary::default()
    );
    let pending = f.store.pending_verifications(None, 10).unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].kproof_sha256.as_deref(), Some(&*sha("kproof")));
    f.settle(&last, Outcome::Passed, None, T0 + LONG).unwrap();
    assert_eq!(state(&f, "r"), (JobState::Completed, 3));
}

#[test]
fn a_verdict_waits_for_its_signature() {
    let f = Fixture::new();
    f.enqueue("r");
    let lease = f.run("a", T0);
    f.submit(&lease, failed(), T0).unwrap();
    let lease = f.run("b", T0);
    f.submit(&lease, failed(), T0).unwrap();
    let f = f.reopen();
    assert_eq!(
        f.store.reap_expired(T0 + LONG, 256).unwrap(),
        ReapSummary::default()
    );
    let pending = f.store.pending_verifications(None, 10).unwrap();
    assert_eq!(pending[0].reported_outcome, Outcome::Failed);
    let class = Some(FailureClass::ProofRejected);
    f.settle(&pending[0].lease, Outcome::Failed, class, T0 + LONG)
        .unwrap();
    assert_eq!(state(&f, "r"), (JobState::Completed, 1));
}

/// Decision D40: a certificate the center cannot judge costs its member the turn, but
/// not everybody the job.
#[test]
fn the_center_gives_up_on_a_certificate_but_not_on_the_job() {
    let f = Fixture::with(StoreOptions {
        max_central_attempts: 2,
        ..StoreOptions::default()
    });
    add_worker(&f, "a2", "MEMBER-A");
    f.enqueue("r");
    let first = f.run("a", T0);
    let begin = |f: &Fixture, lease: &JobLease, now| {
        f.store
            .begin_verification(&lease.lease_ref(), &lease.worker_id, now)
    };
    let dispute = |f: &Fixture, lease: &JobLease, now| {
        f.store
            .dispute_evidence(&lease.lease_ref(), &lease.worker_id, "no verdict", now)
    };
    stale(begin(&f, &first, T0));
    f.submit(&first, kproof(), T0).unwrap();
    assert_eq!(
        begin(&f, &first, T0),
        Ok(CentralAttempt::Begun { number: 1 })
    );
    assert_eq!(
        begin(&f, &first, T0),
        Ok(CentralAttempt::Begun { number: 2 })
    );
    for _ in 0..2 {
        assert_eq!(begin(&f, &first, T0), Ok(CentralAttempt::GaveUp));
        let pending = f.store.pending_verifications(None, 10).unwrap();
        assert_eq!(pending[0].reported_outcome, Outcome::Passed);
    }
    let remaining_attempts = 2;
    let again = Ok(SubmitOutcome::Requeued { remaining_attempts });
    assert_eq!(dispute(&f, &first, T0), again);

    // The same member once more, under another worker ID, does not make it two.
    let f = f.reopen();
    let now = T0 + MEMBER_BACKOFF;
    let second = f.run("a2", now);
    f.submit(&second, kproof(), now).unwrap();
    assert_eq!(dispute(&f, &second, now), again);
    let third = f.run("b", now);
    f.submit(&third, kproof(), now).unwrap();
    let class = FailureClass::Environment;
    assert_eq!(
        dispute(&f, &third, now),
        Ok(SubmitOutcome::NeedsReceipt {
            outcome: Outcome::InfraFault,
            failure_class: class
        })
    );
    assert!(matches!(
        begin(&f, &third, now),
        Err(StoreError::VerdictNotPermitted(_))
    ));
    let once = MemberFaults { runs: 1, faults: 1 };
    assert_eq!(f.store.member_faults("member-b", 0), Ok(once));
    assert_eq!(f.store.invalid_certificates("member-a", 0), Ok(0));
    f.settle(&third, Outcome::InfraFault, Some(class), now)
        .unwrap();
}

/// However few attempts the job has: the center's own nodes come next.
#[test]
fn an_undecided_certificate_of_the_last_attempt_ends_nothing() {
    let f = Fixture::new();
    let mut new = job("r", FORMAL);
    new.schedule.max_attempts = 1;
    f.store.enqueue(new, T0).unwrap();
    let lease = f.run("a", T0);
    f.submit(&lease, kproof(), T0).unwrap();
    let remaining_attempts = 0;
    assert_eq!(
        f.store
            .dispute_evidence(&lease.lease_ref(), "a", "no verdict", T0),
        Ok(SubmitOutcome::Requeued { remaining_attempts })
    );
    assert_eq!(f.try_claim("b", T0), None);
    let lease = f.run_trusted("b", T0);
    f.submit(&lease, kproof(), T0).unwrap();
    f.settle(&lease, Outcome::Passed, None, T0).unwrap();
}

#[test]
fn trouble_of_the_center_costs_neither_tries_nor_members() {
    let f = Fixture::with(StoreOptions {
        max_central_attempts: 2,
        ..StoreOptions::default()
    });
    f.enqueue("r");
    let lease = f.run("a", T0);
    let day = T0 + 86_400_000;
    let postpone = |now| {
        f.store
            .postpone_verification(&lease.lease_ref(), "a", "pool is down", now)
    };
    let begin = || {
        f.store
            .begin_verification(&lease.lease_ref(), "a", T0)
            .unwrap()
    };
    stale(postpone(T0));
    f.submit(&lease, kproof(), T0).unwrap();
    assert_eq!(postpone(T0), Ok(None), "nothing begun yet");
    for _ in 0..5 {
        assert_eq!(begin(), CentralAttempt::Begun { number: 1 });
        assert_eq!(postpone(day - 1), Ok(None));
    }
    // Tries that did run still count.
    begin();
    assert_eq!(begin(), CentralAttempt::Begun { number: 2 });
    assert_eq!(postpone(day - 1), Ok(None));
    assert_eq!(begin(), CentralAttempt::Begun { number: 2 });

    let class = FailureClass::Environment;
    assert_eq!(
        postpone(day),
        Ok(Some(SubmitOutcome::NeedsReceipt {
            outcome: Outcome::InfraFault,
            failure_class: class
        }))
    );
    assert!(matches!(
        postpone(day),
        Err(StoreError::VerdictNotPermitted(_))
    ));
    let innocent = MemberFaults { runs: 1, faults: 0 };
    assert_eq!(f.store.member_faults("member-a", 0), Ok(innocent));
    f.settle(&lease, Outcome::InfraFault, Some(class), day)
        .unwrap();
}

#[test]
fn a_job_with_a_certificate_can_be_abandoned() {
    let f = Fixture::new();
    f.enqueue("r");
    let lease = f.run("a", T0);
    f.submit(&lease, kproof(), T0).unwrap();
    let class = FailureClass::Environment;
    let abandon = || {
        f.store
            .abandon(&lease.lease_ref(), "a", class, "payload is damaged", T0)
    };
    assert_eq!(
        abandon(),
        Ok(SubmitOutcome::NeedsReceipt {
            outcome: Outcome::InfraFault,
            failure_class: class
        })
    );
    assert!(matches!(abandon(), Err(StoreError::VerdictNotPermitted(_))));
    // Refuting is for `complete`, once a certificate is there.
    stale(f.store.reject(&lease.lease_ref(), "a", "no", T0));
    let innocent = MemberFaults { runs: 1, faults: 0 };
    assert_eq!(f.store.member_faults("member-a", 0), Ok(innocent));
    f.settle(&lease, Outcome::InfraFault, Some(class), T0)
        .unwrap();
}

#[test]
fn central_tries_survive_a_restart() {
    let f = Fixture::new();
    f.enqueue("r");
    let lease = f.run("a", T0);
    f.submit(&lease, kproof(), T0).unwrap();
    let begin = |f: &Fixture| f.store.begin_verification(&lease.lease_ref(), "a", T0);
    begin(&f).unwrap();
    let f = f.reopen();
    assert_eq!(begin(&f), Ok(CentralAttempt::Begun { number: 2 }));
}

#[test]
fn only_certificates_are_checked_again() {
    let f = Fixture::new();
    f.store.enqueue(job("r", FORMAL), T0).unwrap();
    let lease = f.claim("a", T0);
    f.store
        .reject(&lease.lease_ref(), "a", "axiom", T0)
        .unwrap();
    assert!(matches!(
        f.store.begin_verification(&lease.lease_ref(), "a", T0),
        Err(StoreError::VerdictNotPermitted(_))
    ));
}
