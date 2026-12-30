/// Decision D34: the kernels disagree. Suspicious, but no proof against the member.
#[test]
fn a_disputed_certificate_is_a_fault_but_no_bar() {
    let f = Fixture::new();
    add_worker(&f, "a2", "MEMBER-A");
    f.enqueue("r");
    let mut now = T0;
    for round in 1..=2 {
        let lease = f.run(["a", "a2"][round - 1], now);
        let dispute = |now| {
            f.store
                .dispute_evidence(&lease.lease_ref(), &lease.worker_id, "disagreement", now)
        };
        stale(dispute(now));
        f.submit(&lease, kproof(), now).unwrap();
        let remaining_attempts = 2;
        assert_eq!(
            dispute(now),
            Ok(SubmitOutcome::Requeued { remaining_attempts })
        );
        stale(dispute(now));
        assert_eq!(state(&f, "r"), (JobState::Queued, 1), "charged once");
        assert_eq!(f.try_claim("a", now + MEMBER_BACKOFF - 1), None);
        assert_eq!(f.try_claim("a2", now + MEMBER_BACKOFF - 1), None);
        now += MEMBER_BACKOFF;
        let faults = round as u32;
        let expected = MemberFaults {
            runs: faults,
            faults,
        };
        assert_eq!(f.store.member_faults("member-a", 0), Ok(expected));
    }
    assert_eq!(f.store.invalid_certificates("member-a", 0), Ok(0));

    // Only certificates can be disputed.
    f.enqueue("refuted");
    let lease = f.run("b", now);
    let mut report = failed();
    if let WorkerReport::Failed { confirmations, .. } = &mut report {
        *confirmations = 1;
    }
    f.submit(&lease, report, now).unwrap();
    let answer = f
        .store
        .dispute_evidence(&lease.lease_ref(), "b", "disagreement", now);
    assert!(matches!(answer, Err(StoreError::VerdictNotPermitted(_))));
}

#[test]
fn a_dispute_over_the_last_try_of_the_center_ends_the_job() {
    let f = Fixture::new();
    let mut new = job("r", FORMAL);
    new.schedule.max_attempts = 1;
    f.store.enqueue(new, T0).unwrap();
    let lease = f.run_trusted("a", T0);
    f.submit(&lease, kproof(), T0).unwrap();
    let class = FailureClass::Environment;
    assert_eq!(
        f.store
            .dispute_evidence(&lease.lease_ref(), "a", "disagreement", T0),
        Ok(SubmitOutcome::NeedsReceipt {
            outcome: Outcome::InfraFault,
            failure_class: class
        })
    );
    f.settle(&lease, Outcome::InfraFault, Some(class), T0)
        .unwrap();
}

/// Two members that agree to lie, and the honest center. Decision D41.
fn refuted_by_two(f: &Fixture) {
    f.enqueue("r");
    for worker in ["a", "b"] {
        f.store.let_center_confirm_failure(LANE, "r").unwrap();
        let lease = f.run(worker, T0);
        assert_eq!(
            f.submit(&lease, failed(), T0),
            Ok(SubmitOutcome::AwaitingConfirmation)
        );
    }
}

#[test]
fn members_cannot_refute_a_job_the_center_can_run() {
    let f = Fixture::new();
    refuted_by_two(&f);
    let f = f.reopen();
    let waiting = f.store.waiting_jobs(LANE, None, 10, T0).unwrap();
    assert!(waiting[0].trusted_only);
    assert_eq!(f.store.pending_verifications(None, 10), Ok(vec![]));
    assert_eq!(f.try_claim("c", T0), None, "no third member");
    let lease = f.run_trusted("c", T0);
    f.submit(&lease, kproof(), T0).unwrap();
    f.settle(&lease, Outcome::Passed, None, T0).unwrap();
    assert_eq!(state(&f, "r"), (JobState::Completed, 1));
}

#[test]
fn the_center_confirms_a_failure() {
    let f = Fixture::new();
    refuted_by_two(&f);
    let lease = f.run_trusted("c", T0);
    let class = FailureClass::ProofRejected;
    let refuted = Ok(SubmitOutcome::NeedsReceipt {
        outcome: Outcome::Failed,
        failure_class: class,
    });
    assert_eq!(f.submit(&lease, failed(), T0), refuted);
    f.settle(&lease, Outcome::Failed, Some(class), T0).unwrap();

    // Having come first is as good.
    f.enqueue("early");
    f.store.let_center_confirm_failure(LANE, "early").unwrap();
    let lease = f.run_trusted("c", T0);
    f.submit(&lease, failed(), T0).unwrap();
    let lease = f.run("a", T0);
    assert_eq!(f.submit(&lease, failed(), T0), refuted);
}

#[test]
fn a_failure_waits_for_the_center_only_until_the_limit() {
    let f = Fixture::new();
    refuted_by_two(&f);
    let day = T0 + 86_400_000;
    let nothing = ReapSummary::default();
    assert_eq!(f.store.reap_expired(day - 1, 10), Ok(nothing));
    assert_eq!(f.store.reap_expired(day, 10).unwrap().timed_out.len(), 1);
    let pending = f.store.pending_verifications(None, 10).unwrap();
    assert_eq!(pending[0].reported_outcome, Outcome::InfraFault);
    assert_eq!(
        f.store.let_center_confirm_failure(LANE, "unknown"),
        Err(StoreError::UnknownJob)
    );
}

/// Two members with a worthless certificate each say nothing about the statement either.
#[test]
fn after_two_worthless_certificates_the_center_decides_alone() {
    for refuted in [false, true] {
        let f = Fixture::new();
        f.enqueue("r");
        let first = f.run("a", T0);
        let reject_last = |lease: &JobLease, worker: &str| {
            f.store
                .reject_evidence_for_center(&lease.lease_ref(), worker, "garbage", T0)
        };
        stale(reject_last(&first, "a"));
        f.submit(&first, kproof(), T0).unwrap();
        f.store
            .reject_evidence(&first.lease_ref(), "a", "garbage", T0)
            .unwrap();
        let waiting = f.store.waiting_jobs(LANE, None, 10, T0).unwrap();
        assert!(!waiting[0].trusted_only, "one is not enough");
        let second = f.run("b", T0);
        f.submit(&second, kproof(), T0).unwrap();
        assert_eq!(reject_last(&second, "b"), Ok(()));

        assert_eq!(f.attempts("r"), 0);
        assert_eq!(f.store.invalid_certificates("member-b", 0), Ok(1));
        let waiting = f.store.waiting_jobs(LANE, None, 10, T0).unwrap();
        assert!(waiting[0].trusted_only);
        assert_eq!(f.try_claim("c", T0), None);
        let lease = f.run_trusted("c", T0);
        let (outcome, class) = if refuted {
            // No member reported a failure, still the center needs nobody to agree.
            let class = FailureClass::ProofRejected;
            assert_eq!(
                f.submit(&lease, failed(), T0),
                Ok(SubmitOutcome::NeedsReceipt {
                    outcome: Outcome::Failed,
                    failure_class: class
                })
            );
            (Outcome::Failed, Some(class))
        } else {
            f.submit(&lease, kproof(), T0).unwrap();
            (Outcome::Passed, None)
        };
        f.settle(&lease, outcome, class, T0).unwrap();
        assert_eq!(state(&f, "r"), (JobState::Completed, 1));
    }
}
