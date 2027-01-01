#[test]
fn status_metrics_use_first_start_and_only_the_current_lease() {
    use pmev_contract::metrics::StatusMetrics;
    let f = Fixture::new();
    f.enqueue("r");
    let first = f.run("a", T0 + 47);
    let metrics = StatusMetrics {
        compile_ms: Some(18),
        queue_wait_ms: Some(9999),
        ..Default::default()
    };
    let report = submission(&first, fault());
    f.store
        .submit_with_metrics(report.clone(), false, T0 + 70, Some(metrics))
        .unwrap();
    let f = f.reopen();
    assert!(f.store.submit(report, T0 + 71).unwrap().replayed);
    let read = || {
        f.store
            .job_status(LANE, "r")
            .unwrap()
            .unwrap()
            .view
            .metrics
            .unwrap()
    };
    assert_eq!(read().queue_wait_ms, Some(47));
    assert_eq!(read().compile_ms, Some(18));
    let second = f.run("b", T0 + 98);
    assert_eq!(read().compile_ms, None);
    assert_eq!(read().queue_wait_ms, Some(47));
    f.submit(&second, kproof(), T0 + 99).unwrap();
    f.settle(&second, Outcome::Passed, None, T0 + 100).unwrap();
    assert_eq!(read().compile_ms, None);
    assert_eq!(read().queue_wait_ms, Some(47));
}

#[test]
fn a_verified_proof_completes_once_and_never_changes() {
    let f = Fixture::new();
    f.enqueue("r");
    let lease = f.run("a", T0);
    assert_eq!(
        f.submit(&lease, kproof(), T0),
        Ok(SubmitOutcome::VerifyingCentral)
    );
    let view = f.store.job_status(LANE, "r").unwrap().unwrap().view;
    assert_eq!((view.state, view.attempts), (JobState::Leased, 1));

    let signed = receipt(&f.store, &lease, Outcome::Passed, None);
    let complete = |f: &Fixture, signed| {
        f.store
            .complete(&lease.lease_ref(), "a", Verdict::Signed(signed), T0 + 1)
    };
    assert_eq!(
        complete(&f, signed.clone()),
        Ok(CompletionStatus::Completed)
    );
    let done = f.store.job_status(LANE, "r").unwrap().unwrap();
    done.view.validate().unwrap();
    assert_eq!(done.view.signed.as_ref(), Some(&signed));

    let f = f.reopen();
    assert_eq!(complete(&f, signed), Ok(CompletionStatus::Replayed));
    let other = receipt(
        &f.store,
        &lease,
        Outcome::Failed,
        Some(FailureClass::ProofRejected),
    );
    assert_eq!(complete(&f, other), Err(StoreError::AlreadySettled));
    // Neither time nor direct SQL changes it.
    f.store.reap_expired(T0 + 10 * TTL, 100).unwrap();
    f.store.reap_expired(0, 100).unwrap();
    let err = f
        .sql()
        .execute("UPDATE jobs SET outcome = 'failed'", [])
        .unwrap_err();
    assert!(err.to_string().contains("immutable"), "{err}");
    assert_eq!(f.store.job_status(LANE, "r").unwrap().unwrap(), done);
    f.store.integrity_check().unwrap();
}

/// Three nodes failed one way or the other. None of them may end the job.
fn exhaust_the_edge(f: &Fixture, silent: bool) -> u64 {
    f.enqueue("r");
    let mut now = T0;
    for (n, worker) in ["a", "b", "c"].into_iter().enumerate() {
        let lease = f.run(worker, now);
        if silent {
            now += TTL;
            let summary = f.store.reap_expired(now, 100).unwrap();
            assert_eq!(summary.requeued, [(LANE.to_owned(), "r".to_owned())]);
        } else {
            let remaining_attempts = 2 - n as u32;
            assert_eq!(
                f.submit(&lease, fault(), now),
                Ok(SubmitOutcome::Requeued { remaining_attempts })
            );
        }
    }
    assert_eq!(f.try_claim("d", now), None, "only the center may go on");
    let waiting = f.store.waiting_jobs(LANE, None, 10, now).unwrap();
    assert!(waiting[0].trusted_only);
    now
}

#[test]
fn a_fault_of_the_center_completes_with_a_signed_receipt() {
    let f = Fixture::new();
    let now = exhaust_the_edge(&f, false);
    let lease = f.run_trusted("d", now);
    assert_eq!(lease.attempt, 4);
    let class = FailureClass::Environment;
    assert_eq!(
        f.submit(&lease, fault(), now),
        Ok(SubmitOutcome::NeedsReceipt {
            outcome: Outcome::InfraFault,
            failure_class: class
        })
    );
    // The evidence does not support a pass.
    assert!(matches!(
        f.settle(&lease, Outcome::Passed, None, now),
        Err(StoreError::VerdictNotPermitted(_))
    ));
    f.settle(&lease, Outcome::InfraFault, Some(class), now)
        .unwrap();
    let view = f.store.job_status(LANE, "r").unwrap().unwrap().view;
    view.validate().unwrap();
    assert_eq!((view.state, view.attempts), (JobState::Completed, 4));
}

#[test]
fn a_lost_machine_of_the_center_exhausts_the_job() {
    let f = Fixture::new();
    let now = exhaust_the_edge(&f, true);
    f.run_trusted("d", now);
    let summary = f.store.reap_expired(now + TTL, 100).unwrap();
    assert_eq!(summary.exhausted, [(LANE.to_owned(), "r".to_owned())]);
    let view = f.store.job_status(LANE, "r").unwrap().unwrap().view;
    view.validate().unwrap();
    assert_eq!((view.state, view.attempts), (JobState::Exhausted, 4));
    assert_eq!(view.signed, None);
}

#[test]
fn the_center_can_still_prove_what_the_edge_could_not() {
    let f = Fixture::new();
    let now = exhaust_the_edge(&f, false);
    let lease = f.run_trusted("d", now);
    f.submit(&lease, kproof(), now).unwrap();
    f.settle(&lease, Outcome::Passed, None, now).unwrap();
    let view = f.store.job_status(LANE, "r").unwrap().unwrap().view;
    view.validate().unwrap();
    assert_eq!((view.state, view.attempts), (JobState::Completed, 4));
}

/// Decision D29: waiting never ends a job; the budget runs from the first start.
#[test]
fn a_formal_job_is_retried_for_a_day_and_an_untried_one_forever() {
    const HOUR: u64 = 3_600_000;
    let f = Fixture::new();
    for id in ["escalating", "faulty", "silent", "waiting"] {
        let mut new = job(id, FORMAL);
        new.schedule.run_budget_ms = Some(TTL / 2);
        f.store.enqueue(new, T0).unwrap();
    }
    let start = T0 + 10 * HOUR;
    let nothing = ReapSummary::default();
    assert_eq!(f.store.reap_expired(start, 10).unwrap(), nothing);
    let escalating = f.run("a", start);
    let faulty = f.run("b", start);
    f.run("c", start);
    let record = f.store.job(LANE, "faulty").unwrap().unwrap();
    assert_eq!(record.first_started_at_ms, Some(start));
    let late = start + TTL / 2;
    f.submit(&faulty, fault(), late).unwrap();
    let larger = MemoryTier::T2_32G;
    assert_eq!(
        f.submit(&escalating, oom(Some(larger)), late),
        Ok(SubmitOutcome::Escalated { tier: larger })
    );
    assert_eq!(
        f.store
            .reap_expired(start + TTL, 10)
            .unwrap()
            .requeued
            .len(),
        1
    );

    // A day after the enqueueing, not after the start.
    let end = T0 + 24 * HOUR;
    assert_eq!(f.store.reap_expired(end - 1, 10).unwrap(), nothing);
    let summary = f.store.reap_expired(end, 10).unwrap();
    assert_eq!(summary.timed_out.len(), 3);
    assert!(summary.exhausted.is_empty() && summary.requeued.is_empty());
    let f = f.reopen();
    let pending = f.store.pending_verifications(None, 10).unwrap();
    assert_eq!(pending.len(), 3);
    for item in pending {
        let class = Some(FailureClass::Environment);
        assert_eq!(item.reported_failure_class, class);
        f.settle(&item.lease, Outcome::InfraFault, class, end + 1)
            .unwrap();
        let id = &item.lease.request_id;
        let view = f.store.job_status(LANE, id).unwrap().unwrap().view;
        view.validate().unwrap();
        assert_eq!(view.attempts, 1, "{id}");
        assert!(view.signed.is_some());
    }
    let waiting = f.store.job(LANE, "waiting").unwrap().unwrap();
    assert_eq!(waiting.state, InternalJobState::Queued);

    // Taking a job after days gives nobody the power to end it at once.
    let lease = f.run("a", T0 + 100 * HOUR);
    f.submit(&lease, fault(), T0 + 100 * HOUR).unwrap();
    let end = T0 + 101 * HOUR;
    assert_eq!(f.store.reap_expired(end - 1, 10).unwrap(), nothing);
    assert_eq!(f.store.reap_expired(end, 10).unwrap().timed_out.len(), 1);
}

#[test]
fn a_draft_out_of_budget_ends_unsigned() {
    let f = Fixture::new();
    let mut new = job("draft", DRAFT);
    new.schedule.run_budget_ms = Some(TTL / 2);
    f.store.enqueue(new, T0).unwrap();
    let lease = f.run("a", T0);
    let summary = f.store.reap_expired(T0 + TTL, 10).unwrap();
    assert_eq!(summary.timed_out, [(LANE.to_owned(), "draft".to_owned())]);
    let view = f.store.job_status(LANE, "draft").unwrap().unwrap().view;
    view.validate().unwrap();
    assert!(view.signed.is_none());
    assert_eq!(f.store.pending_verifications(None, 10).unwrap(), []);
    stale(f.submit(&lease, kproof(), T0 + TTL));
}

#[test]
fn a_failure_needs_a_second_member() {
    let f = Fixture::new();
    let mut twin = profile("a2", MemoryTier::T1_16G);
    twin.member_id = "Member-A".into();
    f.store.register_worker(twin, T0).unwrap();
    f.enqueue("r");
    let lease = f.run("a", T0);
    assert_eq!(
        f.submit(&lease, failed(), T0),
        Ok(SubmitOutcome::AwaitingConfirmation)
    );
    assert_eq!(f.attempts("r"), 0);
    assert_eq!(f.try_claim("a", T0 + 100 * TTL), None);
    assert_eq!(f.try_claim("a2", T0), None, "same member");
    let lease = f.run("b", T0);
    let class = FailureClass::ProofRejected;
    assert_eq!(
        f.submit(&lease, failed(), T0),
        Ok(SubmitOutcome::NeedsReceipt {
            outcome: Outcome::Failed,
            failure_class: class
        })
    );
    f.settle(&lease, Outcome::Failed, Some(class), T0).unwrap();
    f.store
        .job_status(LANE, "r")
        .unwrap()
        .unwrap()
        .view
        .validate()
        .unwrap();
}

#[test]
fn drafts_finish_without_a_signature() {
    let f = Fixture::new();
    for id in ["good", "bad"] {
        f.store.enqueue(job(id, DRAFT), T0).unwrap();
    }
    let good = f.run("a", T0);
    assert!(matches!(
        f.submit(&good, kproof(), T0),
        Err(StoreError::VerdictNotPermitted(_))
    ));
    let pass = WorkerReport::DraftPassed { detail: None };
    assert_eq!(
        f.submit(&good, pass.clone(), T0),
        Ok(SubmitOutcome::DraftCompleted)
    );
    let bad = f.run("a", T0);
    assert_eq!(
        f.submit(&bad, failed(), T0),
        Ok(SubmitOutcome::DraftCompleted)
    );
    for (id, outcome) in [("good", Outcome::Passed), ("bad", Outcome::Failed)] {
        let view = f.store.job_status(LANE, id).unwrap().unwrap().view;
        view.validate().unwrap();
        assert_eq!((view.attempts, view.signed), (1, None));
        assert_eq!(view.draft_result.unwrap().outcome, outcome);
    }
    f.enqueue("formal");
    let formal = f.run("a", T0);
    assert!(matches!(
        f.submit(&formal, pass, T0),
        Err(StoreError::VerdictNotPermitted(_))
    ));
}

#[test]
fn not_run_and_foreign_receipts_settle_nothing() {
    let f = Fixture::new();
    f.enqueue("r");
    f.enqueue("s");
    let lease = f.run("a", T0);
    let other = f.run("b", T0);
    stale(f.settle(&lease, Outcome::Passed, None, T0));
    f.submit(&lease, kproof(), T0).unwrap();
    let complete = |signed| {
        f.store
            .complete(&lease.lease_ref(), "a", Verdict::Signed(signed), T0)
    };
    let not_run = receipt(&f.store, &lease, Outcome::NotRun, None);
    assert!(matches!(
        complete(not_run),
        Err(StoreError::VerdictNotPermitted(_))
    ));
    let mut bad = vec![receipt(&f.store, &other, Outcome::Passed, None)];
    let good = receipt(&f.store, &lease, Outcome::Passed, None);
    for (from, to) in [
        ("\"attempt\":1", "\"attempt\":2"),
        ("\"epoch\":1", "\"epoch\":2"),
        ("\"trusted\":true", "\"trusted\":false"),
        ("{", "{ "),
    ] {
        let mut signed = good.clone();
        signed.payload = signed.payload.replacen(from, to, 1);
        assert_ne!(signed, good);
        bad.push(signed);
    }
    let mut signed = good.clone();
    signed.mac = "AB".into();
    bad.push(signed);
    for signed in bad {
        let result = complete(signed.clone());
        assert!(
            matches!(result, Err(StoreError::Invalid(_))),
            "{signed:?} {result:?}"
        );
    }
    let state = f.store.job(LANE, "r").unwrap().unwrap().state;
    assert_eq!(state, InternalJobState::VerifyingCentral);
    assert_eq!(complete(good), Ok(CompletionStatus::Completed));
}

#[test]
fn bad_evidence_returns_the_job_at_no_cost() {
    let f = Fixture::new();
    f.enqueue("r");
    let lease = f.run("a", T0);
    f.submit(&lease, kproof(), T0).unwrap();
    f.store
        .reject_evidence(&lease.lease_ref(), "a", "damaged", T0)
        .unwrap();
    stale(f.settle(
        &lease,
        Outcome::Failed,
        Some(FailureClass::ProofRejected),
        T0,
    ));
    assert_eq!(f.attempts("r"), 0);
    assert_eq!(f.try_claim("a", T0 + 1_000 * TTL), None);
    assert_eq!(f.claim("b", T0).attempt, 1);
}

#[test]
fn an_undeliverable_assignment_ends_the_job() {
    let f = Fixture::new();
    f.enqueue("r");
    f.store.enqueue(job("d", DRAFT), T0 + 1).unwrap();
    let class = FailureClass::Environment;
    let abandon = |lease: &JobLease| {
        f.store
            .abandon(&lease.lease_ref(), "a", class, "too large", T0 + 1)
    };
    let formal = f.claim("a", T0 + 1);
    assert!(matches!(
        abandon(&formal),
        Ok(SubmitOutcome::NeedsReceipt { .. })
    ));
    f.settle(&formal, Outcome::InfraFault, Some(class), T0 + 1)
        .unwrap();
    let draft = f.claim("a", T0 + 1);
    assert_eq!(abandon(&draft), Ok(SubmitOutcome::DraftCompleted));
    for id in ["r", "d"] {
        let view = f.store.job_status(LANE, id).unwrap().unwrap().view;
        view.validate().unwrap();
        assert_eq!((view.state, view.attempts), (JobState::Completed, 1));
    }
}
