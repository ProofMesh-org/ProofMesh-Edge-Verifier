#[test]
fn trusted_timeout_concludes_immediately_without_amplification() {
    let f = Fixture::new();
    f.enqueue("formal-slow");
    f.store.enqueue(job("draft-slow", DRAFT), T0).unwrap();

    // Trusted formal timeout ends on attempt 1 instead of repeating 3x180s.
    let lease = f.run_trusted("a", T0);
    assert_eq!(lease.request_id, "formal-slow");
    assert_eq!(lease.attempt, 1);
    assert_eq!(
        f.submit(&lease, timeout_fault(), T0 + 30_000),
        Ok(SubmitOutcome::NeedsReceipt {
            outcome: Outcome::InfraFault,
            failure_class: FailureClass::Timeout,
        })
    );
    f.settle(
        &lease,
        Outcome::InfraFault,
        Some(FailureClass::Timeout),
        T0 + 30_000,
    )
    .unwrap();
    let view = f
        .store
        .job_status(LANE, "formal-slow")
        .unwrap()
        .unwrap()
        .view;
    view.validate().unwrap();
    assert_eq!((view.state, view.attempts), (JobState::Completed, 1));

    // Trusted draft timeout also concludes on attempt 1.
    let dlease = f.run_trusted("b", T0);
    assert_eq!(dlease.request_id, "draft-slow");
    assert_eq!(
        f.submit(&dlease, timeout_fault(), T0 + 30_000),
        Ok(SubmitOutcome::DraftCompleted)
    );
    let dview = f
        .store
        .job_status(LANE, "draft-slow")
        .unwrap()
        .unwrap()
        .view;
    dview.validate().unwrap();
    assert_eq!((dview.state, dview.attempts), (JobState::Completed, 1));
    assert_eq!(
        dview.draft_result.unwrap().failure_class,
        Some(FailureClass::Timeout)
    );
}

#[test]
fn untrusted_timeouts_escalate_formal_to_center_and_conclude_draft_after_two_members() {
    // Default (`max_untrusted_timeout_attempts = 1`): first untrusted formal timeout
    // immediately routes to `trusted_only` for center confirmation (preserving D33) without
    // burning a second untrusted attempt, while draft still requires 2 distinct members.
    let f = Fixture::new();
    f.enqueue("formal-edge");
    let l1 = f.run("a", T0);
    assert_eq!(
        f.submit(&l1, timeout_fault(), T0 + 30_000),
        Ok(SubmitOutcome::Requeued {
            remaining_attempts: 2
        })
    );
    assert_eq!(
        f.try_claim("b", T0 + 30_000),
        None,
        "untrusted member B cannot claim after formal escalated to trusted_only"
    );
    let waiting = f.store.waiting_jobs(LANE, None, 10, T0 + 30_000).unwrap();
    assert!(waiting[0].trusted_only);

    // Trusted center worker D runs once and finalizes immediately with a signed receipt.
    let l2 = f.run_trusted("d", T0 + 30_000);
    assert_eq!(
        f.submit(&l2, timeout_fault(), T0 + 60_000),
        Ok(SubmitOutcome::NeedsReceipt {
            outcome: Outcome::InfraFault,
            failure_class: FailureClass::Timeout,
        })
    );
    f.settle(
        &l2,
        Outcome::InfraFault,
        Some(FailureClass::Timeout),
        T0 + 60_000,
    )
    .unwrap();

    // Draft: 1 untrusted member cannot kill it, 2 distinct untrusted members conclude it.
    f.store.enqueue(job("draft-edge", DRAFT), T0).unwrap();
    let d1 = f.run("a", T0);
    assert_eq!(
        f.submit(&d1, timeout_fault(), T0 + 30_000),
        Ok(SubmitOutcome::Requeued {
            remaining_attempts: 2
        })
    );
    let d2 = f.run("b", T0 + 30_000);
    assert_eq!(
        f.submit(&d2, timeout_fault(), T0 + 60_000),
        Ok(SubmitOutcome::DraftCompleted)
    );

    // Explicit `max_untrusted_timeout_attempts = 2` still waits for a second distinct member.
    let f2 = Fixture::with(StoreOptions {
        max_untrusted_timeout_attempts: 2,
        ..StoreOptions::default()
    });
    f2.enqueue("formal-two");
    let t1 = f2.run("a", T0);
    assert_eq!(
        f2.submit(&t1, timeout_fault(), T0 + 30_000),
        Ok(SubmitOutcome::Requeued {
            remaining_attempts: 2
        })
    );
    let waiting = f2.store.waiting_jobs(LANE, None, 10, T0 + 30_000).unwrap();
    assert!(!waiting[0].trusted_only);
    let t2 = f2.run("b", T0 + 30_000);
    assert_eq!(
        f2.submit(&t2, timeout_fault(), T0 + 60_000),
        Ok(SubmitOutcome::Requeued {
            remaining_attempts: 1
        })
    );
    let waiting = f2.store.waiting_jobs(LANE, None, 10, T0 + 60_000).unwrap();
    assert!(waiting[0].trusted_only);
}

#[test]
fn requeued_timeout_moves_behind_fresh_jobs_without_changing_created_at() {
    let f = Fixture::with(StoreOptions {
        max_untrusted_timeout_attempts: 2,
        ..StoreOptions::default()
    });
    f.store.enqueue(job("slow", FORMAL), T0).unwrap();
    let l1 = f.run("a", T0);

    // Fresh jobs arrive while `slow` is running.
    f.store.enqueue(job("fresh1", FORMAL), T0 + 10_000).unwrap();
    f.store.enqueue(job("fresh2", FORMAL), T0 + 20_000).unwrap();

    // `slow` times out at T0 + 30s and is requeued behind fresh jobs.
    let timeout_at = T0 + 30_000;
    assert_eq!(
        f.submit(&l1, timeout_fault(), timeout_at),
        Ok(SubmitOutcome::Requeued {
            remaining_attempts: 2
        })
    );

    // Both `waiting_jobs` and `candidates` place fresh jobs ahead of `slow`,
    // while `slow`'s immutable `created_at_ms` stays T0.
    let waiting = f.store.waiting_jobs(LANE, None, 10, timeout_at).unwrap();
    let waiting_ids: Vec<_> = waiting.iter().map(|j| j.request_id.as_str()).collect();
    assert_eq!(waiting_ids, ["fresh1", "fresh2", "slow"]);
    assert_eq!(waiting[2].created_at_ms, T0);

    let candidates = f.store.candidates(&filter("b"), timeout_at, 10).unwrap();
    let cand_ids: Vec<_> = candidates.iter().map(|j| j.request_id.as_str()).collect();
    assert_eq!(cand_ids, ["fresh1", "fresh2", "slow"]);
    assert_eq!(candidates[2].created_at_ms, T0);

    // Pagination across page size 1 stays exact with the demoted cursor.
    let mut paged = Vec::new();
    let mut after = None;
    loop {
        let page = f.store.waiting_jobs(LANE, after, 1, timeout_at).unwrap();
        let Some(last) = page.last() else { break };
        after = Some(last.cursor);
        paged.push(last.request_id.clone());
    }
    assert_eq!(paged, ["fresh1", "fresh2", "slow"]);

    // Fresh jobs claim first; then `slow` still gets its turn (no starvation).
    assert_eq!(f.claim("b", timeout_at).request_id, "fresh1");
    assert_eq!(f.claim("c", timeout_at).request_id, "fresh2");
    assert_eq!(f.claim("d", timeout_at).request_id, "slow");
}

#[test]
fn environment_fault_still_uses_full_max_attempts_even_when_trusted() {
    let f = Fixture::new();
    f.enqueue("env-job");
    let l1 = f.run_trusted("a", T0);
    assert_eq!(
        f.submit(&l1, fault(), T0 + 1_000),
        Ok(SubmitOutcome::Requeued {
            remaining_attempts: 2
        })
    );
    let l2 = f.run_trusted("b", T0 + 1_000);
    assert_eq!(
        f.submit(&l2, fault(), T0 + 2_000),
        Ok(SubmitOutcome::Requeued {
            remaining_attempts: 1
        })
    );
    let l3 = f.run_trusted("c", T0 + 2_000);
    assert_eq!(
        f.submit(&l3, fault(), T0 + 3_000),
        Ok(SubmitOutcome::NeedsReceipt {
            outcome: Outcome::InfraFault,
            failure_class: FailureClass::Environment,
        })
    );
}

#[test]
fn repeat_confirmed_timeout_is_demoted_without_dropping_job() {
    let f = Fixture::new();
    let mut first = job("to-1", FORMAL);
    first.schedule.priority = 20;
    first.schedule.timeout_secs = 30;
    let same_source = first.payload.source.clone();
    let same_sha = first.payload.request.content_sha256.clone();
    f.store.enqueue(first, T0).unwrap();
    let l1 = f.run_trusted("a", T0);
    f.submit(&l1, timeout_fault(), T0 + 30_000).unwrap();
    f.settle(
        &l1,
        Outcome::InfraFault,
        Some(FailureClass::Timeout),
        T0 + 30_000,
    )
    .unwrap();

    // Identical content_sha256 arriving within repeat_timeout_window_ms (15 min) is
    // demoted to priority=0, max_attempts=1, trusted_only=1 (still runnable, zero false drops!).
    let mut repeat = job("to-2", FORMAL);
    repeat.payload.source = same_source;
    repeat.payload.request.content_sha256 = same_sha;
    repeat.schedule.priority = 20;
    repeat.schedule.timeout_secs = 30;
    f.store.enqueue(repeat, T0 + 60_000).unwrap();

    let mut fresh = job("fresh-1", FORMAL);
    fresh.schedule.priority = 20;
    f.store.enqueue(fresh, T0 + 60_001).unwrap();

    let waiting = f.store.waiting_jobs(LANE, None, 10, T0 + 60_001).unwrap();
    let ids: Vec<_> = waiting.iter().map(|j| j.request_id.as_str()).collect();
    assert_eq!(ids, ["fresh-1", "to-2"]);
    assert_eq!(waiting[1].priority, 0);
    assert!(waiting[1].trusted_only);

    // Borderline proof can still pass when a trusted worker gets to it (0% mis-rejection).
    assert_eq!(f.claim("b", T0 + 60_001).request_id, "fresh-1");
    assert_eq!(f.try_claim("c", T0 + 60_001), None, "trusted_only");
    let l2 = f.run_trusted("d", T0 + 60_001);
    assert_eq!(l2.request_id, "to-2");
    f.submit(&l2, kproof(), T0 + 80_000).unwrap();
    f.settle(&l2, Outcome::Passed, None, T0 + 80_000).unwrap();
}
