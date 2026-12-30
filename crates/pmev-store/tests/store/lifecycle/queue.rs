type Change = fn(&mut LeanPayload);

#[test]
fn enqueue_replays_equal_payloads_and_rejects_any_difference() {
    let f = Fixture::new();
    let first = f.store.enqueue(job("r", FORMAL), T0).unwrap();
    assert_eq!(first.status, EnqueueStatus::Enqueued);
    let again = f.store.enqueue(job("r", FORMAL), T0 + 9).unwrap();
    assert_eq!(again.status, EnqueueStatus::Replayed);
    assert_eq!(again.enqueue_seq, first.enqueue_seq);

    let changes: [Change; 6] = [
        |p| p.request.work_version = 2,
        |p| p.request.delivery_id = "other".into(),
        |p| p.signatures.push("theorem u : True".into()),
        |p| p.allowed_imports = None,
        |p| p.target_module = Some("M".into()),
        |p| p.submitter_member_id = None,
    ];
    for change in changes {
        let mut other = job("r", FORMAL);
        change(&mut other.payload);
        assert_eq!(f.store.enqueue(other, T0), Err(StoreError::RequestConflict));
    }
    assert_eq!(
        f.store.load_payload(LANE, "r").unwrap(),
        payload("r", FORMAL)
    );
}

#[test]
fn lanes_are_independent_queues() {
    let f = Fixture::new();
    f.enqueue("r");
    let mut other = job("r", FORMAL);
    other.lane_id = "l2".into();
    other.payload.request.work_version = 7;
    assert_eq!(
        f.store.enqueue(other, T0).unwrap().status,
        EnqueueStatus::Enqueued
    );

    let version = |lane| {
        f.store
            .job_status(lane, "r")
            .unwrap()
            .unwrap()
            .view
            .request
            .work_version
    };
    assert_eq!((version(LANE), version("l2")), (1, 7));
    assert_eq!(f.store.job_status("l3", "r").unwrap(), None);
    assert_eq!(f.store.load_payload("l3", "r"), Err(StoreError::UnknownJob));
    assert_eq!(f.claim("a", T0).request_id, "r");
    assert_eq!(f.try_claim("b", T0), None, "the job of the other lane");
    assert_eq!(f.store.lane_stats("l2", T0).unwrap().formal.queued, 1);
}

#[test]
fn request_envelope_is_returned_byte_for_byte() {
    let f = Fixture::new();
    let mut new = job("r", FORMAL);
    let text = serde_json::to_string_pretty(&new.payload.request).unwrap();
    new.request_envelope = Some(text.clone());
    f.store.enqueue(new, T0).unwrap();
    let f = f.reopen();
    assert_eq!(
        f.store
            .job_status(LANE, "r")
            .unwrap()
            .unwrap()
            .request_envelope,
        text
    );

    let mut wrong = job("s", FORMAL);
    wrong.request_envelope = Some(text);
    assert!(matches!(
        f.store.enqueue(wrong, T0),
        Err(StoreError::Invalid(_))
    ));
    assert_eq!(f.store.job_status(LANE, "s").unwrap(), None);
}

#[test]
fn enqueue_rejected_settles_without_entering_worker_queue() {
    let f = Fixture::new();
    // Formal guard rejection lands directly in verifying_central for Settler to sign.
    let ack1 = f
        .store
        .enqueue_rejected(job("bad-formal", FORMAL), "forbidden token: sorry", T0)
        .unwrap();
    assert_eq!(ack1.status, EnqueueStatus::Enqueued);
    // Idempotent replay still returns Replayed.
    let ack2 = f
        .store
        .enqueue_rejected(job("bad-formal", FORMAL), "forbidden token: sorry", T0 + 1)
        .unwrap();
    assert_eq!(ack2.status, EnqueueStatus::Replayed);
    // Never enters the edge worker queue.
    assert_eq!(f.try_claim("a", T0 + 1), None);
    let pending = f.store.pending_verifications(None, 10).unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].lease.request_id, "bad-formal");
    assert_eq!(pending[0].reported_outcome, Outcome::Failed);
    assert_eq!(
        pending[0].reported_failure_class,
        Some(FailureClass::ProofRejected)
    );
    f.settle(
        &pending[0].lease,
        Outcome::Failed,
        Some(FailureClass::ProofRejected),
        T0 + 2,
    )
    .unwrap();
    let view = f
        .store
        .job_status(LANE, "bad-formal")
        .unwrap()
        .unwrap()
        .view;
    view.validate().unwrap();
    assert_eq!((view.state, view.attempts), (JobState::Completed, 1));

    // Draft guard rejection settles synchronously without needing a receipt.
    let d_ack = f
        .store
        .enqueue_rejected(job("bad-draft", DRAFT), "forbidden token: sorry", T0 + 3)
        .unwrap();
    assert_eq!(d_ack.status, EnqueueStatus::Enqueued);
    let dview = f.store.job_status(LANE, "bad-draft").unwrap().unwrap().view;
    dview.validate().unwrap();
    assert_eq!(dview.state, JobState::Completed);
    assert_eq!(
        dview.draft_result.unwrap().failure_class,
        Some(FailureClass::ProofRejected)
    );
}

#[test]
fn stats_and_capacity_follow_unfinished_jobs() {
    let f = Fixture::with(StoreOptions {
        max_unsettled_jobs: 3,
        ..StoreOptions::default()
    });
    f.enqueue("r1");
    f.enqueue("r2");
    f.store.enqueue(job("d", DRAFT), T0).unwrap();
    let full = || f.store.enqueue(job("r3", FORMAL), T0);
    assert_eq!(full(), Err(StoreError::CapacityExceeded));
    assert_eq!(
        f.store.enqueue(job("r1", FORMAL), T0).unwrap().status,
        EnqueueStatus::Replayed,
        "repeats are fine when full"
    );
    let lease = f.run("a", T0);
    let stats = f.store.lane_stats(LANE, T0).unwrap();
    assert_eq!(
        stats.formal,
        QueueCounts {
            queued: 1,
            leased: 1
        }
    );
    assert_eq!(
        stats.draft,
        QueueCounts {
            queued: 1,
            leased: 0
        }
    );
    assert_eq!(stats.active_by_worker, [("a".to_owned(), 1)].into());
    let late = f.store.lane_stats(LANE, T0 + TTL).unwrap();
    assert!(late.active_by_worker.is_empty());
    assert_eq!(
        late.formal,
        QueueCounts {
            queued: 2,
            leased: 0
        }
    );
    f.submit(&lease, kproof(), T0).unwrap();
    let pending = f.store.lane_stats(LANE, T0 + TTL).unwrap();
    assert_eq!(pending.formal, stats.formal);
    assert!(pending.active_by_worker.is_empty());
    assert_eq!(full(), Err(StoreError::CapacityExceeded));
    f.settle(&lease, Outcome::Passed, None, T0).unwrap();
    full().unwrap();
}

#[test]
fn host_stats_limits_owned_details_after_counting_the_whole_window() {
    let f = Fixture::new();
    let since = T0 - 86_400_000;
    let online = T0 - 120_000;
    for (id, seen) in [("a", T0), ("b", online), ("c", since), ("d", since - 1)] {
        f.store.touch_worker(id, seen).unwrap();
        f.store
            .update_trust(id, |trust| trust.state = TrustState::Active)
            .unwrap();
    }
    f.enqueue("local");
    f.claim("a", T0);
    let mut other = job("other", FORMAL);
    other.lane_id = "ax".into();
    f.store.enqueue(other, T0).unwrap();
    let mut claim = filter("a");
    claim.lane_id = "ax".into();
    f.store.claim(claim, T0).unwrap().unwrap();

    // The newest worker, a, is busy in both lanes but belongs to ax. It
    // contributes load to l1 without taking its only detail slot from b.
    let snapshot = |lane, limit| {
        f.store
            .host_stats(lane, LANE, T0, since, online, limit)
            .unwrap()
    };
    let local = snapshot(LANE, 1);
    assert_eq!(local.workers.len(), 1);
    assert_eq!(local.workers[0].record.profile.worker_id, "b");
    assert_eq!(local.total_workers, 2);
    assert_eq!(local.online_workers, 1);
    assert_eq!((local.busy_slots, local.total_slots), (2, 2));
    let other = snapshot("ax", 1);
    assert_eq!(other.workers[0].record.profile.worker_id, "a");
    assert_eq!(other.workers[0].active_jobs, 2);
    assert_eq!((other.busy_slots, other.total_slots), (2, 2));
    for (lane, mut full) in [(LANE, local), ("ax", other)] {
        assert_eq!(full.formal.leased, 1);
        full.workers.clear();
        assert_eq!(snapshot(lane, 0), full);
    }
}

#[test]
fn priority_bands_boost_center_only_and_trusted_confirm_and_expose_kproof_size() {
    let f = Fixture::new();

    // 1. Fresh formal job sits at PRIORITY_NORMAL (20).
    let mut fresh = job("fresh", FORMAL);
    fresh.schedule.priority = PRIORITY_NORMAL;
    f.store.enqueue(fresh, T0).unwrap();

    // 2. Untrusted timeout escalates to trusted_only with PRIORITY_TRUSTED_CONFIRM (30)
    //    so trusted workers adjudicate it ahead of fresh priority=20 jobs (avoiding R1
    //    MAX_UNCONFIRMED_TIMEOUTS priority inversion).
    let mut esc = job("esc-to", FORMAL);
    esc.schedule.priority = PRIORITY_NORMAL;
    f.store.enqueue(esc, T0 + 1).unwrap();
    let _ = f.claim("a", T0 + 1); // claims "fresh"
    let l_esc = f.run("b", T0 + 2); // claims "esc-to"
    assert_eq!(l_esc.request_id, "esc-to");
    f.submit(&l_esc, timeout_fault(), T0 + 30_000).unwrap();

    // 3. Two untrusted members agreeing on failure with center_confirms=1 boosts to
    //    PRIORITY_FAST (50) for 3.9 s center confirmation.
    let mut refut = job("refute-me", FORMAL);
    refut.schedule.priority = PRIORITY_NORMAL;
    f.store.enqueue(refut, T0 + 30_001).unwrap();
    f.store
        .let_center_confirm_failure(LANE, "refute-me")
        .unwrap();
    let r1 = f.run("c", T0 + 30_002);
    assert_eq!(r1.request_id, "refute-me");
    f.submit(&r1, failed(), T0 + 31_000).unwrap();
    let r2 = f.run("d", T0 + 31_001);
    assert_eq!(r2.request_id, "refute-me");
    f.submit(&r2, failed(), T0 + 32_000).unwrap();

    // 4. Draft timeout retry demotes via DemoteTimeoutRetry to PRIORITY_TIMEOUT_RETRY (5).
    let mut drf = job("draft-to", DRAFT);
    drf.schedule.priority = PRIORITY_FAST;
    f.store.enqueue(drf, T0 + 32_001).unwrap();
    let ld = f.run("c", T0 + 32_002);
    assert_eq!(ld.request_id, "draft-to");
    f.submit(&ld, timeout_fault(), T0 + 40_000).unwrap();

    // Queue order strictly follows priority bands:
    // refute-me (50) > esc-to (30) > draft-to (5).
    let waiting = f.store.waiting_jobs(LANE, None, 10, T0 + 40_001).unwrap();
    let ordered: Vec<(&str, u8)> = waiting
        .iter()
        .map(|j| (j.request_id.as_str(), j.priority))
        .collect();
    assert_eq!(
        ordered,
        [
            ("refute-me", PRIORITY_FAST),
            ("esc-to", PRIORITY_TRUSTED_CONFIRM),
            ("draft-to", PRIORITY_TIMEOUT_RETRY),
        ]
    );

    // 5. PendingVerification exposes kproof_size_bytes for central_review 7:1 WFQ.
    let mut kp_job = job("with-kp", FORMAL);
    kp_job.schedule.priority = PRIORITY_GLUE;
    f.store.enqueue(kp_job, T0 + 40_002).unwrap();
    let lkp = f.run("d", T0 + 40_003);
    assert_eq!(lkp.request_id, "with-kp");
    f.submit(&lkp, kproof(), T0 + 41_000).unwrap();
    let pending = f.store.pending_verifications(None, 10).unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].lease.request_id, "with-kp");
    assert_eq!(pending[0].kproof_size_bytes, Some(10));
}
