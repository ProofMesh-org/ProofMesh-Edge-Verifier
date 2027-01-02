#[test]
fn a_lease_is_over_at_its_expiry_even_if_not_reaped() {
    let f = Fixture::new();
    f.enqueue("claimed");
    let claimed = f.claim("a", T0);
    let r = claimed.lease_ref();
    assert_eq!(claimed.expires_at_ms, T0 + TTL);
    stale(f.store.start(&r, "a", TTL, T0 + TTL));
    stale(f.store.decline(&r, "a", None, T0 + TTL));
    f.store.start(&r, "a", TTL, T0 + TTL - 1).unwrap();

    let end = T0 + 2 * TTL - 1;
    f.store.leased_payload(&r, "a", end - 1).unwrap();
    stale(f.store.leased_payload(&r, "a", end));
    stale(f.store.renew(&r, "a", TTL, end));
    stale(f.submit(&claimed, kproof(), end));
    assert_eq!(
        f.store.reap_expired(end - 1, 10).unwrap(),
        ReapSummary::default()
    );
    assert_eq!(
        f.submit(&claimed, kproof(), end - 1),
        Ok(SubmitOutcome::VerifyingCentral)
    );
}

#[test]
fn delayed_start_or_renew_cannot_reclaim_a_reassigned_slot() {
    for started in [true, false] {
        let f = Fixture::new();
        f.enqueue("first");
        let claim = |now| {
            f.store
                .claim_with_slots(filter("a"), 1, now)
                .unwrap()
                .unwrap()
                .lease
        };
        let first = claim(T0);
        let a = first.lease_ref();
        let expiry = if started {
            f.store.start(&a, "a", TTL, T0).unwrap()
        } else {
            first.expires_at_ms
        };
        // The request sampled time before it stalled outside the writer.
        let sampled = expiry - 1;
        assert_eq!(f.store.pending_upload_expiry(&a.lease_id).unwrap(), started.then_some(expiry));
        assert_eq!(f.store.active_leases("a", sampled), Ok(1));
        f.enqueue("second");
        let now = expiry + 1;
        let second = claim(now);
        assert_eq!(second.request_id, "second");

        // No reaper pass between B's claim and A's delayed request.
        assert_eq!(f.store.pending_upload_expiry(&a.lease_id).unwrap(), None);
        stale(f.store.renew(&a, "a", TTL, sampled));
        stale(f.store.start(&a, "a", TTL, sampled));
        assert_eq!(f.attempts("first"), u32::from(started));
        f.store.start(&second.lease_ref(), "a", TTL, now).unwrap();
        assert_eq!(f.store.active_leases("a", now), Ok(1));
        assert_eq!(
            f.store.reap_expired(now, 10).unwrap().requeued,
            [(LANE.into(), "first".into())]
        );
        assert_eq!(f.store.active_leases("a", now), Ok(1));
    }
}

#[test]
fn replay_cannot_record_a_new_submission_after_rollback_or_renewal() {
    let f = Fixture::new();
    f.enqueue("proof");
    let lease = f.run("a", T0);
    let report = submission(&lease, kproof());
    let r = lease.lease_ref();
    stale(f.store.started_payload(&r, "a", T0 + TTL));
    f.store.renew(&r, "a", TTL, T0 + 1).unwrap();
    stale(f.store.replay_submission(&r, "a", &report.digest));
    f.store.started_payload(&r, "a", T0 + 2).unwrap();
    let reply = f.submit(&lease, kproof(), T0 + 3).unwrap();
    let f = f.reopen();
    stale(f.store.replay_submission(&r, "b", &report.digest));
    stale(f.store.replay_submission(&r, "a", &sha("other")));
    let replay = f.store.replay_submission(&r, "a", &report.digest).unwrap();
    assert!(replay.replayed);
    assert_eq!(replay.outcome, reply);
    assert_eq!(f.store.pending_upload_expiry(&r.lease_id).unwrap(), None);
}

#[test]
fn reused_slot_stays_fenced_after_return_but_not_after_reaping_and_clock_reset() {
    let f = Fixture::new();
    f.enqueue("first");
    let first = f.run("a", T0);
    let expiry = T0 + TTL;
    f.enqueue("second");
    let second = f
        .store
        .claim_with_slots(filter("a"), 1, expiry)
        .unwrap()
        .unwrap()
        .lease;
    f.store
        .give_back(&second.lease_ref(), "a", TTL, expiry)
        .unwrap();
    let f = f.reopen();
    stale(f.store.renew(&first.lease_ref(), "a", TTL, expiry - 1));
    assert_eq!(f.store.reap_expired(expiry, 10).unwrap().requeued.len(), 1);

    // A corrected clock can put the next expiry before the previous cutoff.
    f.enqueue("third");
    let third = f
        .store
        .claim_with_slots(filter("a"), 1, T0 - TTL)
        .unwrap()
        .unwrap()
        .lease;
    assert_eq!(third.request_id, "third");
    f.store
        .start(&third.lease_ref(), "a", TTL, T0 - TTL)
        .unwrap();
}

#[test]
fn every_lease_field_is_checked() {
    let f = Fixture::new();
    f.enqueue("r");
    let lease = f.run("a", T0);
    let check = |r: &pmev_contract::edge_v2::LeaseRef, worker: &str| {
        stale(f.store.start(r, worker, TTL, T0));
        stale(f.store.renew(r, worker, TTL, T0));
        stale(f.store.decline(r, worker, None, T0));
        stale(f.store.leased_payload(r, worker, T0));
        let mut s = submission(&lease, kproof());
        s.lease = r.clone();
        s.worker_id = worker.into();
        stale(f.store.submit(s, T0));
        stale(f.store.reject_evidence(r, worker, "x", T0));
    };
    for wrong in altered(&lease.lease_ref()) {
        check(&wrong, "a");
    }
    check(&lease.lease_ref(), "b");
    f.store.leased_payload(&lease.lease_ref(), "a", T0).unwrap();
}

#[test]
fn a_worker_payload_does_not_name_the_submitter() {
    let f = Fixture::new();
    f.enqueue("r");
    let lease = f.claim("a", T0).lease_ref();
    let seen = f.store.leased_payload(&lease, "a", T0).unwrap();
    assert_eq!(seen.submitter_member_id, None);
    assert_eq!(seen.source, payload("r", FORMAL).source);
}

#[test]
fn an_expired_lease_cannot_disturb_its_successor() {
    let f = Fixture::new();
    f.enqueue("r");
    let old = f
        .store
        .claim_and_start(filter("a"), TTL, T0)
        .unwrap()
        .unwrap()
        .lease;
    let now = T0 + TTL + TTL / 2;
    assert_eq!(
        f.store.renew(&old.lease_ref(), "a", TTL, T0 + TTL / 2),
        Ok(now)
    );
    let f = f.reopen();
    assert_eq!(
        f.store.reap_expired(now - 1, 10).unwrap(),
        ReapSummary::default()
    );
    assert_eq!(f.try_claim("b", now - 1), None);
    assert_eq!(f.store.active_leases("a", now), Ok(0));
    stale(f.submit(&old, kproof(), now));
    assert_eq!(
        f.store.reap_expired(now, 10).unwrap(),
        ReapSummary {
            requeued: vec![(LANE.into(), "r".into())],
            ..ReapSummary::default()
        }
    );
    assert_eq!(
        f.store.reap_expired(now, 10).unwrap(),
        ReapSummary::default()
    );
    assert_eq!(f.try_claim("a", now), None);
    let new = f
        .store
        .claim_and_start(filter("b"), TTL, now)
        .unwrap()
        .unwrap()
        .lease;
    assert_eq!((old.epoch, new.epoch), (1, 2));
    assert_eq!((old.attempt, new.attempt), (1, 2));
    assert_ne!(old.lease_id, new.lease_id);
    stale(f.submit(&old, kproof(), now));
    // Not even with a clock set back to when it was valid.
    stale(f.submit(&old, kproof(), T0));
    stale(f.store.renew(&old.lease_ref(), "a", TTL, T0));
    assert_eq!(
        f.submit(&new, kproof(), now),
        Ok(SubmitOutcome::VerifyingCentral)
    );
    stale(f.settle(&old, Outcome::Passed, None, now));
    assert_eq!(f.store.pending_certificates("member-a"), Ok(0));
    assert_eq!(f.store.pending_certificates("member-b"), Ok(1));
    assert_eq!(
        f.settle(&new, Outcome::Passed, None, now),
        Ok(CompletionStatus::Completed)
    );
    let f = f.reopen();
    stale(f.submit(&old, kproof(), now + TTL));
    assert!(
        f.store
            .submit(submission(&new, kproof()), now + TTL)
            .unwrap()
            .replayed
    );
    assert_eq!(
        f.settle(&new, Outcome::Passed, None, now + TTL),
        Ok(CompletionStatus::Replayed)
    );
    let view = f.store.job_status(LANE, "r").unwrap().unwrap().view;
    view.validate().unwrap();
    let winner: Receipt = serde_json::from_str(&view.signed.unwrap().payload).unwrap();
    assert_eq!((view.state, view.attempts), (JobState::Completed, 2));
    assert_eq!(winner.attempt, view.attempts);
    assert_eq!(winner.lease_id, new.lease_id);
    assert_eq!(winner.epoch, new.epoch);
    assert_eq!(winner.worker_id, "b");
    let credit = |member, count| {
        f.store
            .has_verified_accepted_certificates(member, T0, count)
    };
    assert_eq!(credit("member-a", 1), Ok(false));
    assert_eq!(credit("member-b", 1), Ok(true));
    assert_eq!(credit("member-b", 2), Ok(false));
    let history = f.store.lease_history(LANE, "r").unwrap();
    assert_eq!(history.len(), 2);
    assert_eq!(history[0].state, LeaseState::Expired);
    assert_eq!(history[1].state, LeaseState::Submitted);
    assert!(history.iter().all(|item| !item.active));
}

#[test]
fn a_lost_claim_reuses_the_attempt_but_never_the_lease() {
    let f = Fixture::new();
    f.store.enqueue(job("draft", DRAFT), T0).unwrap();
    let old = f.claim("a", T0);
    let now = old.expires_at_ms;
    assert_eq!(f.store.reap_expired(now, 1).unwrap().requeued.len(), 1);
    let new = f.run("b", now);
    assert_eq!((old.attempt, new.attempt), (1, 1));
    assert_eq!((old.epoch, new.epoch), (1, 2));
    assert_ne!(old.lease_id, new.lease_id);
    stale(f.store.start(&old.lease_ref(), "a", TTL, T0));
    let pass = WorkerReport::DraftPassed { detail: None };
    stale(f.submit(&old, pass.clone(), now));
    assert_eq!(f.submit(&new, pass, now), Ok(SubmitOutcome::DraftCompleted));
    let view = f.store.job_status(LANE, "draft").unwrap().unwrap().view;
    view.validate().unwrap();
    assert_eq!((view.state, view.attempts), (JobState::Completed, 1));
    assert!(view.signed.is_none());
    assert_eq!(view.draft_result.unwrap().worker_id, "b");
}

#[test]
fn starting_twice_charges_once() {
    let f = Fixture::new();
    f.enqueue("r");
    let lease = f.claim("a", T0);
    assert_eq!(f.attempts("r"), 0);
    assert_eq!(
        f.store.started_payload(&lease.lease_ref(), "a", T0),
        Err(StoreError::NotStarted)
    );
    assert_eq!(f.submit(&lease, kproof(), T0), Err(StoreError::NotStarted));
    let start = |now| f.store.start(&lease.lease_ref(), "a", TTL, now).unwrap();
    assert_eq!(start(T0 + 1), start(T0 + 2));
    assert!(f
        .store
        .started_payload(&lease.lease_ref(), "a", T0 + 2)
        .is_ok());
    assert_eq!(f.attempts("r"), 1);
    assert_eq!(
        f.store.decline(&lease.lease_ref(), "a", None, T0),
        Err(StoreError::AlreadyStarted)
    );
}

#[test]
fn only_known_workers_of_sufficient_size_claim() {
    let f = Fixture::new();
    let mut big = job("big", FORMAL);
    big.schedule.min_memory_tier = MemoryTier::T2_32G;
    f.store.enqueue(big, T0).unwrap();
    assert_eq!(f.try_claim("a", T0), None);
    assert_eq!(
        f.store.claim(filter("nobody"), T0),
        Err(StoreError::UnknownWorker)
    );
    let mut other = filter("a");
    other.capabilities = vec![DRAFT.into()];
    f.enqueue("r");
    assert_eq!(f.store.claim(other, T0), Ok(None));
}
