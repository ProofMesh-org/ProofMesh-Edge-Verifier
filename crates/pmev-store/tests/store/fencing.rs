use crate::common::*;
use pmev_contract::{
    pm_v1::{JobState, Outcome, Receipt},
    tier::MemoryTier,
};
use pmev_store::*;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc, Barrier,
};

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
        assert_eq!(f.store.active_leases("a", sampled), Ok(1));
        f.enqueue("second");
        let now = expiry + 1;
        let second = claim(now);
        assert_eq!(second.request_id, "second");

        // No reaper pass between B's claim and A's delayed request.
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
fn competing_certificate_reviews_issue_only_for_the_current_lease_once() {
    let f = Fixture::new();
    f.enqueue("r");
    let old = f.run("a", T0);
    f.submit(&old, kproof(), T0).unwrap();
    f.store
        .dispute_evidence(&old.lease_ref(), "a", "inconclusive", T0)
        .unwrap();
    let new = f.run("b", T0);
    f.submit(&new, kproof(), T0).unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let review = |lease: &JobLease, digest: &str| {
        let signed = receipt(&f.store, lease, Outcome::Passed, None);
        let calls = Arc::clone(&calls);
        f.store.complete_certificate(
            &lease.lease_ref(),
            &lease.worker_id,
            digest,
            T0,
            move || {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok(signed)
            },
        )
    };
    let digest = sha("kproof");
    stale(review(&old, &digest));
    stale(review(&new, &sha("other")));
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        f.store
            .complete_certificate(&new.lease_ref(), "b", &digest, T0, || {
                Err(StoreError::Io("sidecar failure".into()))
            }),
        Err(StoreError::Io("sidecar failure".into()))
    );
    assert_eq!(f.store.pending_certificates("member-b"), Ok(1));
    let barrier = Barrier::new(2);
    let race = || {
        barrier.wait();
        review(&new, &digest)
    };
    let answers = std::thread::scope(|s| {
        let other = s.spawn(race);
        [race(), other.join().unwrap()]
    });
    assert!(answers.contains(&Ok(CompletionStatus::Completed)));
    assert!(answers.contains(&Err(StoreError::AlreadySettled)));
    assert_eq!(review(&old, &digest), Err(StoreError::AlreadySettled));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(f.store.pending_certificates("member-b"), Ok(0));
    assert_eq!(
        f.store
            .has_verified_accepted_certificates("member-a", T0, 1),
        Ok(false)
    );
}

#[test]
fn a_quorum_or_an_unsubmitted_lease_cannot_issue_a_central_certificate() {
    let f = Fixture::new();
    f.enqueue("r");
    let held = f.run("a", T0);
    let lease = held.lease_ref();
    let review = || {
        f.store
            .complete_certificate(&lease, "a", &sha("kproof"), T0, || {
                panic!("must not issue a receipt")
            })
    };
    stale(review());
    f.submit(&held, kproof(), T0).unwrap();
    f.store.open_quorum(&lease, "a", vec![1], T0).unwrap();
    assert!(matches!(review(), Err(StoreError::VerdictNotPermitted(_))));
}

#[test]
fn a_sweep_reports_only_the_final_disposition_of_each_job() {
    let f = Fixture::new();
    let mut draft = job("draft", DRAFT);
    draft.schedule.run_budget_ms = Some(TTL);
    f.store.enqueue(draft, T0).unwrap();
    f.run("a", T0);
    f.enqueue("retry");
    f.run("b", T0);
    assert_eq!(
        f.store.reap_expired(T0 + TTL, 2).unwrap(),
        ReapSummary {
            requeued: vec![(LANE.into(), "retry".into())],
            timed_out: vec![(LANE.into(), "draft".into())],
            exhausted: vec![],
        }
    );
    assert_eq!(
        f.store.reap_expired(T0 + TTL, 2).unwrap(),
        ReapSummary::default()
    );
}

#[test]
fn the_deadline_batch_limit_is_shared_by_both_timeout_classes() {
    let f = Fixture::new();
    let end = T0 + StoreOptions::default().job_limit_ms;
    f.enqueue("formal");
    f.submit(&f.run("a", T0), fault(), T0).unwrap();
    let mut draft = job("draft", DRAFT);
    draft.schedule.run_budget_ms = Some(TTL);
    draft.schedule.priority = 100;
    f.store.enqueue(draft, end - TTL).unwrap();
    let lease = f.run("b", end - TTL);
    assert_eq!(lease.request_id, "draft");
    f.submit(&lease, fault(), end - TTL).unwrap();
    for id in ["formal", "draft"] {
        assert_eq!(
            f.store.reap_expired(end, 1).unwrap().timed_out,
            [(LANE.to_owned(), id.to_owned())]
        );
    }
    let pending = f.store.pending_verifications(None, 2).unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].lease.expires_at_ms, i64::MAX as u64);
    assert_eq!(
        f.store.reap_expired(i64::MAX as u64, 1),
        Ok(ReapSummary::default())
    );
    assert_eq!(f.store.pending_verifications(None, 2).unwrap(), pending);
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
fn submit_with_center_confirmation_and_certificate_is_needed_stay_atomic() {
    let f = Fixture::new();
    f.enqueue("r-fail");
    let unstarted = f.claim("a", T0);
    let fail = WorkerReport::Failed {
        detail: "bad".into(),
        confirmations: 2,
    };
    assert_eq!(
        f.store
            .submit_with_center_confirmation(submission(&unstarted, fail.clone()), true, T0,),
        Err(StoreError::NotStarted)
    );
    // Unstarted submission must not have flipped `center_confirms = 1`; two subsequent
    // started failures with `confirm_failure_at_center = false` settle directly.
    f.store.start(&unstarted.lease_ref(), "a", TTL, T0).unwrap();
    let r1 = f
        .store
        .submit_with_center_confirmation(submission(&unstarted, fail.clone()), false, T0)
        .unwrap();
    assert_eq!(r1.outcome, SubmitOutcome::AwaitingConfirmation);
    let second = f.run("b", T0 + 1);
    let r2 = f
        .store
        .submit_with_center_confirmation(submission(&second, fail), false, T0 + 1)
        .unwrap();
    assert_eq!(
        r2.outcome,
        SubmitOutcome::NeedsReceipt {
            outcome: Outcome::Failed,
            failure_class: pmev_contract::pm_v1::FailureClass::ProofRejected,
        }
    );

    // Certificate needed tracks unsettled submitted kproofs only.
    f.enqueue("r-cert");
    let cert_lease = f.run("a", T0 + 2);
    let sha = "a".repeat(64);
    assert_eq!(f.store.certificate_is_needed(&sha), Ok(false));
    let report = WorkerReport::KproofUploaded {
        sha256: sha.clone(),
        size_bytes: 128,
    };
    f.submit(&cert_lease, report, T0 + 2).unwrap();
    assert_eq!(f.store.certificate_is_needed(&sha), Ok(true));
    f.settle(&cert_lease, Outcome::Passed, None, T0 + 3)
        .unwrap();
    assert_eq!(f.store.certificate_is_needed(&sha), Ok(false));
}

#[test]
fn a_repeated_submission_gets_the_first_answer() {
    let f = Fixture::new();
    f.enqueue("r");
    let lease = f.run("a", T0);
    let first = f.store.submit(submission(&lease, fault()), T0).unwrap();
    assert!(!first.replayed);
    let f = f.reopen();
    f.run("b", T0);
    let again = f
        .store
        .submit(submission(&lease, fault()), T0 + 50 * TTL)
        .unwrap();
    assert!(again.replayed);
    assert_eq!(again.outcome, first.outcome);
    stale(f.store.submit(submission(&lease, kproof()), T0));
    assert_eq!(f.attempts("r"), 2, "replays change nothing");
}

#[test]
fn a_clock_set_back_does_no_harm() {
    let f = Fixture::new();
    f.enqueue("r");
    let first = f.run("a", T0);
    f.submit(&first, fault(), T0).unwrap();
    let second = f.run("b", 5);
    assert_eq!((second.epoch, second.attempt), (2, 2));
    f.submit(&second, kproof(), 1).unwrap();
    f.settle(&second, Outcome::Passed, None, 0).unwrap();
    f.store.reap_expired(0, 10).unwrap();
    f.store
        .job_status(LANE, "r")
        .unwrap()
        .unwrap()
        .view
        .validate()
        .unwrap();
}

#[test]
fn extreme_numbers_are_errors_not_panics() {
    let f = Fixture::new();
    f.enqueue("r");
    let invalid = |ok: bool| assert!(ok);
    for now in [u64::MAX, i64::MAX as u64 + 1] {
        invalid(matches!(
            f.store.enqueue(job("x", FORMAL), now),
            Err(StoreError::Invalid(_))
        ));
        invalid(matches!(
            f.store.claim(filter("a"), now),
            Err(StoreError::Invalid(_))
        ));
        invalid(matches!(
            f.store.reap_expired(now, 1),
            Err(StoreError::Invalid(_))
        ));
        invalid(matches!(
            f.store.lane_stats(LANE, now),
            Err(StoreError::Invalid(_))
        ));
    }
    let lease = f.claim("a", T0).lease_ref();
    let edge = i64::MAX as u64;
    invalid(matches!(
        f.store.start(&lease, "a", TTL, edge),
        Err(StoreError::Invalid(_))
    ));
    for ttl in [0, u64::MAX] {
        invalid(matches!(
            f.store.start(&lease, "a", ttl, T0),
            Err(StoreError::Invalid(_))
        ));
    }
    let mut huge = job("huge", FORMAL);
    huge.payload.request.work_version = u64::MAX;
    huge.schedule.minhash = [u64::MAX, 1 << 63, 0];
    f.store.enqueue(huge, T0).unwrap();
    let stored = f.store.job(LANE, "huge").unwrap().unwrap();
    assert_eq!(stored.request.work_version, u64::MAX);
    assert_eq!(stored.schedule.minhash, [u64::MAX, 1 << 63, 0]);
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
