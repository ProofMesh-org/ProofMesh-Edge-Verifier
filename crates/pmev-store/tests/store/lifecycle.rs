use crate::common::*;
use pmev_contract::{
    edge_v2::TrustState,
    pm_v1::{EnqueueStatus, FailureClass, InternalJobState, JobState, LeanPayload, Outcome},
    tier::MemoryTier,
};
use pmev_store::*;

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
    assert_eq!((local.busy_slots, local.total_slots), (1, 1));
    let other = snapshot("ax", 1);
    assert_eq!(other.workers[0].record.profile.worker_id, "a");
    assert_eq!(other.workers[0].active_jobs, 2);
    assert_eq!((other.busy_slots, other.total_slots), (1, 1));
    for (lane, mut full) in [(LANE, local), ("ax", other)] {
        assert_eq!(full.formal.leased, 1);
        full.workers.clear();
        assert_eq!(snapshot(lane, 0), full);
    }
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

fn timeout_fault() -> WorkerReport {
    WorkerReport::InfraFault {
        failure_class: FailureClass::Timeout,
        detail: Some("the job exceeded its time limit".into()),
    }
}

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

/// D33 anti-timeout-spoofing redline:
/// 1. Honest untrusted wall-clock timeouts (>= 90% of `timeout_secs`) are NOT blamed while
///    awaiting center confirmation or after the center confirms `infra_fault/timeout`.
/// 2. Early/instant spoofed timeouts (< 90% elapsed) ARE blamed immediately.
/// 3. Patient spoofed timeouts (full 180s elapsed on an easy proof) ARE blamed the instant
///    the trusted center proves (`passed`) or refutes (`failed`) the job.
/// 4. Silent/expired leases (`lease_state = 'expired'`) remain blamed.
#[test]
fn d33_excludes_honest_timeouts_but_blames_spoofers_and_silence() {
    let f = Fixture::new();
    let timed_job = |id: &str| {
        let mut j = job(id, FORMAL);
        j.schedule.timeout_secs = 30; // 90% wall-clock threshold = 27s < TTL (60s)
        j
    };

    // Case 1 & 2: Honest 30s wall-clock timeout by member-a -> pending, then confirmed by trusted b.
    f.store.enqueue(timed_job("honest-to"), T0).unwrap();
    let l1 = f.run("a", T0);
    f.submit(&l1, timeout_fault(), T0 + 30_000).unwrap();
    assert_eq!(
        f.store.member_faults("member-a", 0),
        Ok(MemberFaults { runs: 1, faults: 0 }),
        "honest pending wall-clock timeout must not trigger D33"
    );
    assert_eq!(
        f.store.member_fault_status("member-a", 0, 1),
        Ok(MemberFaultStatus {
            faults: None,
            unconfirmed_timeouts: 1,
        }),
        "pending honest timeout consumes one unconfirmed-timeout slot until center confirms"
    );
    let c1 = f.run_trusted("b", T0 + 30_000);
    f.submit(&c1, timeout_fault(), T0 + 60_000).unwrap();
    f.settle(
        &c1,
        Outcome::InfraFault,
        Some(FailureClass::Timeout),
        T0 + 60_000,
    )
    .unwrap();
    assert_eq!(
        f.store.member_faults("member-a", 0),
        Ok(MemberFaults { runs: 1, faults: 0 }),
        "confirmed workload timeout must not trigger D33"
    );
    assert_eq!(
        f.store.member_fault_status("member-a", 0, 1),
        Ok(MemberFaultStatus {
            faults: None,
            unconfirmed_timeouts: 0,
        }),
        "confirmed workload timeout releases the member's unconfirmed-timeout slot"
    );

    // Case 3: Malicious early spoofer (member-c reports Timeout after 5s < 90% of 30s).
    f.store.enqueue(timed_job("early-spoof"), T0).unwrap();
    let s1 = f.run("c", T0);
    f.submit(&s1, timeout_fault(), T0 + 5_000).unwrap();
    assert_eq!(
        f.store.member_faults("member-c", 0),
        Ok(MemberFaults { runs: 1, faults: 1 }),
        "early spoofed timeout must be blamed immediately even while pending"
    );
    assert_eq!(
        f.store.member_fault_status("member-c", 0, 1),
        Ok(MemberFaultStatus {
            faults: Some(MemberFaults { runs: 1, faults: 1 }),
            unconfirmed_timeouts: 0,
        })
    );

    // Case 4: Patient malicious spoofer (member-d waits full 30s, lies on an easy job).
    f.store.enqueue(timed_job("patient-spoof"), T0).unwrap();
    let p1 = f.run("d", T0);
    f.submit(&p1, timeout_fault(), T0 + 30_000).unwrap();
    assert_eq!(
        f.store.member_faults("member-d", 0),
        Ok(MemberFaults { runs: 1, faults: 0 }),
        "pending until trusted confirmation"
    );
    assert_eq!(
        f.store.member_fault_status("member-d", 0, 5),
        Ok(MemberFaultStatus {
            faults: None,
            unconfirmed_timeouts: 1,
        }),
        "pending wall-clock timeout counts toward the R1 unconfirmed-timeout cap"
    );
    // Drain Case 3's queued `early-spoof` if it precedes `patient-spoof` in priority-30 FIFO.
    let mut c2 = f.run_trusted("b", T0 + 30_000);
    if c2.request_id == "early-spoof" {
        f.submit(&c2, kproof(), T0 + 35_000).unwrap();
        f.settle(&c2, Outcome::Passed, None, T0 + 35_000).unwrap();
        c2 = f.run_trusted("b", T0 + 35_000);
    }
    assert_eq!(c2.request_id, "patient-spoof");
    f.submit(&c2, kproof(), T0 + 40_000).unwrap();
    f.settle(&c2, Outcome::Passed, None, T0 + 40_000).unwrap();
    assert_eq!(
        f.store.member_faults("member-d", 0),
        Ok(MemberFaults { runs: 1, faults: 1 }),
        "disproved patient timeout spoof MUST be charged once center passes the job"
    );
    assert_eq!(
        f.store.member_fault_status("member-d", 0, 1),
        Ok(MemberFaultStatus {
            faults: Some(MemberFaults { runs: 1, faults: 1 }),
            unconfirmed_timeouts: 0,
        }),
        "disproved spoof moves from unconfirmed_timeouts to countable faults"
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

#[test]
fn pending_certificates_cap_and_reject_evidence_unified_blame() {
    let f = Fixture::new();
    // Register a second worker under the SAME member ("member-a") to prove
    // `pending_certificates` aggregates across Sybil workers of the same member.
    let mut a2 = profile("a2", MemoryTier::T1_16G);
    a2.member_id = "MEMBER-A".into();
    f.store.register_worker(a2, T0).unwrap();

    for id in ["p1", "p2", "p3"] {
        f.enqueue(id);
    }
    let l1 = f.run("a", T0);
    f.submit(&l1, kproof(), T0 + 1_000).unwrap();
    let l2 = f.run("a2", T0 + 1_001);
    f.submit(&l2, kproof(), T0 + 2_000).unwrap();
    assert_eq!(f.store.pending_certificates("member-a"), Ok(2));
    assert_eq!(f.store.pending_certificates("member-b"), Ok(0));

    // Rejecting one forged certificate both decrements `pending_certificates` and records
    // unified D33 blame (`fault = 1`), closing hybrid split-budget evasion while leaving
    // the job's authoritative attempt count untouched (`0`).
    f.store
        .reject_evidence(&l1.lease_ref(), "a", "forged proof", T0 + 3_000)
        .unwrap();
    assert_eq!(f.store.pending_certificates("member-a"), Ok(1));
    assert_eq!(f.store.invalid_certificates("member-a", 0), Ok(1));
    assert_eq!(f.attempts("p1"), 0);
    assert_eq!(
        f.store.member_faults("member-a", 0),
        Ok(MemberFaults { runs: 2, faults: 1 }),
        "reject_evidence must set fault = 1 so forged certs count toward D33"
    );

    // Settling the remaining certificate clears pending count to 0.
    f.settle(&l2, Outcome::Passed, None, T0 + 4_000).unwrap();
    assert_eq!(f.store.pending_certificates("member-a"), Ok(0));
}

#[test]
fn verified_accepted_certificates_enforces_exact_threshold_window_and_exclusions() {
    let f = Fixture::new();
    let mut a2 = profile("a2", MemoryTier::T1_16G);
    a2.member_id = "MEMBER-A".into();
    f.store.register_worker(a2, T0).unwrap();

    // 1. Draft passes and pending/unverified or rejected formal certs must NOT count.
    for i in 0..4 {
        let id = format!("draft-{i}");
        f.store.enqueue(job(&id, DRAFT), T0 + i).unwrap();
        let l = f.run("a", T0 + i);
        f.submit(&l, WorkerReport::DraftPassed { detail: None }, T0 + i + 100)
            .unwrap();
    }
    f.enqueue("pending-only");
    let lp = f.run("a", T0 + 500);
    f.submit(&lp, kproof(), T0 + 600).unwrap();
    f.enqueue("rejected-cert");
    let lr = f.run("a", T0 + 700);
    f.submit(&lr, kproof(), T0 + 800).unwrap();
    f.store
        .reject_evidence(&lr.lease_ref(), "a", "forged", T0 + 900)
        .unwrap();
    assert_eq!(
        f.store
            .has_verified_accepted_certificates("member-a", T0, 1),
        Ok(false)
    );

    // 2. Complete 9 accepted formal certs across workers `a` and `a2` (still below 10).
    for i in 0..9u64 {
        let id = format!("ok-{i}");
        f.enqueue(&id);
        let worker = if i % 2 == 0 { "a" } else { "a2" };
        let l = f.run(worker, T0 + 10_000 + i * 1_000);
        f.submit(&l, kproof(), T0 + 10_100 + i * 1_000).unwrap();
        f.settle(&l, Outcome::Passed, None, T0 + 10_200 + i * 1_000)
            .unwrap();
    }
    assert_eq!(
        f.store
            .has_verified_accepted_certificates("member-a", T0, 10),
        Ok(false),
        "9 accepted certificates must stay below threshold 10"
    );
    assert_eq!(
        f.store
            .has_verified_accepted_certificates("MEMBER-A", T0, 9),
        Ok(true)
    );

    // 3. 10th accepted formal cert crosses the threshold; aging out the first drops it back.
    f.enqueue("ok-9");
    let l10 = f.run("a", T0 + 20_000);
    f.submit(&l10, kproof(), T0 + 20_100).unwrap();
    f.settle(&l10, Outcome::Passed, None, T0 + 20_200).unwrap();
    assert_eq!(
        f.store
            .has_verified_accepted_certificates("member-a", T0, 10),
        Ok(true)
    );
    assert_eq!(
        f.store
            .has_verified_accepted_certificates("member-a", T0 + 10_500, 10),
        Ok(false),
        "oldest cert aged outside window must drop count back below 10"
    );
}

/// Wave 12 RT-2 regression:
/// 1. 1st and 2nd unstarted expiries across distinct jobs (honest transient network blips)
///    must NOT mark `hoarded = 1` or charge faults.
/// 2. 3rd cross-`job_id` unstarted expiry within 1h marks `hoarded = 1`, charging D33 via
///    existing `idx_leases_hoarded` (0 DDL, 0 SCAN).
/// 3. Restarting `Store` does NOT reset an active hoarder's 1h probation: the 4th distinct
///    unstarted expiry immediately marks `hoarded = 1` via `USING INDEX idx_leases_hoarded`.
/// 4. Honest worker with 1 unstarted blip + 1 wall-clock confirmed timeout stays at 0 faults.
#[test]
fn cross_job_unstarted_expiries_trigger_hoarded_without_punishing_single_blip() {
    fn claim_named(f: &Fixture, worker: &str, request_id: &str, now: u64) -> JobLease {
        let named = ClaimFilter {
            request_id: Some(request_id.into()),
            ..filter(worker)
        };
        f.store.claim(named, now).unwrap().expect("named job").lease
    }
    fn run_named(
        f: &Fixture,
        worker: &str,
        request_id: &str,
        is_trusted: bool,
        now: u64,
    ) -> JobLease {
        let base = if is_trusted {
            trusted(worker)
        } else {
            filter(worker)
        };
        let named = ClaimFilter {
            request_id: Some(request_id.into()),
            ..base
        };
        let lease = f.store.claim(named, now).unwrap().expect("named job").lease;
        f.store.start(&lease.lease_ref(), worker, TTL, now).unwrap();
        lease
    }

    let f = Fixture::new();

    // 1st distinct job unstarted expiry -> honest blip tolerance (0 hoards, 0 faults).
    f.enqueue("rt2-0");
    let l0 = claim_named(&f, "a", "rt2-0", T0);
    assert_eq!(l0.request_id, "rt2-0");
    let t1 = T0 + TTL;
    assert_eq!(f.store.reap_expired(t1, 10).unwrap().requeued.len(), 1);
    assert_eq!(
        f.store.member_fault_status("member-a", T0, 1),
        Ok(MemberFaultStatus {
            faults: None,
            unconfirmed_timeouts: 0,
        }),
        "1st unstarted blip must not be charged"
    );

    // 2nd distinct job unstarted expiry -> still tolerated (0 hoards, 0 faults).
    f.enqueue("rt2-1");
    let l1 = claim_named(&f, "a", "rt2-1", t1 + 100);
    assert_eq!(l1.request_id, "rt2-1");
    let t2 = t1 + 100 + TTL;
    assert_eq!(f.store.reap_expired(t2, 10).unwrap().requeued.len(), 1);
    assert_eq!(
        f.store.member_fault_status("member-a", T0, 1),
        Ok(MemberFaultStatus {
            faults: None,
            unconfirmed_timeouts: 0,
        }),
        "2nd unstarted blip within 1h must still not be charged"
    );

    // 3rd distinct job unstarted expiry within 1h -> cross-job hoarding trips `hoarded = 1`!
    f.enqueue("rt2-2");
    let l2 = claim_named(&f, "a", "rt2-2", t2 + 100);
    assert_eq!(l2.request_id, "rt2-2");
    let t3 = t2 + 100 + TTL;
    assert_eq!(f.store.reap_expired(t3, 10).unwrap().requeued.len(), 1);
    assert_eq!(
        f.store.member_fault_status("member-a", T0, 1),
        Ok(MemberFaultStatus {
            faults: Some(MemberFaults { runs: 1, faults: 1 }),
            unconfirmed_timeouts: 0,
        }),
        "3rd cross-job unstarted expiry within 1h MUST mark hoarded=1"
    );

    // Restart Store: in-memory WriterCtx resets, but `idx_leases_hoarded` persists probation!
    let f = f.reopen();
    f.enqueue("rt2-3");
    let l3 = claim_named(&f, "a", "rt2-3", t3 + 100);
    assert_eq!(l3.request_id, "rt2-3");
    let t4 = t3 + 100 + TTL;
    assert_eq!(f.store.reap_expired(t4, 10).unwrap().requeued.len(), 1);
    assert_eq!(
        f.store.member_fault_status("member-a", T0, 1),
        Ok(MemberFaultStatus {
            faults: Some(MemberFaults { runs: 2, faults: 2 }),
            unconfirmed_timeouts: 0,
        }),
        "post-restart 4th cross-job unstarted expiry MUST remain hoarded via idx_leases_hoarded"
    );

    // Verify zero full-table scan on the restart-persistence probe via SQLite EXPLAIN QUERY PLAN.
    let conn = f.sql();
    let mut stmt = conn
        .prepare(
            "EXPLAIN QUERY PLAN
             SELECT EXISTS (
                 SELECT 1 FROM job_leases
                 WHERE hoarded
                   AND member_id = ?1 COLLATE NOCASE
                   AND released_at_ms >= ?2
             )",
        )
        .unwrap();
    let plan: Vec<String> = stmt
        .query_map(rusqlite::params!["member-a", T0 as i64], |r| r.get(3))
        .unwrap()
        .map(std::result::Result::unwrap)
        .collect();
    let joined = plan.join(" | ");
    assert!(
        joined.contains("idx_leases_hoarded"),
        "RT-2 probe must use partial index idx_leases_hoarded, got: {joined}"
    );
    assert!(
        !joined.contains("SCAN job_leases"),
        "RT-2 probe must never full-scan job_leases, got: {joined}"
    );

    // Honest worker `c` (`member-c`): 1 single unstarted blip + 1 honest wall-clock confirmed
    // timeout stays at strictly 0 countable faults.
    f.enqueue("honest-blip");
    let _hc = claim_named(&f, "c", "honest-blip", t4 + 100);
    let t5 = t4 + 100 + TTL;
    f.store.reap_expired(t5, 10).unwrap();
    let mut to_job = job("honest-to-w12", FORMAL);
    to_job.schedule.timeout_secs = 30;
    f.store.enqueue(to_job, t5).unwrap();
    let hto = run_named(&f, "c", "honest-to-w12", false, t5 + 100);
    f.submit(&hto, timeout_fault(), t5 + 30_100).unwrap();
    let c_confirm = run_named(&f, "b", "honest-to-w12", true, t5 + 30_200);
    f.submit(&c_confirm, timeout_fault(), t5 + 60_200).unwrap();
    f.settle(
        &c_confirm,
        Outcome::InfraFault,
        Some(FailureClass::Timeout),
        t5 + 60_200,
    )
    .unwrap();
    assert_eq!(
        f.store.member_fault_status("member-c", T0, 1),
        Ok(MemberFaultStatus {
            faults: None,
            unconfirmed_timeouts: 0,
        }),
        "honest member with 1 transient blip + 1 confirmed timeout must have 0 faults"
    );
}
