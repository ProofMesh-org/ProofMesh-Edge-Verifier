use crate::common::*;
use pmev_contract::{
    edge_v2::TrustState,
    pm_v1::{FailureClass, InternalJobState, JobState, Outcome},
    tier::MemoryTier,
};
use pmev_store::*;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

fn canary(id: &str) -> NewCanary {
    let mut job = job(&format!("req-{id}"), FORMAL);
    job.payload.request.work_id = format!("work-{id}");
    job.schedule.canary_kind = Some("false_statement".into());
    NewCanary {
        canary_id: id.into(),
        record: format!("record {id}"),
        job,
    }
}

fn insert(f: &Fixture, id: &str) {
    assert_eq!(f.store.insert_canary(canary(id), T0), Ok(true));
}

fn give(f: &Fixture, id: &str, worker: &str) {
    insert(f, id);
    assert_eq!(f.store.assign_canary(id, worker, T0), Ok(true));
}

fn claim(f: &Fixture, id: &str, worker: &str, now: u64) -> Option<JobLease> {
    let mut named = filter(worker);
    named.request_id = Some(format!("req-{id}"));
    f.store.claim(named, now).unwrap().map(|c| c.lease)
}

fn run(f: &Fixture, id: &str, worker: &str, now: u64) -> JobLease {
    let lease = claim(f, id, worker, now).expect("the canary");
    f.store.start(&lease.lease_ref(), worker, TTL, now).unwrap();
    lease
}

fn outstanding(f: &Fixture, worker: &str) -> Option<StoredCanary> {
    f.store
        .outstanding_canary(worker, LANE, FORMAL, "lean436")
        .unwrap()
}

fn ready(f: &Fixture) -> Vec<String> {
    f.store
        .ready_canaries(LANE, FORMAL, "lean436", 10)
        .unwrap()
        .into_iter()
        .map(|c| c.canary_id)
        .collect()
}

fn order(worker: &str) -> QuarantineOrder {
    QuarantineOrder {
        worker_id: worker.into(),
        reason: "accepted a false statement".into(),
        canary_kind: Some("false_statement".into()),
        sample_request_id: None,
    }
}

/// Judge as the scheduler does when the worker got it wrong.
fn convict(f: &Fixture, id: &str, worker: &str) -> Result<bool> {
    let order = order(worker);
    f.store.settle_canary(id, T0, move |trust| {
        trust.canary_failed += 1;
        trust.canary_due = false;
        trust.state = TrustState::Quarantined;
        Some(order)
    })
}

#[test]
fn canaries_look_like_real_jobs_to_the_worker_and_do_not_exist_for_the_host() {
    let f = Fixture::new();
    give(&f, "c", "b");
    f.enqueue("r");
    let real = f.run("a", T0);
    assert_eq!(real.request_id, "r", "claims never hand out a canary");
    assert_eq!(f.try_claim("b", T0), None);
    let fake = run(&f, "c", "b", T0);
    let number = |l: &JobLease| u64::from_str_radix(&l.lease_id[6..], 16).unwrap();
    assert_eq!(number(&fake), number(&real) + 1, "one shared sequence");
    assert_eq!((fake.attempt, fake.epoch), (real.attempt, real.epoch));

    assert_eq!(f.store.job_status(LANE, "req-c").unwrap(), None);
    let formal = f.store.lane_stats(LANE, T0).unwrap().formal;
    let one = QueueCounts {
        queued: 0,
        leased: 1,
    };
    assert_eq!(formal, one);
    for (lease, is_canary) in [(&real, false), (&fake, true)] {
        let found = f.store.find_lease(&lease.lease_id).unwrap().unwrap();
        assert_eq!((found.lane_id.as_str(), found.canary), (LANE, is_canary));
        assert_eq!(found.lease.lease_ref(), lease.lease_ref());
    }

    // The same report gets the same answer.
    let answer = f.submit(&real, kproof(), T0).unwrap();
    assert_eq!(f.submit(&fake, kproof(), T0), Ok(answer));
    let pending = f.store.pending_verifications(None, 10).unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].lease.lease_id, real.lease_id);
}

#[test]
fn a_failed_canary_answers_like_a_failed_job() {
    let f = Fixture::new();
    give(&f, "c", "b");
    f.enqueue("r");
    let real = f.run("a", T0);
    let fake = run(&f, "c", "b", T0);
    let answer = f.submit(&real, failed(), T0).unwrap();
    assert_eq!(f.submit(&fake, failed(), T0), Ok(answer.clone()));
    assert_eq!(f.submit(&fake, failed(), T0), Ok(answer), "resent");
    let reported = f.store.reported_canaries(10).unwrap();
    assert_eq!(reported.len(), 1);
    assert_eq!(reported[0].outcome, Outcome::Failed);
}

#[test]
fn a_canary_is_never_signed() {
    let f = Fixture::new();
    give(&f, "c", "b");
    let lease = run(&f, "c", "b", T0);
    f.submit(&lease, kproof(), T0).unwrap();
    // The job is hidden from `job`, so borrow the fields of the receipt.
    let request = canary("c").job.payload.request;
    let receipt = pmev_contract::pm_v1::Receipt::from_request_and_lease(
        &request,
        &lease.execution_lease(),
        Outcome::Passed,
        None,
        true,
        None,
    );
    let fields: std::collections::BTreeMap<String, serde_json::Value> =
        serde_json::from_str(&serde_json::to_string(&receipt).unwrap()).unwrap();
    let signed = pmev_contract::pm_v1::SignedReceipt {
        payload: serde_json::to_string(&fields).unwrap(),
        mac: sha("mac"),
        kid: None,
    };
    let result = f
        .store
        .complete(&lease.lease_ref(), "b", Verdict::Signed(signed), T0);
    assert!(
        matches!(result, Err(StoreError::VerdictNotPermitted(_))),
        "{result:?}"
    );
    let signed: i64 = f
        .sql()
        .query_row(
            "SELECT count(*) FROM jobs WHERE signed_payload IS NOT NULL",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(signed, 0);
}

#[test]
fn inserts_reject_duplicates_and_plain_jobs() {
    let f = Fixture::new();
    insert(&f, "c");
    assert_eq!(f.store.insert_canary(canary("c"), T0), Ok(false));
    // Another ID, but the content or the request ID is known already.
    let mut same_content = canary("c");
    same_content.canary_id = "c2".into();
    same_content.job.payload.request.request_id = "req-c2".into();
    assert_eq!(f.store.insert_canary(same_content, T0), Ok(false));
    f.enqueue("r");
    let mut same_request = canary("c3");
    same_request.job.payload.request.request_id = "r".into();
    assert_eq!(f.store.insert_canary(same_request, T0), Ok(false));
    let mut real_content = canary("c4");
    let real = payload("r", FORMAL);
    real_content.job.payload.source = real.source;
    real_content.job.payload.request.content_sha256 = real.request.content_sha256;
    assert_eq!(f.store.insert_canary(real_content, T0), Ok(false));
    assert_eq!(ready(&f), ["c"]);

    let mut plain = canary("c5");
    plain.job.schedule.canary_kind = None;
    assert!(matches!(
        f.store.insert_canary(plain, T0),
        Err(StoreError::Invalid(_))
    ));
    assert!(matches!(
        f.store.enqueue(canary("c6").job, T0),
        Err(StoreError::Invalid(_))
    ));
    for (id, record) in [("bad id", "x"), ("c7", "")] {
        let mut bad = canary("c7");
        bad.canary_id = id.into();
        bad.record = record.into();
        assert!(matches!(
            f.store.insert_canary(bad, T0),
            Err(StoreError::Invalid(_))
        ));
    }
}

#[test]
fn only_one_worker_ever_gets_a_canary() {
    let f = Fixture::new();
    insert(&f, "c");
    assert_eq!(claim(&f, "c", "a", T0), None, "not assigned yet");
    let wins: Vec<bool> = std::thread::scope(|scope| {
        let threads: Vec<_> = ["a", "b", "c", "d"]
            .map(|worker| {
                let store = &f.store;
                scope.spawn(move || store.assign_canary("c", worker, T0).unwrap())
            })
            .into();
        threads.into_iter().map(|t| t.join().unwrap()).collect()
    });
    assert_eq!(wins.iter().filter(|won| **won).count(), 1, "{wins:?}");
    assert_eq!(ready(&f), [""; 0]);
    let owner = ["a", "b", "c", "d"][wins.iter().position(|won| *won).unwrap()];
    for worker in ["a", "b", "c", "d"] {
        assert_eq!(outstanding(&f, worker).is_some(), worker == owner);
        if worker != owner {
            assert_eq!(claim(&f, "c", worker, T0), None);
        }
    }
    assert!(claim(&f, "c", owner, T0).is_some());
    // The database itself refuses to move it.
    let moved = f
        .sql()
        .execute("UPDATE canaries SET worker_id = 'other'", []);
    assert!(moved.is_err());
}

#[test]
fn assigning_checks_budget_and_tier_before_consuming_single_use_stock() {
    let f = Fixture::new();
    insert(&f, "small");
    let mut large = canary("large");
    large.job.schedule.min_memory_tier = MemoryTier::T2_32G;
    assert!(f.store.insert_canary(large, T0).unwrap());
    let assign = |id, mb| f.store.assign_canary_if_fits(id, "a", mb, T0).unwrap();
    assert!(!assign("small", 4_095));
    assert!(!assign("large", 16_384));
    assert_eq!(outstanding(&f, "a"), None);
    assert_eq!(ready(&f), ["large", "small"]);
    assert!(assign("small", 4_096));
    assert_eq!(ready(&f), ["large"]);
    assert!(claim(&f, "small", "a", T0).is_some());
}

#[test]
fn submitter_is_excluded_even_when_only_the_canary_remains() {
    let f = Fixture::new();
    let mut sample = canary("retained");
    sample.job.payload.submitter_member_id = Some("Member-A".into());
    assert!(f.store.insert_canary(sample, T0).unwrap());
    assert!(!f.store.assign_canary("retained", "a", T0).unwrap());
    assert!(f.store.assign_canary("retained", "b", T0).unwrap());
    let lease = run(&f, "retained", "b", T0);
    let payload = f.store.leased_payload(&lease.lease_ref(), "b", T0).unwrap();
    assert!(payload.submitter_member_id.is_none());
}

#[test]
fn parallel_claims_of_one_worker_only_take_one_sample_per_scope() {
    let f = Fixture::new();
    insert(&f, "one");
    insert(&f, "two");
    let wins = std::thread::scope(|scope| {
        let workers = ["one", "two"].map(|id| {
            let store = &f.store;
            scope.spawn(move || store.assign_canary(id, "a", T0).unwrap())
        });
        workers.map(|worker| worker.join().unwrap())
    });
    assert_ne!(wins[0], wins[1]);
    let assigned = outstanding(&f, "a").unwrap().canary_id;
    let spare = ready(&f);
    assert_eq!(spare.len(), 1);
    assert_ne!(assigned, spare[0]);
    assert!(f.store.conclude_canary(&assigned, T0).unwrap());
    assert!(f.store.assign_canary(&spare[0], "a", T0).unwrap());
}

#[test]
fn faults_and_lost_leases_return_the_canary_to_the_same_worker() {
    let f = Fixture::new();
    give(&f, "c", "a");
    let first = run(&f, "c", "a", T0);
    assert!(matches!(
        f.submit(&first, fault(), T0),
        Ok(SubmitOutcome::Requeued { .. })
    ));
    let mut now = T0 + 10 * TTL;
    assert_eq!(claim(&f, "c", "b", now), None);
    let second = run(&f, "c", "a", now);
    assert!(second.epoch > first.epoch);
    now += TTL;
    f.store.reap_expired(now, 10).unwrap();
    stale(f.submit(&second, kproof(), now));
    let waiting = outstanding(&f, "a").unwrap();
    assert_eq!(waiting.state, InternalJobState::Queued);
    assert_eq!(ready(&f), [""; 0], "still taken");
    let trust = f.store.worker("a").unwrap().unwrap();
    assert_eq!((trust.canary_passed, trust.canary_failed), (0, 0));
    assert!(trust.canary_due);
}

#[test]
fn a_canary_its_worker_cannot_run_is_withdrawn() {
    let f = Fixture::new();
    give(&f, "c", "a");
    let lease = run(&f, "c", "a", T0);
    f.submit(&lease, oom(Some(MemoryTier::T2_32G)), T0).unwrap();
    assert_eq!(outstanding(&f, "a"), None);
    assert_eq!(f.store.reported_canaries(10).unwrap(), []);
    assert_eq!(claim(&f, "c", "a", T0 + 10 * TTL), None);
}

#[test]
fn a_report_waits_for_its_judgement_across_restarts() {
    let f = Fixture::new();
    give(&f, "c", "a");
    let lease = run(&f, "c", "a", T0);
    let early = f.store.settle_canary("c", T0, |_| panic!("no result yet"));
    assert!(matches!(early, Err(StoreError::VerdictNotPermitted(_))));
    f.submit(&lease, kproof(), T0).unwrap();
    let f = f.reopen();
    f.store.reap_expired(T0 + 1_000 * TTL, 10).unwrap();
    let reported = f.store.reported_canaries(10).unwrap();
    assert_eq!(
        reported,
        [ReportedCanary {
            canary_id: "c".into(),
            record: "record c".into(),
            worker_id: "a".into(),
            member_id: "member-a".into(),
            lane_id: LANE.into(),
            lease: lease.lease_ref(),
            outcome: Outcome::Passed,
        }]
    );
    let state = outstanding(&f, "a").unwrap().state;
    assert_eq!(state, InternalJobState::VerifyingCentral);

    let judged = f.store.settle_canary("c", T0, |trust| {
        trust.canary_passed += 1;
        trust.canary_due = false;
        trust.state = TrustState::Active;
        None
    });
    assert_eq!(judged, Ok(true));
    let again = f.store.settle_canary("c", T0, |_| panic!("judged twice"));
    assert_eq!(again, Ok(false));
    let trust = f.store.worker("a").unwrap().unwrap();
    assert_eq!((trust.canary_passed, trust.canary_due), (1, false));
    assert_eq!(trust.trust_state, TrustState::Active);
    assert_eq!(f.store.reported_canaries(10).unwrap(), []);
    assert_eq!(outstanding(&f, "a"), None);
    let old = f.store.find_lease(&lease.lease_id).unwrap().unwrap();
    assert!(old.canary, "finished leases can still be found");
}

#[test]
fn a_conviction_takes_everything_unverified_from_the_worker() {
    let f = Fixture::new();
    give(&f, "c", "a");
    f.enqueue("submitted");
    let submitted = f.run("a", T0);
    f.submit(&submitted, kproof(), T0).unwrap();
    f.enqueue("running");
    let running = f.run("a", T0);
    let lease = run(&f, "c", "a", T0);
    f.submit(&lease, kproof(), T0).unwrap();
    assert_eq!(f.store.pending_verifications(None, 10).unwrap().len(), 1);

    assert_eq!(convict(&f, "c", "a"), Ok(true));
    assert_eq!(convict(&f, "c", "a"), Ok(false), "counted once");
    let worker = f.store.worker("a").unwrap().unwrap();
    assert_eq!(worker.trust_state, TrustState::Quarantined);
    assert_eq!(worker.quarantined_by.as_deref(), Some("c"));
    assert_eq!((worker.canary_failed, worker.canary_due), (1, false));
    let due = f.store.due_quarantine_reports(T0, 10).unwrap();
    assert_eq!(due.len(), 1);

    // Both real jobs are back, and neither lost an attempt.
    assert_eq!(f.store.pending_verifications(None, 10).unwrap(), []);
    for (id, old) in [("submitted", &submitted), ("running", &running)] {
        let view = f.store.job_status(LANE, id).unwrap().unwrap().view;
        assert_eq!((view.state, view.attempts), (JobState::Queued, 0), "{id}");
        stale(f.settle(old, Outcome::Passed, None, T0));
    }
    for _ in 0..2 {
        let next = f.run("b", T0);
        assert_eq!((next.attempt, next.epoch), (1, 2));
        f.submit(&next, kproof(), T0).unwrap();
        f.settle(&next, Outcome::Passed, None, T0).unwrap();
    }
}

#[test]
fn a_bad_or_panicking_judge_changes_nothing() {
    let f = Fixture::new();
    give(&f, "c", "a");
    let lease = run(&f, "c", "a", T0);
    f.submit(&lease, kproof(), T0).unwrap();
    let before = f.store.worker("a").unwrap();
    // Quarantined without an order, an order against someone else, and a panic.
    let silent = f.store.settle_canary("c", T0, |trust| {
        trust.state = TrustState::Quarantined;
        None
    });
    assert!(matches!(silent, Err(StoreError::Invalid(_))), "{silent:?}");
    let other = f.store.settle_canary("c", T0, |trust| {
        trust.canary_failed += 1;
        Some(order("b"))
    });
    assert!(matches!(other, Err(StoreError::Invalid(_))), "{other:?}");
    let panicked = f.store.settle_canary("c", T0, |trust| {
        trust.canary_failed += 1;
        panic!("judge failed")
    });
    assert_eq!(panicked, Err(StoreError::Panicked));
    assert_eq!(f.store.worker("a").unwrap(), before);
    assert_eq!(f.store.reported_canaries(10).unwrap().len(), 1);
    assert_eq!(convict(&f, "c", "a"), Ok(true), "the store still works");
}

#[test]
fn withdrawing_ends_the_lease() {
    let f = Fixture::new();
    give(&f, "c", "a");
    let lease = run(&f, "c", "a", T0);
    assert_eq!(f.store.conclude_canary("c", T0), Ok(true));
    assert_eq!(f.store.conclude_canary("c", T0), Ok(false));
    stale(f.submit(&lease, kproof(), T0));
    let judged = Arc::new(AtomicBool::new(false));
    let flag = judged.clone();
    let settled = f.store.settle_canary("c", T0, move |_| {
        flag.store(true, Ordering::SeqCst);
        None
    });
    assert_eq!(settled, Ok(false));
    assert!(!judged.load(Ordering::SeqCst));
    assert_eq!(outstanding(&f, "a"), None);
    insert(&f, "d");
    assert_eq!(f.store.conclude_canary("d", T0), Ok(true));
    assert_eq!(f.store.assign_canary("d", "a", T0), Ok(false));
    assert_eq!(
        f.store.conclude_canary("none", T0),
        Err(StoreError::UnknownJob)
    );
}

#[test]
fn a_wrong_conviction_can_be_undone_once() {
    for told in [false, true] {
        let f = Fixture::new();
        give(&f, "c", "a");
        let lease = run(&f, "c", "a", T0);
        f.submit(&lease, kproof(), T0).unwrap();
        convict(&f, "c", "a").unwrap();
        let report = f.store.due_quarantine_reports(T0, 10).unwrap()[0].report_id;
        if told {
            f.store.quarantine_report_done(report, T0).unwrap();
        }
        assert_eq!(f.store.rescind_quarantine("a", "other", T0), Ok(None));
        assert_eq!(
            f.store.rescind_quarantine("a", "c", T0),
            Ok(Some(RescindOutcome {
                host_may_know: told
            }))
        );
        assert_eq!(f.store.rescind_quarantine("a", "c", T0), Ok(None));
        let worker = f.store.worker("a").unwrap().unwrap();
        assert_eq!(worker.trust_state, TrustState::Probation);
        assert_eq!((worker.canary_failed, worker.canary_due), (0, true));
        assert_eq!(worker.quarantined_by, None);
        assert_eq!(f.store.due_quarantine_reports(T0, 10).unwrap(), []);
        f.enqueue("r");
        f.claim("a", T0);
    }
}

#[test]
fn a_quarantine_for_another_reason_is_not_undone_by_a_canary() {
    let f = Fixture::new();
    give(&f, "c", "a");
    let lease = run(&f, "c", "a", T0);
    f.submit(&lease, kproof(), T0).unwrap();
    f.store.quarantine_worker(order("a"), T0).unwrap();
    assert_eq!(convict(&f, "c", "a"), Ok(false), "its canary went with it");
    assert_eq!(f.store.rescind_quarantine("a", "c", T0), Ok(None));
    let worker = f.store.worker("a").unwrap().unwrap();
    assert_eq!(worker.trust_state, TrustState::Quarantined);
}

#[test]
fn members_are_matched_with_work_they_touched() {
    let f = Fixture::new();
    let saw = |member: &str, work: &str| f.store.member_saw_work(member, "project", work).unwrap();
    f.enqueue("r");
    assert!(saw("AUTHOR", "work"), "submitted it");
    assert!(!saw("member-a", "work"));
    f.claim("a", T0);
    assert!(saw("Member-A", "work"), "claimed it");
    assert!(!saw("member-b", "work"));
    insert(&f, "c");
    assert!(!saw("member-b", "work-c"));
    f.store.assign_canary("c", "b", T0).unwrap();
    assert!(saw("member-b", "work-c"), "was given it");
    assert!(!f
        .store
        .member_saw_work("member-b", "elsewhere", "work-c")
        .unwrap());
}

#[test]
fn origins_are_passed_real_jobs_with_a_payload() {
    let f = Fixture::new();
    let origins = |limit| {
        let found = f
            .store
            .canary_origins(LANE, FORMAL, "lean436", limit)
            .unwrap();
        let ids = found.into_iter().map(|p| p.request.request_id);
        ids.collect::<Vec<_>>()
    };
    give(&f, "c", "a");
    let fake = run(&f, "c", "a", T0);
    f.submit(&fake, kproof(), T0).unwrap();
    f.store.settle_canary("c", T0, |_| None).unwrap();
    for (id, at) in [("old", T0), ("new", T0 + 1)] {
        f.enqueue(id);
        let lease = f.run("b", at);
        f.submit(&lease, kproof(), at).unwrap();
        f.settle(&lease, Outcome::Passed, None, at).unwrap();
    }
    let mut last = job("faulty", FORMAL);
    last.schedule.max_attempts = 1;
    f.store.enqueue(last, T0).unwrap();
    let lease = f.run_trusted("b", T0 + 2);
    f.submit(&lease, fault(), T0 + 2).unwrap();
    let class = Some(FailureClass::Environment);
    f.settle(&lease, Outcome::InfraFault, class, T0 + 2)
        .unwrap();
    f.enqueue("waiting");
    assert_eq!(origins(10), ["new", "old"]);
    assert_eq!(origins(1), ["new"]);
}

#[test]
fn origin_inventory_separates_unsigned_drafts_empty_scopes_and_damaged_payloads() {
    let f = Fixture::new();
    f.store.enqueue(job("draft", DRAFT), T0).unwrap();
    let pass = WorkerReport::DraftPassed { detail: None };
    f.submit(&f.run("a", T0), pass, T0).unwrap();
    let origins = |cap, env| f.store.canary_origin_batch(LANE, cap, env, 10).unwrap();
    assert_eq!(origins(DRAFT, "lean436"), (Vec::new(), 0));
    assert_eq!(origins(FORMAL, "lean436"), (Vec::new(), 0));

    f.enqueue("real");
    let lease = f.run("a", T0);
    f.submit(&lease, kproof(), T0).unwrap();
    f.settle(&lease, Outcome::Passed, None, T0).unwrap();
    assert_eq!(origins(FORMAL, "other"), (Vec::new(), 0));
    assert_eq!(origins("lean4:l1-glue", "lean436"), (Vec::new(), 0));
    assert_eq!(
        origins(FORMAL, "lean436"),
        (vec![payload("real", FORMAL)], 0)
    );
    let real = f.store.job(LANE, "real").unwrap().unwrap();
    assert!(f
        .store
        .canary_content_in_use(&real.request.content_sha256)
        .unwrap());
    assert!(!f.store.canary_content_in_use(&sha("unused")).unwrap());
    let file = f
        .dir
        .path()
        .join("blobs/payloads")
        .join(format!("{}.zst", real.payload_sha256));
    std::fs::write(file, b"damaged").unwrap();
    assert_eq!(origins(FORMAL, "lean436"), (Vec::new(), 1));
}

#[test]
fn canary_substitution_shares_the_worker_slot_ceiling() {
    let f = Fixture::new();
    f.enqueue("real");
    let lease = f.run("a", T0);
    give(&f, "probe", "a");
    let mut named = filter("a");
    named.request_id = Some("req-probe".into());
    assert_eq!(f.store.claim_with_slots(named.clone(), 1, T0), Ok(None));
    // A submitted certificate can still be pending review without using a slot.
    f.submit(&lease, kproof(), T0).unwrap();
    assert!(f.store.claim_with_slots(named, 1, T0).unwrap().is_some());
    f.enqueue("next");
    assert_eq!(f.store.claim_with_slots(filter("a"), 1, T0), Ok(None));
}
