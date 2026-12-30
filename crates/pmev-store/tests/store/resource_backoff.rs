//! Actual SQLite leases and settlements, with a deterministic clock.
use super::common::*;
use pmev_contract::{
    pm_v1::{FailureClass, Outcome},
    tier::MemoryTier,
};
use pmev_store::*;

const WINDOW: u64 = 900_000;
const END: SubmitOutcome = SubmitOutcome::NeedsReceipt {
    outcome: Outcome::InfraFault,
    failure_class: FailureClass::ResourceLimit,
};

fn same(id: &str) -> NewJob {
    let mut job = job("same-content", FORMAL);
    job.payload.request.request_id = id.into();
    job
}

fn limited() -> WorkerReport {
    WorkerReport::InfraFault {
        failure_class: FailureClass::ResourceLimit,
        detail: Some("allocation failed".into()),
    }
}

fn settle_limit(f: &Fixture, lease: &JobLease, now: u64) {
    f.settle(
        lease,
        Outcome::InfraFault,
        Some(FailureClass::ResourceLimit),
        now,
    )
    .unwrap();
}

fn confirmed() -> Fixture {
    let f = Fixture::new();
    f.store.enqueue(same("initial"), T0).unwrap();
    let a = f.run_trusted("a", T0);
    let retry = f.submit(&a, limited(), T0 + 1).unwrap();
    assert!(matches!(retry, SubmitOutcome::Requeued { .. }));
    assert_eq!(f.submit(&a, limited(), T0 + 2).unwrap(), retry);
    let b = f.run_trusted("b", T0 + 3);
    assert_ne!(a.lease_id, b.lease_id);
    assert_eq!(f.submit(&b, limited(), T0 + 4).unwrap(), END);
    assert_eq!(f.attempts("initial"), 2);
    settle_limit(&f, &b, T0 + 5);
    f
}

fn eligible(f: &Fixture, id: &str, mut offer: ClaimFilter, now: u64) -> bool {
    offer.request_id = Some(id.into());
    !f.store.candidates(&offer, now, 1).unwrap().is_empty()
}

#[test]
fn version_seven_leases_without_claim_snapshots_are_not_evidence() {
    let f = confirmed();
    f.sql()
        .execute_batch(
            "DROP INDEX idx_jobs_claim_resource_history;
             ALTER TABLE job_leases DROP COLUMN claim_resource_profile;",
        )
        .unwrap();
    let f = f.reopen();
    let now = T0 + 6;
    f.store.enqueue(same("repeat"), now).unwrap();
    assert!(eligible(&f, "repeat", trusted("c"), now));
    assert_eq!(f.run_trusted("c", now).request_id, "repeat");
}

#[test]
fn version_eight_and_intervening_dev_leases_keep_both_confirmations() {
    let mut f = confirmed();
    let now = T0 + 6;
    f.store.enqueue(same("repeat"), now).unwrap();
    let receipt = f.store.job_status(LANE, "initial").unwrap().unwrap();
    let history = f.store.lease_history(LANE, "initial").unwrap();
    for original in [true, false] {
        // First reproduce the original 008 layout. Then simulate a rollback to
        // that build, with one claim from each binary in the same database.
        let db = f.sql();
        db.execute_batch(include_str!("../../src/008_resource_backoff.sql"))
            .unwrap();
        if original {
            db.execute_batch(
                "UPDATE job_leases SET resource_profile = claim_resource_profile;
                 ALTER TABLE job_leases DROP COLUMN claim_resource_profile;
                 DROP INDEX idx_jobs_claim_resource_history;",
            )
            .unwrap();
        } else {
            db.execute_batch(
                "UPDATE job_leases SET resource_profile = claim_resource_profile,
                     claim_resource_profile = NULL WHERE worker_id = 'b'",
            )
            .unwrap();
        }
        db.pragma_update(None, "user_version", 8).unwrap();
        drop(db);
        f = f.reopen();
        f.store.integrity_check().unwrap();
        let version: i64 = f
            .sql()
            .pragma_query_value(None, "user_version", |r| r.get(0))
            .unwrap();
        assert_eq!(version, 7);
        assert_eq!(
            f.store.job_status(LANE, "initial").unwrap().unwrap(),
            receipt
        );
        assert_eq!(f.store.lease_history(LANE, "initial").unwrap(), history);
        assert!(!eligible(&f, "repeat", trusted("c"), now));
        assert!(eligible(&f, "repeat", trusted("c"), now + WINDOW));
    }
}

#[test]
fn fresh_ids_wait_without_leases_or_receipts_and_do_not_block_other_work() {
    let f = confirmed().reopen();
    let now = T0 + 6;
    for id in ["repeat", "also-repeat"] {
        f.store.enqueue(same(id), now).unwrap();
        assert!(!eligible(&f, id, filter("c"), now));
        assert!(!eligible(&f, id, trusted("a"), now));
        let view = f.store.job_status(LANE, id).unwrap().unwrap().view;
        assert_eq!((view.attempts, view.signed), (0, None));
    }
    assert!(f.store.claim(trusted("c"), now).unwrap().is_none());
    assert!(f
        .store
        .claim_and_start(filter("d"), TTL, now)
        .unwrap()
        .is_none());
    let actual: u32 = f
        .sql()
        .query_row("SELECT count(*) FROM job_leases", [], |r| r.get(0))
        .unwrap();
    assert_eq!(actual, 2);
    f.store.enqueue(job("unrelated", FORMAL), now).unwrap();
    let mut page = f.store.waiting_jobs(LANE, None, 20, now).unwrap();
    f.store
        .mark_resource_backoffs(&mut page, &[("a", 4096), ("b", 4096), ("c", 8192)], now)
        .unwrap();
    assert_eq!(page[0].backing_off, ["a", "b"]);
    assert_eq!(page[1].backing_off, ["a", "b"]);
    assert!(page[2].backing_off.is_empty());
    assert_eq!(f.claim("c", now).request_id, "unrelated");
    assert!(!eligible(&f, "repeat", trusted("a"), T0 + WINDOW));
    // The earlier of the two trusted observations has aged out.
    let next = f.run_trusted("a", T0 + WINDOW + 1);
    assert_eq!((&*next.request_id, next.attempt), ("repeat", 1));
    f.submit(&next, kproof(), T0 + WINDOW + 2).unwrap();
    f.settle(&next, Outcome::Passed, None, T0 + WINDOW + 3)
        .unwrap();
    let signed = |id| {
        f.store
            .job_status(LANE, id)
            .unwrap()
            .unwrap()
            .view
            .signed
            .unwrap()
            .payload
    };
    assert!(signed("repeat").contains("passed"));
    assert!(signed("initial").contains("resource_limit"));
    assert_ne!(signed("initial"), signed("repeat"));
}

#[test]
fn only_comparable_execution_budgets_and_environments_wait() {
    let f = confirmed();
    let now = T0 + 10;
    let mut tight = same("tight");
    tight.schedule.est_peak_ram_mb = 2048;
    tight.schedule.timeout_secs -= 1;
    f.store.enqueue(tight, now).unwrap();
    let mut offer = trusted("c");
    offer.memory_cap_mb = 2048;
    assert!(!eligible(&f, "tight", offer.clone(), now));
    offer.memory_cap_mb = 4097;
    assert!(eligible(&f, "tight", offer, now));
    f.store
        .register_worker(profile("d", MemoryTier::T2_32G), now)
        .unwrap();
    assert!(eligible(&f, "tight", trusted("d"), now));

    let mut longer = same("longer");
    longer.schedule.timeout_secs += 1;
    let mut env = same("env");
    env.payload.request.environment_id = "lean437".into();
    let mut closure = same("closure");
    closure.schedule.required_closure_id = sha("new imports");
    let mut manifest = same("manifest");
    manifest.payload.request.manifest_version = "2".into();
    let mut draft = same("draft");
    draft.payload.request.capability = DRAFT.into();
    for j in [longer, env, closure, manifest, draft] {
        let id = j.payload.request.request_id.clone();
        let mut offer = trusted("a");
        offer.environment_ids.push("lean437".into());
        f.store.enqueue(j, now).unwrap();
        assert!(eligible(&f, &id, offer, now), "{id}");
    }
}

#[test]
fn upgrades_are_compared_to_the_claim_snapshot_and_success_breaks_the_streak() {
    let f = confirmed();
    let now = T0 + 10;
    f.store.enqueue(same("new"), now).unwrap();
    f.store
        .touch_worker_with_version("a", Some("0.4.1"), now, 0)
        .unwrap();
    f.store
        .touch_worker_with_version("b", Some("0.4.1"), now, 0)
        .unwrap();
    assert!(!eligible(&f, "new", trusted("c"), now));
    let a = f.run_trusted("a", now);
    f.submit(&a, kproof(), now + 1).unwrap();
    f.settle(&a, Outcome::Passed, None, now + 2).unwrap();
    f.store.enqueue(same("another"), now + 3).unwrap();
    assert!(eligible(&f, "another", trusted("c"), now + 3));
}

#[test]
fn operator_bypass_and_toolchain_replacement_allow_immediate_new_leases() {
    for options in [
        StoreOptions {
            resource_backoff_ms: 0,
            ..StoreOptions::default()
        },
        StoreOptions {
            resource_runtime: [7; 32],
            ..StoreOptions::default()
        },
    ] {
        let Fixture { store, dir } = confirmed();
        store.enqueue(same("retry"), T0 + 10).unwrap();
        drop(store);
        let store = Store::open(dir.path(), options).unwrap();
        let run = store
            .claim_and_start(trusted("a"), TTL, T0 + 11)
            .unwrap()
            .unwrap();
        assert_eq!(run.lease.request_id, "retry");
    }
}

#[test]
fn untrusted_report_cannot_end_formal_or_seed_global_evidence() {
    let f = Fixture::new();
    let mut j = same("first");
    j.schedule.max_attempts = 1;
    f.store.enqueue(j, T0).unwrap();
    let a = f.run("a", T0);
    assert!(matches!(
        f.submit(&a, limited(), T0 + 1).unwrap(),
        SubmitOutcome::Requeued { .. }
    ));
    assert!(f.try_claim("b", T0 + 2).is_none());
    let b = f.run_trusted("b", T0 + 2);
    assert_eq!(f.submit(&b, limited(), T0 + 3).unwrap(), END);
    settle_limit(&f, &b, T0 + 4);
    f.store.enqueue(same("second"), T0 + 5).unwrap();
    assert!(eligible(&f, "second", filter("a"), T0 + 5));
}

#[test]
fn a_larger_actual_offer_is_a_new_trial_even_on_the_same_tier() {
    let f = Fixture::new();
    f.store.enqueue(same("resource"), T0).unwrap();
    let a = f.run_trusted("a", T0);
    assert!(matches!(
        f.submit(&a, limited(), T0 + 1).unwrap(),
        SubmitOutcome::Requeued { .. }
    ));
    let mut offer = trusted("b");
    offer.memory_cap_mb = 8192;
    let b = f
        .store
        .claim_and_start(offer, TTL, T0 + 2)
        .unwrap()
        .unwrap()
        .lease;
    assert!(matches!(
        f.submit(&b, limited(), T0 + 3).unwrap(),
        SubmitOutcome::Requeued { .. }
    ));
    let c = f.run_trusted("c", T0 + 4);
    assert_eq!(f.submit(&c, limited(), T0 + 5).unwrap(), END);
    assert_eq!(f.attempts("resource"), 3);
}

#[test]
fn legacy_retry_burst_counts_real_leases_not_refunded_attempts() {
    let f = Fixture::new();
    let now = T0 + 10;
    let mut edge = filter("b");
    let mut center = trusted("a");
    for offer in [&mut edge, &mut center] {
        offer.memory_cap_mb = 12_288;
        f.store
            .register_worker(profile(&offer.worker_id, MemoryTier::T4_128G), T0)
            .unwrap();
    }
    let run = |offer: &ClaimFilter, start| {
        f.store
            .claim_and_start(offer.clone(), TTL, start)
            .unwrap()
            .unwrap()
            .lease
    };
    for (i, id) in ["first", "second"].into_iter().enumerate() {
        let start = T0 + i as u64 * 5;
        f.store.enqueue(same(id), start).unwrap();
        // Flat legacy scheduler decisions, including a center that only
        // became available after the initial edge report.
        let retry = || oom(Some(MemoryTier::T1_16G));
        let b = run(&edge, start);
        f.submit(&b, retry(), start + 1).unwrap();
        let a = run(&center, start + 2);
        assert_eq!(f.submit(&a, retry(), start + 3).unwrap(), END);
        settle_limit(&f, &a, start + 4);
        assert_eq!(f.attempts(id), 1);
        assert_eq!(f.store.lease_history(LANE, id).unwrap().len(), 2);
    }
    for i in 2..230 {
        f.store.enqueue(same(&format!("shadow-{i}")), now).unwrap();
    }
    let mut page = f.store.waiting_jobs(LANE, None, 256, now).unwrap();
    assert_eq!(page.len(), 228);
    f.store
        .mark_resource_backoffs(&mut page, &[("a", 12_288), ("b", 12_288)], now)
        .unwrap();
    assert!(page.iter().all(|j| j.backing_off.len() == 2));
    assert!(f
        .store
        .claim_and_start(center.clone(), TTL, now)
        .unwrap()
        .is_none());
    assert!(f.store.claim(edge, now).unwrap().is_none());
    let actual: u32 = f
        .sql()
        .query_row("SELECT count(*) FROM job_leases", [], |r| r.get(0))
        .unwrap();
    assert_eq!(actual, 4);
    center.memory_cap_mb += 1;
    let larger = run(&center, now);
    assert_eq!(
        (larger.request_id.as_str(), larger.attempt),
        ("shadow-2", 1)
    );
}

#[test]
fn mixed_versions_cool_only_the_confirmed_edge_and_preserve_upgrades() {
    let f = Fixture::new();
    for (worker, version) in [("a", "0.4.0"), ("b", "0.2.0"), ("c", "0.2.0")] {
        f.store
            .touch_worker_with_version(worker, Some(version), T0, 0)
            .unwrap();
    }
    for (i, id) in ["first", "second"].into_iter().enumerate() {
        let now = T0 + i as u64 * 10;
        f.store.enqueue(same(id), now).unwrap();
        let edge = f.run("b", now);
        f.submit(&edge, oom(Some(MemoryTier::T1_16G)), now + 1)
            .unwrap();
        let center = f.run_trusted("a", now + 2);
        assert_eq!(f.submit(&center, limited(), now + 3).unwrap(), END);
        settle_limit(&f, &center, now + 4);
    }
    let f = f.reopen();
    let now = T0 + 20;
    f.store.enqueue(same("repeat"), now).unwrap();
    let mut page = f.store.waiting_jobs(LANE, None, 10, now).unwrap();
    f.store
        .mark_resource_backoffs(&mut page, &[("b", 4096), ("c", 4096)], now)
        .unwrap();
    assert_eq!(page[0].backing_off, ["b"]);
    assert!(f.try_claim("b", now).is_none());
    assert!(f
        .store
        .claim_and_start(trusted("a"), TTL, now)
        .unwrap()
        .is_none());
    assert!(eligible(&f, "repeat", filter("c"), now));
    let mut larger = filter("b");
    larger.memory_cap_mb += 1;
    assert!(eligible(&f, "repeat", larger, now));
    assert!(!eligible(&f, "repeat", filter("b"), T0 + WINDOW));
    assert!(eligible(&f, "repeat", filter("b"), T0 + WINDOW + 1));
    f.store
        .touch_worker_with_version("b", Some("0.4.1"), now, 0)
        .unwrap();
    assert_eq!(f.run("b", now).request_id, "repeat");
}

#[test]
fn first_center_resource_fault_at_t4_decides_without_an_identical_retry() {
    let f = Fixture::new();
    f.store
        .register_worker(profile("a", MemoryTier::T4_128G), T0)
        .unwrap();
    for (i, report) in [limited(), oom(Some(MemoryTier::T1_16G))]
        .into_iter()
        .enumerate()
    {
        let id = format!("top-{i}");
        f.enqueue(&id);
        let mut offer = trusted("a");
        offer.memory_cap_mb = 12_288;
        let lease = f
            .store
            .claim_and_start(offer, TTL, T0)
            .unwrap()
            .unwrap()
            .lease;
        assert_eq!(lease.request_id, id);
        assert_eq!(f.submit(&lease, report, T0 + 1).unwrap(), END);
        settle_limit(&f, &lease, T0 + 2);
        assert_eq!(f.attempts(&id), 1);
        assert_eq!(f.store.lease_history(LANE, &id).unwrap().len(), 1);
    }
}

#[test]
fn a_true_promotion_takes_precedence_over_prior_flat_failures() {
    let f = Fixture::new();
    f.store.enqueue(same("promote"), T0).unwrap();
    let a = f.run_trusted("a", T0);
    f.submit(&a, limited(), T0 + 1).unwrap();
    let b = f.run_trusted("b", T0 + 2);
    let tier = MemoryTier::T2_32G;
    assert_eq!(
        f.submit(&b, oom(Some(tier)), T0 + 3).unwrap(),
        SubmitOutcome::Escalated { tier }
    );
    let job = f.store.job(LANE, "promote").unwrap().unwrap();
    assert_eq!((job.attempts, job.oom_escalations), (1, 1));
}

#[test]
fn single_attempt_jobs_need_two_independent_settlements_and_an_active_job_can_finish() {
    let f = Fixture::new();
    f.store.enqueue(same("active"), T0).unwrap();
    let running = f.run("d", T0);
    for (i, id) in ["first", "second"].into_iter().enumerate() {
        let now = T0 + 10 * i as u64;
        let mut j = same(id);
        j.schedule.max_attempts = 1;
        f.store.enqueue(j, now).unwrap();
        let l = f.run_trusted("a", now);
        assert_eq!(f.submit(&l, limited(), now + 1).unwrap(), END);
        settle_limit(&f, &l, now + 2);
    }
    f.store.enqueue(same("third"), T0 + 20).unwrap();
    assert!(!eligible(&f, "third", filter("d"), T0 + 20));
    f.submit(&running, limited(), T0 + 21).unwrap();
    assert_eq!(f.run_trusted("a", T0 + 22).request_id, "active");
}
