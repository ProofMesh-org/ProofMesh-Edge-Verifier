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

mod draft;
mod idle;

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

// Keep the original canary:: test paths for --exact filters.
include!("visibility.rs");
include!("assignment.rs");
include!("settlement.rs");
include!("origins.rs");
