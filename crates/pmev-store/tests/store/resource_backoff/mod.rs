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

// Keep resource_backoff::<test> paths stable for --exact filters.
include!("migrations.rs");
include!("eligibility.rs");
include!("settlement.rs");
include!("retries.rs");
include!("escalation.rs");
include!("rollback.rs");
include!("rollback_mixed.rs");
include!("rollback_durable.rs");
mod rollback_order;
