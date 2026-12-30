use crate::common::*;
use pmev_contract::tier::MemoryTier::{self, T1_16G as T1, T2_32G as T2, T3_64G as T3};
use pmev_store::*;

/// What the scheduler decides after one untrusted report.
fn report(preferred: MemoryTier, trusted_only: bool, exclude: bool, state: &str) -> WorkerReport {
    decide(T1, preferred, trusted_only, exclude, state)
}

fn decide(
    min_tier: MemoryTier,
    preferred_tier: MemoryTier,
    trusted_only: bool,
    exclude: bool,
    state: &str,
) -> WorkerReport {
    WorkerReport::OomExceededTier {
        detail: "oom".into(),
        next: ResourceDecision::Retry {
            min_tier,
            min_offer_mb: 0,
            preferred_tier,
            trusted_only,
        },
        exclude_member: exclude,
        state: state.into(),
    }
}

fn waiting(f: &Fixture, now: u64) -> Vec<WaitingJob> {
    f.store.waiting_jobs(LANE, None, 100, now).unwrap()
}

fn run_full_t1(f: &Fixture, worker: &str) -> JobLease {
    let mut wants = filter(worker);
    wants.memory_cap_mb = MemoryTier::T1_FULL_RAM_MB / 2;
    let lease = f.store.claim(wants, T0).unwrap().unwrap().lease;
    f.store.start(&lease.lease_ref(), worker, TTL, T0).unwrap();
    lease
}

// Keep the original escalation::<test> paths in the test harness.
include!("decisions.rs");
include!("waiting.rs");
