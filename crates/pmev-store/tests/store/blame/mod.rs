//! Decision D32: a delivered result survives trouble of the center, and one member
//! cannot end a job.
use crate::common::*;
use pmev_contract::{
    pm_v1::{FailureClass, JobState, Outcome},
    tier::MemoryTier::{T1_16G as T1, T2_32G as T2},
};
use pmev_store::*;

const LONG: u64 = 1_000 * TTL;
const MEMBER_BACKOFF: u64 = 600_000;

fn state(f: &Fixture, id: &str) -> (JobState, u32) {
    let view = f.store.job_status(LANE, id).unwrap().unwrap().view;
    view.validate().unwrap();
    (view.state, view.attempts)
}

fn add_worker(f: &Fixture, id: &str, member: &str) {
    let mut twin = profile(id, T1);
    twin.member_id = member.into();
    f.store.register_worker(twin, T0).unwrap();
}

// Keep the original blame:: test paths for --exact filters.
include!("certificates.rs");
include!("fault_accounting.rs");
include!("declines.rs");
include!("disputes.rs");
