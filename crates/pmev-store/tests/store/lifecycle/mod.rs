use crate::common::*;
use pmev_contract::{
    edge_v2::TrustState,
    pm_v1::{EnqueueStatus, FailureClass, InternalJobState, JobState, LeanPayload, Outcome},
    tier::MemoryTier,
};
use pmev_store::*;

fn timeout_fault() -> WorkerReport {
    WorkerReport::InfraFault {
        failure_class: FailureClass::Timeout,
        detail: Some("the job exceeded its time limit".into()),
    }
}

// Keep the original lifecycle::<test> paths in the test harness.
include!("queue.rs");
include!("leases.rs");
include!("completion.rs");
include!("timeouts.rs");
include!("member_faults.rs");
include!("certificates.rs");
