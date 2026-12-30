//! Job and lease records, scheduling defaults and lane statistics.

#[cfg(doc)]
use crate::db::Store;
use pmev_contract::pm_v1::{
    FailureClass, InternalJobState, LeanPayload, Outcome, Request, StatusView, DEFAULT_MAX_ATTEMPTS,
};
use pmev_contract::tier::MemoryTier;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationMode {
    DraftRaw,
    KproofCentral,
}

/// Scheduling facts fixed at enqueue time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobSchedule {
    /// Digest of the import closure.
    pub required_closure_id: String,
    /// Byte-weighted anchors for affinity routing.
    pub minhash: [u64; 3],
    pub min_memory_tier: MemoryTier,
    pub est_peak_ram_mb: u32,
    pub timeout_secs: u32,
    /// Higher goes first. Use it for glue jobs the host waits on.
    pub priority: u8,
    /// Whether the job may move to larger tiers or to a quorum. False for glue.
    pub escalation_allowed: bool,
    /// Total time from the first `start` across retries and escalations. Afterwards the
    /// job ends with the next fault, or when the reaper finds it waiting.
    pub run_budget_ms: Option<u64>,
    pub max_attempts: u32,
    /// Set only through [`Store::insert_canary`].
    pub canary_kind: Option<String>,
}

impl Default for JobSchedule {
    fn default() -> Self {
        Self {
            required_closure_id: "none".into(),
            minhash: [0; 3],
            min_memory_tier: MemoryTier::T1_16G,
            est_peak_ram_mb: 4_096,
            timeout_secs: 180,
            priority: 0,
            escalation_allowed: true,
            run_budget_ms: None,
            max_attempts: DEFAULT_MAX_ATTEMPTS,
            canary_kind: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct NewJob {
    pub lane_id: String,
    pub payload: LeanPayload,
    /// The `request` object as received, returned unchanged by `job_status`. `None`
    /// stores its canonical encoding.
    pub request_envelope: Option<String>,
    pub schedule: JobSchedule,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobStatus {
    pub request_envelope: String,
    /// Internal states are already mapped to what the host understands.
    pub view: StatusView,
}

/// Internal view of a job for the center.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobRecord {
    pub lane_id: String,
    pub request: Request,
    pub payload_sha256: String,
    pub submitter_member_id: Option<String>,
    pub allow_sorry: bool,
    pub schedule: JobSchedule,
    pub mode: VerificationMode,
    pub state: InternalJobState,
    pub attempts: u32,
    pub oom_escalations: u32,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
    pub first_started_at_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobLease {
    pub lease_id: String,
    pub request_id: String,
    pub worker_id: String,
    pub epoch: u64,
    pub attempt: u32,
    pub acquired_at_ms: u64,
    pub expires_at_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LeaseState {
    Claimed,
    Started,
    Submitted,
    Expired,
    Declined,
    OomEscalated,
    Faulted,
    Revoked,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseRecord {
    pub lease: JobLease,
    pub member_id: String,
    pub state: LeaseState,
    pub active: bool,
    pub reported_outcome: Option<Outcome>,
    pub reported_failure_class: Option<FailureClass>,
    pub reported_detail: Option<String>,
    pub kproof_sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseLookup {
    pub lane_id: String,
    pub lease: JobLease,
    pub canary: bool,
    pub worker_tier: MemoryTier,
    pub memory_cap_mb: u32,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct QueueCounts {
    pub queued: u64,
    pub leased: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LaneStats {
    pub formal: QueueCounts,
    pub draft: QueueCounts,
    /// Visible, unexpired worker leases in this lane, excluding central review.
    pub active_by_worker: BTreeMap<String, u64>,
}
