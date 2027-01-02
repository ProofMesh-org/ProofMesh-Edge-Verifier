//! Jobs, leases, worker reports and final verdicts.
//!
//! ```text
//! queued -> leased -> verifying_central -> completed
//!    ^         |            |
//!    \---------/------------/   exhausted (last lease expired)
//! ```
//!
//! - A claim alone costs nothing. `start` raises `authoritative_attempts` to the
//!   attempt number of the lease; escalation, an unconfirmed failure report and a
//!   quarantine give it back. So a receipt for the current lease always carries the
//!   attempt number the host sees.
//! - A lease is over when `expires_at_ms <= now_ms`, whether or not `reap_expired`
//!   has run. All worker calls check this themselves.
//! - A formal job is completed only with a signed receipt, and only from
//!   `verifying_central`. The center holds the lease in that state, and it never
//!   expires: a slow or stopped center costs neither the result nor an attempt. Its own
//!   tries are counted by `begin_verification`. A quorum runs on a lease in this state too.
//! - Waiting for a worker never ends a job. A run budget starts with the first `start`;
//!   once used up, the job ends as `infra_fault/timeout`, never as `exhausted`.
//! - Leases are fenced by ID, epoch, attempt and worker. Epochs and lease numbers
//!   never depend on the clock.

mod blocked;
mod claim;
mod dispatch;
mod enqueue;
mod held;
mod lease;
mod member_faults;
mod queries;
mod reaper;
mod records;
mod recovery;
mod reports;
mod resource;
mod retention;
mod submit;
mod transitions;
mod validation;
mod verdict;
mod verification;
mod waiting;

#[cfg(test)]
mod tests;

pub use dispatch::{
    ActiveAllocation, ClaimFilter, ClaimedJob, JobCandidate, WaitingCursor, WaitingJob,
};
pub use records::{
    JobLease, JobRecord, JobSchedule, JobStatus, LaneStats, LeaseLookup, LeaseRecord, LeaseState,
    NewJob, QueueCounts, VerificationMode,
};
pub use reports::{
    CentralAttempt, CompletionStatus, JobEscalation, MemberFaultStatus, MemberFaults,
    PendingVerification, Postponed, ReapSummary, ResourceDecision, Submission, SubmitOutcome,
    SubmitReply, Verdict, WorkerReport,
};

pub(crate) use blocked::reclaim_blocked_drafts;
pub(crate) use claim::claimant;
pub(crate) use enqueue::{ack, insert_job, prepare_job, repeat_timeout};
pub(crate) use held::Held;
pub(crate) use lease::{center_lease, revoke_formal_lease, revoke_worker_leases, take_back};
pub(crate) use queries::{active_lease_count, lease_from_row, LEASE_COLUMNS};
pub(crate) use transitions::{release_lease, settle, Bar, Reported};
pub(crate) use validation::check_lease;
pub(crate) use verdict::{check_receipt, replay_completion};

use pmev_contract::pm_v1::{LeanPayload, Request};
use pmev_contract::tier::MemoryTier;

/// Version of the canonical payload encoding: `serde_json::to_vec` of
/// [`LeanPayload`]. Raise it whenever the encoding of an existing payload changes;
/// a test pins the digest of a sample. Stored payloads of another version are
/// compared field by field instead of by digest.
pub const PAYLOAD_FORMAT: u32 = 1;
/// Extended source envelope. Same canonical JSON, but format 1 could never
/// encode >2 MiB sources. Persist this distinction independently of OOM tiers.
const LARGE_PAYLOAD_FORMAT: u32 = 2;

/// Priority bands for `idx_jobs_waiting (lane_id, priority DESC, queue_at_ms)`.
/// - `100` (`PRIORITY_GLUE`): Host-blocking glue checks.
/// - `50`  (`PRIORITY_FAST`): Drafts and 3.9 s `center_only` refutation confirmations.
/// - `30`  (`PRIORITY_TRUSTED_CONFIRM`): Priority-inherited adjudication for untrusted
///   formal timeouts escalated to `trusted_only = 1` (prevents R1 `MAX_UNCONFIRMED_TIMEOUTS`
///   priority-inversion livelock without delaying glue/drafts).
/// - `20`  (`PRIORITY_NORMAL`): Fresh formal leaf jobs.
/// - `5`   (`PRIORITY_TIMEOUT_RETRY`): Non-`trusted_only` timeout retries (e.g. drafts).
/// - `0`   (`PRIORITY_BACKGROUND`): Repeat center-confirmed timeouts within the window.
pub const PRIORITY_GLUE: u8 = 100;
pub const PRIORITY_FAST: u8 = 50;
pub const PRIORITY_TRUSTED_CONFIRM: u8 = 30;
pub const PRIORITY_NORMAL: u8 = 20;
pub const PRIORITY_TIMEOUT_RETRY: u8 = 5;
pub const PRIORITY_BACKGROUND: u8 = 0;

pub(crate) const MAX_RECEIPT_BYTES: usize = 64 * 1024;
const MAX_TTL_MS: u64 = 24 * 60 * 60 * 1000;
const MAX_RUN_BUDGET_MS: u64 = 30 * MAX_TTL_MS;
/// See `StoreOptions::job_limit_ms`.
pub(crate) const MIN_JOB_LIMIT_MS: u64 = 3_600_000;
pub(crate) const MAX_JOB_LIMIT_MS: u64 = MAX_RUN_BUDGET_MS;

const NEVER: i64 = i64::MAX;

pub(crate) struct PreparedJob {
    pub lane_id: String,
    pub request: Request,
    envelope: String,
    payload: LeanPayload,
    pub sha256: String,
    schedule: JobSchedule,
}

pub(crate) struct Claimant {
    member_id: String,
    tier: MemoryTier,
    version: String,
}
