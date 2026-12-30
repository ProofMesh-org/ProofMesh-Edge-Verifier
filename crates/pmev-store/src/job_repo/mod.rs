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

mod claim;
mod enqueue;
mod held;
mod lease;
mod member_faults;
mod queries;
mod reaper;
mod recovery;
mod retention;
mod submit;
mod transitions;
mod validation;
mod verdict;
mod verification;
mod waiting;

#[cfg(test)]
mod tests;

pub(crate) use claim::claimant;
pub(crate) use enqueue::{insert_job, prepare_job};
pub(crate) use held::Held;
pub(crate) use lease::{center_lease, revoke_worker_leases, take_back};
pub(crate) use queries::{lease_from_row, LEASE_COLUMNS};
pub(crate) use transitions::{release_lease, settle, Bar, Reported};
pub(crate) use validation::check_lease;
pub(crate) use verdict::{check_receipt, replay_completion};

#[cfg(doc)]
use crate::db::Store;
use pmev_contract::edge_v2::LeaseRef;
use pmev_contract::pm_v1::{
    FailureClass, InternalJobState, LeanPayload, Outcome, Request, SignedReceipt, StatusView,
    DEFAULT_MAX_ATTEMPTS,
};
use pmev_contract::tier::MemoryTier;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Version of the canonical payload encoding: `serde_json::to_vec` of
/// [`LeanPayload`]. Raise it whenever the encoding of an existing payload changes;
/// a test pins the digest of a sample. Stored payloads of another version are
/// compared field by field instead of by digest.
pub const PAYLOAD_FORMAT: u32 = 1;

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
pub struct ClaimFilter {
    pub lane_id: String,
    /// A registered worker. Member, tier and trust come from its record.
    pub worker_id: String,
    pub capabilities: Vec<String>,
    pub ip_prefix_16: String,
    /// Environments the worker can run, that is, whose toolchain it has installed. It
    /// gets no job or canary of another one; empty means none at all.
    pub environment_ids: Vec<String>,
    /// Time to `start` or `renew`. Keep it short.
    pub start_ttl_ms: u64,
    /// From the configuration of the center, never from the worker.
    pub trusted: bool,
    /// Memory limit the lease gives to the sandbox. Kept with the lease.
    pub memory_cap_mb: u32,
    /// Claim exactly this job, if it is eligible. The only way to claim a canary.
    pub request_id: Option<String>,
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimedJob {
    pub lease: JobLease,
    /// `job.submitter_member_id == None` means self-verification could not be ruled
    /// out, not that it was.
    pub job: JobRecord,
}

/// A job the given worker could claim now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobCandidate {
    pub request_id: String,
    pub required_closure_id: String,
    pub minhash: [u64; 3],
    pub min_memory_tier: MemoryTier,
    pub est_peak_ram_mb: u32,
    pub priority: u8,
    pub created_at_ms: u64,
    queue_at_ms: i64,
    job_id: i64,
    attempts: u32,
    last_epoch: i64,
}

/// What a worker reports for a started lease.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkerReport {
    /// The source does not compile. A formal job needs `confirmations` different
    /// members to say so, see also [`Store::let_center_confirm_failure`].
    Failed {
        detail: String,
        confirmations: u32,
    },
    /// Out of memory or another resource. The scheduler has decided what follows.
    OomExceededTier {
        detail: String,
        next: ResourceDecision,
        /// Keep untrusted nodes of this member away from the job from now on.
        exclude_member: bool,
        /// State of the scheduler for this job, returned by [`Store::escalation`].
        state: String,
    },
    InfraFault {
        failure_class: FailureClass,
        detail: Option<String>,
    },
    DraftPassed {
        detail: Option<String>,
    },
    /// The certificate, of any size, was received and staged for the central kernel.
    KproofUploaded {
        sha256: String,
        size_bytes: u64,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResourceDecision {
    /// Run again under the same attempt number. No value may be relaxed, and neither
    /// tier can rise to more than one above that of the reporting worker.
    Retry {
        /// Smaller nodes may not run the job. Rises only on the word of a trusted node or
        /// when another member ran out of memory as well, see decision D35.
        min_tier: MemoryTier,
        /// A confirmed lower bound on the offer, in MiB. Zero leaves the estimate unchanged.
        min_offer_mb: u32,
        /// Where the job should go if a node is there, at least `min_tier`. Kept for the
        /// scheduler; claims do not look at it. Counted as an escalation when it rises.
        preferred_tier: MemoryTier,
        trusted_only: bool,
    },
    /// The job ends as `infra_fault/resource_limit`.
    Finish,
}

/// What must survive a restart to go on escalating a job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobEscalation {
    pub min_tier: MemoryTier,
    pub preferred_tier: MemoryTier,
    pub escalations: u32,
    pub escalation_allowed: bool,
    pub trusted_only: bool,
    /// Run budgets count from here. `None` if no worker ever started the job.
    pub first_started_at_ms: Option<u64>,
    pub excluded_members: Vec<String>,
    /// As last submitted; `None` before the first resource report.
    pub state: Option<String>,
}

/// A live worker allocation across all lanes. Submitted leases belong to the
/// center and consume neither worker capacity nor submitter slots.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveAllocation {
    pub worker_id: String,
    pub memory_cap_mb: u32,
    pub release_ms: u64,
    pub submitter_member_id: Option<String>,
    pub canary: bool,
}

/// Position in the list of waiting jobs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WaitingCursor {
    priority: u8,
    queue_at_ms: i64,
    job_id: i64,
}

/// A job without a lease, with everything that limits who may run it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WaitingJob {
    /// Pass to [`Store::waiting_jobs`] to continue after this job.
    pub cursor: WaitingCursor,
    pub request_id: String,
    pub capability: String,
    pub environment_id: String,
    pub required_closure_id: String,
    pub minhash: [u64; 3],
    pub est_peak_ram_mb: u32,
    pub timeout_secs: u32,
    pub priority: u8,
    pub created_at_ms: u64,
    /// Fences temporary scheduling preferences to the lease that produced them.
    pub last_epoch: u64,
    pub first_started_at_ms: Option<u64>,
    /// End of the run budget. `None` before the first start.
    pub deadline_ms: Option<u64>,
    pub min_tier: MemoryTier,
    /// See [`ResourceDecision::Retry`].
    pub preferred_tier: MemoryTier,
    pub oom_escalations: u32,
    pub escalation_allowed: bool,
    pub trusted_only: bool,
    pub submitter_member_id: Option<String>,
    /// Does not apply to trusted nodes.
    pub excluded_members: Vec<String>,
    /// Reported a failure already, handed in a worthless certificate, or has to wait after
    /// a fault or silence. Applies to trusted nodes too.
    pub spent_members: Vec<String>,
    /// These workers may not have the job back yet.
    pub backing_off: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Submission {
    pub lease: LeaseRef,
    pub worker_id: String,
    /// SHA-256 of the report as received. The same digest gets the same answer again.
    pub digest: String,
    pub report: WorkerReport,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SubmitOutcome {
    /// A draft is finished.
    DraftCompleted,
    Requeued {
        remaining_attempts: u32,
    },
    /// Queued again after a resource report, for `tier` or above. It may be unchanged.
    Escalated {
        tier: MemoryTier,
    },
    /// First failure report of a formal job; another member runs it again.
    AwaitingConfirmation,
    /// Check the staged certificate, then call `complete`.
    VerifyingCentral,
    /// The verdict stands. Sign a receipt with it and call `complete`.
    NeedsReceipt {
        outcome: Outcome,
        failure_class: FailureClass,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubmitReply {
    pub outcome: SubmitOutcome,
    /// The report had been accepted before; do not act on `outcome` again.
    pub replayed: bool,
}

/// Final verdict from the center on a formal job. Canaries take `settle_canary`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// The payload must be the canonical encoding of a valid receipt
    /// for this lease. The store cannot check the MAC.
    Signed(SignedReceipt),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompletionStatus {
    Completed,
    /// The same verdict was already recorded.
    Replayed,
}

/// Answer to [`Store::postpone`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Postponed {
    /// How often in a row by now.
    Again {
        count: u32,
    },
    Isolated,
}

/// See [`Store::member_faults`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MemberFaults {
    /// Started executions.
    pub runs: u32,
    /// Those the node reported as faulty or never came back from.
    pub faults: u32,
}

/// Combined result of [`Store::member_fault_status`]: counts both countable faults
/// (short-circuited when below `min_faults`) and in-flight wall-clock-elapsed formal
/// timeouts still awaiting trusted center adjudication (R1 Byzantine blackhole cap).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MemberFaultStatus {
    /// `Some` when countable faults + hoards reached `min_faults`.
    pub faults: Option<MemberFaults>,
    /// Wall-clock-elapsed formal `timeout` reports still awaiting center adjudication.
    pub unconfirmed_timeouts: u32,
}

/// Answer to [`Store::begin_verification`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CentralAttempt {
    /// Go ahead. Counts from 1.
    Begun { number: u32 },
    /// Do not check it again, call `dispute_evidence`.
    GaveUp,
}

/// A job the center has to settle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingVerification {
    pub lane_id: String,
    pub lease: JobLease,
    pub reported_outcome: Outcome,
    pub reported_failure_class: Option<FailureClass>,
    pub reported_detail: Option<String>,
    pub kproof_sha256: Option<String>,
    /// Size of the staged `.kproof` certificate in bytes, if uploaded (`None` for
    /// non-certificate verdicts or legacy rows). Used by central review 7:1 WFQ.
    pub kproof_size_bytes: Option<u64>,
    pub mode: VerificationMode,
    /// Go on with its quorum instead of asking the kernel again.
    pub has_quorum: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReapSummary {
    /// `(lane_id, request_id)` pairs still queued at the end of the sweep.
    pub requeued: Vec<(String, String)>,
    pub exhausted: Vec<(String, String)>,
    /// Out of run budget. Formal jobs are among `pending_verifications` now and need an
    /// `infra_fault` receipt with the class given there.
    pub timed_out: Vec<(String, String)>,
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
