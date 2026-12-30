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
use crate::{
    canary_repo::end_canary,
    convert::{after, check, enum_text, int, parse_enum, small, uint},
    dag_repo::{DAG_CAPABILITY, DAG_MODULE_CAPABILITY},
    db::{Durability, Store, WriterCtx},
    error::{Result, StoreError},
    payload::{relative_path, sha256_hex, MAX_PAYLOAD_BYTES},
    quorum_repo::has_quorum,
};
use pmev_contract::{
    edge_v2::{LeaseRef, SubmitDisposition, MAX_EDGE_TIMEOUT_SECS},
    pm_v1::{
        format_lease_id, is_valid_identifier, is_valid_lease_id, is_valid_sha256_hex,
        is_valid_worker_id, DraftResult, EnqueueAck, EnqueueStatus, ExecutionLease, FailureClass,
        InternalJobState, JobState, LeanPayload, Outcome, Receipt, Request, SignedReceipt,
        StatusView, DEFAULT_MAX_ATTEMPTS, DRAFT_CAPABILITY, MAX_ATTEMPTS_LIMIT, MAX_DETAIL_LEN,
    },
    tier::MemoryTier,
};
use rusqlite::{named_params, params, Connection, OptionalExtension, Row};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};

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

const MAX_ENVELOPE_BYTES: usize = 16 * 1024;
pub(crate) const MAX_RECEIPT_BYTES: usize = 64 * 1024;
const MAX_TTL_MS: u64 = 24 * 60 * 60 * 1000;
const MAX_RUN_BUDGET_MS: u64 = 30 * MAX_TTL_MS;
/// See `StoreOptions::job_limit_ms`.
pub(crate) const MIN_JOB_LIMIT_MS: u64 = 3_600_000;
pub(crate) const MAX_JOB_LIMIT_MS: u64 = MAX_RUN_BUDGET_MS;
const MAX_CAPABILITIES: usize = 16;
const MAX_ENVIRONMENTS: usize = 256;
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

impl JobLease {
    /// With the real request ID, as all store calls expect it. Workers know the job
    /// only by its handle; the edge translates.
    pub fn lease_ref(&self) -> LeaseRef {
        LeaseRef {
            lease_id: self.lease_id.clone(),
            request_id: self.request_id.clone(),
            epoch: self.epoch,
            attempt: self.attempt,
        }
    }

    /// For building receipts. The times are milliseconds.
    pub fn execution_lease(&self) -> ExecutionLease {
        ExecutionLease {
            lease_id: self.lease_id.clone(),
            request_id: self.request_id.clone(),
            worker_id: self.worker_id.clone(),
            epoch: self.epoch,
            attempt: self.attempt,
            acquired_at: self.acquired_at_ms,
            expires_at: self.expires_at_ms,
        }
    }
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

impl WaitingCursor {
    /// Normally creation time. A timeout explicitly sent to the back of
    /// its band begins waiting again from the requeue, per migration 003.
    pub fn queue_at_ms(self) -> u64 {
        uint(self.queue_at_ms)
    }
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

impl SubmitOutcome {
    /// Answer for the worker.
    pub fn disposition(&self) -> SubmitDisposition {
        match self {
            Self::DraftCompleted | Self::NeedsReceipt { .. } | Self::AwaitingConfirmation => {
                SubmitDisposition::Accepted
            }
            Self::Requeued { .. } => SubmitDisposition::Requeued,
            Self::Escalated { .. } => SubmitDisposition::Escalated,
            Self::VerifyingCentral => SubmitDisposition::VerifyingCentral,
        }
    }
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

// ------------------------------------------------------------------ helpers

const MAX_ESCALATION_STATE_BYTES: usize = 16 * 1_024;

fn check_ttl(ttl_ms: u64) -> Result<()> {
    check((1..=MAX_TTL_MS).contains(&ttl_ms), "ttl out of range")
}

fn check_detail(detail: Option<&str>) -> Result<()> {
    check(
        detail.is_none_or(|d| d.len() <= MAX_DETAIL_LEN),
        "detail too long",
    )
}

/// `LeaseRef::validate` does not fit here: it wants the opaque handle given to workers,
/// while the store works with the real request ID.
pub(crate) fn check_lease(lease: &LeaseRef, worker_id: &str) -> Result<()> {
    check(
        is_valid_lease_id(&lease.lease_id)
            && is_valid_identifier(&lease.request_id)
            && lease.epoch >= 1
            && lease.attempt >= 1,
        "invalid lease",
    )?;
    check(is_valid_worker_id(worker_id), "invalid worker_id")
}

fn is_infra(class: FailureClass) -> bool {
    class != FailureClass::ProofRejected
}

/// A lease joined with its job.
pub(crate) struct Held {
    pub(crate) job_id: i64,
    lane_id: String,
    pub(crate) capability: String,
    envelope: String,
    payload_sha256: String,
    pub(crate) state: InternalJobState,
    mode: VerificationMode,
    pub(crate) canary: bool,
    attempts: u32,
    max_attempts: u32,
    min_tier: MemoryTier,
    preferred_tier: MemoryTier,
    pub escalation_allowed: bool,
    trusted_only: bool,
    run_budget_ms: Option<i64>,
    deadline_ms: Option<i64>,
    pub lease: LeaseRef,
    pub worker_id: String,
    member_id: String,
    worker_tier: MemoryTier,
    memory_cap_mb: u32,
    charged: bool,
    /// Claimed as a trusted node.
    trusted: bool,
    central_attempts: u32,
    transient_failures: u32,
    created_at_ms: i64,
    give_up_at_ms: Option<i64>,
    lease_state: LeaseState,
    pub reported_outcome: Option<Outcome>,
    submission: Option<(String, String)>,
    acquired_at_ms: i64,
    started_at_ms: Option<i64>,
    center_confirms: bool,
    /// Only machines of the center may run the job by now.
    center_only: bool,
    /// Granted once for a large certificate.
    upload_extension_ms: Option<i64>,
    timeout_secs: u32,
    expires_at_ms: i64,
    pub(crate) released: bool,
}

fn tier(value: i64) -> Result<MemoryTier> {
    u8::try_from(value)
        .ok()
        .and_then(|v| MemoryTier::try_from(v).ok())
        .ok_or_else(|| StoreError::BadRecord("invalid memory tier".into()))
}

fn optional_enum<T: serde::de::DeserializeOwned>(text: Option<String>) -> Result<Option<T>> {
    text.map(parse_enum).transpose()
}

impl Held {
    pub fn load(conn: &Connection, lease_id: &str) -> Result<Option<Self>> {
        let mut stmt = conn.prepare_cached(
            "SELECT j.job_id, j.lane_id, j.request_id, j.request_envelope,
                    j.payload_sha256, j.state, j.verification_mode, j.canary_kind IS NOT NULL,
                    j.authoritative_attempts, j.max_attempts, j.min_memory_tier,
                    j.escalation_allowed, j.deadline_ms,
                    l.epoch, l.attempt_no, l.worker_id, l.member_id, l.worker_tier,
                    l.charged, l.lease_state, l.reported_outcome, l.submission_sha256,
                    l.submission_reply, l.acquired_at_ms, l.expires_at_ms,
                    l.released_at_ms IS NOT NULL, l.started_at_ms, j.timeout_secs, j.trusted_only,
                    j.run_budget_ms, l.trusted, l.central_attempts,
                    j.transient_failures, j.created_at_ms, j.give_up_at_ms, j.preferred_tier,
                    l.upload_extension_ms, j.center_confirms, j.center_only, j.capability,
                    l.memory_cap_mb
             FROM job_leases l JOIN jobs j USING (job_id) WHERE l.lease_id = ?1",
        )?;
        let mut rows = stmt.query([lease_id])?;
        let Some(r) = rows.next()? else {
            return Ok(None);
        };
        let submission = r.get::<_, Option<String>>(21)?.zip(r.get(22)?);
        Ok(Some(Self {
            job_id: r.get(0)?,
            lane_id: r.get(1)?,
            capability: r.get(39)?,
            envelope: r.get(3)?,
            payload_sha256: r.get(4)?,
            state: parse_enum(r.get(5)?)?,
            mode: parse_enum(r.get(6)?)?,
            canary: r.get(7)?,
            attempts: small(r.get(8)?),
            max_attempts: small(r.get(9)?),
            min_tier: tier(r.get(10)?)?,
            preferred_tier: tier(r.get(35)?)?,
            escalation_allowed: r.get(11)?,
            deadline_ms: r.get(12)?,
            run_budget_ms: r.get(29)?,
            lease: LeaseRef {
                lease_id: lease_id.to_owned(),
                request_id: r.get(2)?,
                epoch: uint(r.get(13)?),
                attempt: small(r.get(14)?),
            },
            worker_id: r.get(15)?,
            member_id: r.get(16)?,
            worker_tier: tier(r.get(17)?)?,
            memory_cap_mb: small(r.get(40)?),
            charged: r.get(18)?,
            lease_state: parse_enum(r.get(19)?)?,
            reported_outcome: optional_enum(r.get(20)?)?,
            submission,
            acquired_at_ms: r.get(23)?,
            expires_at_ms: r.get(24)?,
            released: r.get(25)?,
            started_at_ms: r.get(26)?,
            upload_extension_ms: r.get(36)?,
            center_confirms: r.get(37)?,
            center_only: r.get(38)?,
            timeout_secs: small(r.get(27)?),
            trusted_only: r.get(28)?,
            trusted: r.get(30)?,
            central_attempts: small(r.get(31)?),
            transient_failures: small(r.get(32)?),
            created_at_ms: r.get(33)?,
            give_up_at_ms: r.get(34)?,
        }))
    }

    /// Load the lease named by a worker or the arbiter. Every field must match.
    pub(crate) fn fenced(conn: &Connection, lease: &LeaseRef, worker_id: &str) -> Result<Self> {
        let held =
            Self::load(conn, &lease.lease_id)?.ok_or(StoreError::StaleLease("unknown lease"))?;
        if held.lease != *lease || held.worker_id != worker_id {
            return Err(StoreError::StaleLease("lease does not match"));
        }
        Ok(held)
    }

    /// Load a lease of a real job that the center holds.
    pub fn awaiting_verdict(conn: &Connection, lease: &LeaseRef, worker_id: &str) -> Result<Self> {
        let held = Self::fenced(conn, lease, worker_id)?;
        held.check_awaiting_verdict()?;
        Ok(held)
    }

    fn check_awaiting_verdict(&self) -> Result<()> {
        if self.state != InternalJobState::VerifyingCentral
            || self.lease_state != LeaseState::Submitted
            || self.released
        {
            return Err(StoreError::StaleLease("job is not awaiting a verdict"));
        }
        if self.canary {
            return Err(StoreError::VerdictNotPermitted("job is a canary"));
        }
        Ok(())
    }

    /// Load a lease of a real job whose certificate the center has not judged yet.
    fn with_certificate(conn: &Connection, lease: &LeaseRef, worker_id: &str) -> Result<Self> {
        let held = Self::fenced(conn, lease, worker_id)?;
        held.check_certificate()?;
        Ok(held)
    }

    fn check_certificate(&self) -> Result<()> {
        self.check_awaiting_verdict()?;
        if self.reported_outcome != Some(Outcome::Passed) {
            return Err(StoreError::VerdictNotPermitted(
                "no certificate was submitted",
            ));
        }
        Ok(())
    }

    fn set_central_attempts(&self, conn: &Connection, count: u32) -> Result<()> {
        conn.prepare_cached("UPDATE job_leases SET central_attempts = ?2 WHERE lease_id = ?1")?
            .execute(params![self.lease.lease_id, count])?;
        Ok(())
    }

    /// Whether the members agree on a failure but no machine of the center ran the job yet.
    fn failure_needs_center(&self, conn: &Connection) -> Result<bool> {
        if !self.center_confirms || self.trusted || self.is_draft() {
            return Ok(false);
        }
        Ok(conn
            .prepare_cached(
                "SELECT NOT EXISTS (SELECT 1 FROM job_leases WHERE job_id = ?1 AND trusted
                    AND reported_outcome = 'failed')",
            )?
            .query_row([self.job_id], |r| r.get(0))?)
    }

    fn live(&self, now: i64) -> Result<()> {
        if self.released {
            return Err(StoreError::StaleLease("lease is over"));
        }
        if self.expires_at_ms <= now {
            return Err(StoreError::StaleLease("lease has expired"));
        }
        Ok(())
    }

    /// Live and still in the hands of the worker.
    fn running(&self, now: i64) -> Result<()> {
        self.live(now)?;
        match self.lease_state {
            LeaseState::Claimed | LeaseState::Started => Ok(()),
            _ => Err(StoreError::StaleLease("result already submitted")),
        }
    }

    /// Latest possible expiry of a run that began at `started_at`.
    fn run_cap(&self, started_at: i64, ctx: &WriterCtx) -> Result<i64> {
        let run_ms = u64::from(self.timeout_secs) * 1_000;
        let run_ms = run_ms
            .saturating_add(ctx.run_grace_ms)
            .saturating_add(uint(self.upload_extension_ms.unwrap_or(0)));
        after(uint(started_at), run_ms)
    }

    pub fn is_draft(&self) -> bool {
        self.mode == VerificationMode::DraftRaw
    }

    fn is_formal(&self) -> bool {
        !self.is_draft() && !self.canary
    }

    /// Whether a fault now ends the job. For formal jobs only a machine of the center
    /// can do that, see decision D33: the host never retries what ends unverified.
    fn is_final(&self, now: i64) -> bool {
        let out_of_attempts = self.attempts >= self.max_attempts;
        if self.is_formal() {
            out_of_attempts && self.trusted
        } else {
            out_of_attempts || self.deadline_ms.is_some_and(|at| at <= now)
        }
    }

    /// Called only for flat retries. A center run decides at the top of the
    /// ladder, or when independently confirming an edge resource fault. On
    /// lower tiers allow one comparable center retry for a center-first fault.
    fn final_resource_limit(&self, conn: &Connection) -> Result<bool> {
        if !self.trusted || !self.is_formal() || self.capability == DAG_MODULE_CAPABILITY {
            return Ok(false);
        }
        if self.worker_tier.next().is_none() || !self.escalation_allowed {
            return Ok(true);
        }
        Ok(conn
            .prepare_cached(
                "SELECT EXISTS (
                SELECT 1 FROM job_leases prev JOIN job_leases cur ON cur.job_id = prev.job_id
                WHERE cur.lease_id = ?1 AND prev.epoch < cur.epoch
                  AND prev.started_at_ms IS NOT NULL
                  AND prev.lease_state IN ('oom_escalated', 'faulted')
                  AND prev.reported_failure_class = 'resource_limit'
                  AND ((prev.trusted = 1 AND prev.claim_resource_profile = cur.claim_resource_profile)
                    OR (prev.trusted = 0 AND prev.member_id <> cur.member_id COLLATE NOCASE
                        AND substr(prev.claim_resource_profile, 1, 32)
                          = substr(cur.claim_resource_profile, 1, 32)))
                  AND prev.worker_tier >= cur.worker_tier
                  AND prev.memory_cap_mb >= cur.memory_cap_mb
            )",
            )?
            .query_row([&self.lease.lease_id], |row| row.get(0))?)
    }

    /// Record a fault the node reported, or its silence after the start. Non-timeout
    /// faults of one untrusted member together cost a formal job one attempt; explicit
    /// `Timeout` reports always keep their charge so a single member never gains a free
    /// 4th timeout cycle after its member backoff expires.
    fn blame(&self, conn: &Connection) -> Result<Charge> {
        self.blame_with_class(conn, None)
    }

    fn blame_with_class(
        &self,
        conn: &Connection,
        failure_class: Option<FailureClass>,
    ) -> Result<Charge> {
        let before: bool = conn
            .prepare_cached(
                "SELECT EXISTS (SELECT 1 FROM job_leases WHERE job_id = ?1 AND fault
                    AND member_id = ?2 COLLATE NOCASE)",
            )?
            .query_row(params![self.job_id, self.member_id], |r| r.get(0))?;
        conn.prepare_cached("UPDATE job_leases SET fault = 1 WHERE lease_id = ?1")?
            .execute([&self.lease.lease_id])?;
        Ok(
            if before
                && self.is_formal()
                && !self.trusted
                && failure_class != Some(FailureClass::Timeout)
            {
                Charge::GiveBack
            } else {
                Charge::Keep
            },
        )
    }

    /// The scheduler checks evidence and report quotas. Also fence its decision
    /// against the sizes and independent members of the leases actually issued.
    fn confirms_memory_change(
        &self,
        conn: &Connection,
        tier: MemoryTier,
        min_offer_mb: u32,
    ) -> Result<bool> {
        let full_t1 = MemoryTier::T1_FULL_RAM_MB / 2;
        let (required_tier, required_cap) = if min_offer_mb > 0 {
            if !self.escalation_allowed || tier != self.min_tier || min_offer_mb > full_t1 {
                return Ok(false);
            }
            // Even a large machine may have offered only one small slot. An
            // offer floor concerns the issued limit regardless of tier.
            (MemoryTier::T1_16G.as_u8(), min_offer_mb - 1)
        } else if tier > self.min_tier {
            (tier.as_u8() - 1, full_t1)
        } else {
            return Ok(true);
        };
        if self.worker_tier.as_u8() < required_tier || self.memory_cap_mb < required_cap {
            return Ok(false);
        }
        Ok(self.trusted
            || conn
                .prepare_cached(
                    "SELECT EXISTS (SELECT 1 FROM job_leases WHERE job_id = ?1
                    AND lease_state = 'oom_escalated'
                    AND worker_tier >= ?2 AND memory_cap_mb >= ?4
                    AND member_id <> ?3 COLLATE NOCASE)",
                )?
                .query_row(
                    params![self.job_id, required_tier, self.member_id, required_cap],
                    |r| r.get(0),
                )?)
    }

    /// Call when the worker lets go of a lease it never started. The first time may be bad
    /// luck of one machine. After that the whole member has to wait, or its machines would
    /// take turns and nobody else would get the job. Returns whether that is the case.
    fn mark_hoarded(&self, conn: &Connection, force_hoarded: bool) -> Result<bool> {
        if self.trusted {
            return Ok(false);
        }
        let hoarded = force_hoarded
            || conn
                .prepare_cached(
                    "SELECT EXISTS (SELECT 1 FROM job_leases WHERE job_id = ?1
                        AND lease_state IN ('expired', 'declined') AND started_at_ms IS NULL
                        AND NOT given_back AND member_id = ?2 COLLATE NOCASE)",
                )?
                .query_row(params![self.job_id, self.member_id], |r| r.get(0))?;
        if hoarded {
            conn.prepare_cached("UPDATE job_leases SET hoarded = 1 WHERE lease_id = ?1")?
                .execute([&self.lease.lease_id])?;
        }
        Ok(hoarded)
    }

    /// The center ends the lease, so `mark_hoarded` does not look at it.
    fn mark_given_back(&self, conn: &Connection) -> Result<()> {
        conn.prepare_cached("UPDATE job_leases SET given_back = 1 WHERE lease_id = ?1")?
            .execute([&self.lease.lease_id])?;
        Ok(())
    }

    pub fn job_lease(&self) -> JobLease {
        JobLease {
            lease_id: self.lease.lease_id.clone(),
            request_id: self.lease.request_id.clone(),
            worker_id: self.worker_id.clone(),
            epoch: self.lease.epoch,
            attempt: self.lease.attempt,
            acquired_at_ms: uint(self.acquired_at_ms),
            expires_at_ms: uint(self.expires_at_ms),
        }
    }

    fn key(&self) -> (String, String) {
        (self.lane_id.clone(), self.lease.request_id.clone())
    }
}

/// What happens to the attempt this lease used.
#[derive(Clone, Copy)]
enum Charge {
    /// It counts if the lease was started.
    Keep,
    GiveBack,
}

#[derive(Default)]
pub(crate) struct Reported<'a> {
    outcome: Option<Outcome>,
    failure_class: Option<FailureClass>,
    detail: Option<&'a str>,
}

/// Who may not have the job back before the given time.
#[derive(Clone, Copy)]
pub(crate) enum Bar {
    Nobody,
    Worker(i64),
    /// All workers of the member, so that a new worker ID is no way around it.
    Member(i64),
    Both {
        worker: i64,
        member: i64,
    },
}

impl Bar {
    /// After a fault or silence, see decision D32: one member must not use up all
    /// attempts of a job quickly. Machines of the center only take a short break.
    fn after_fault(held: &Held, ctx: &WriterCtx, now: i64) -> Result<Self> {
        Ok(if held.trusted {
            Self::Worker(after(uint(now), ctx.retry_backoff_ms)?)
        } else {
            Self::Member(after(uint(now), ctx.member_backoff_ms)?)
        })
    }
}

pub(crate) fn release_lease(
    conn: &Connection,
    held: &Held,
    state: LeaseState,
    bar: Bar,
    reported: &Reported<'_>,
    now: i64,
) -> Result<()> {
    let (worker_retry_at, member_retry_at) = match bar {
        Bar::Nobody => (0, 0),
        Bar::Worker(at) => (at, 0),
        Bar::Member(at) => (0, at),
        Bar::Both { worker, member } => (worker, member),
    };
    conn.prepare_cached(
        "UPDATE job_leases SET lease_state = ?2, released_at_ms = ?3, retry_at_ms = ?4,
                reported_outcome = ?5, reported_failure_class = ?6, reported_detail = ?7,
                member_retry_at_ms = ?8
         WHERE lease_id = ?1",
    )?
    .execute(params![
        held.lease.lease_id,
        enum_text(&state)?,
        now,
        worker_retry_at,
        reported.outcome.as_ref().map(enum_text).transpose()?,
        reported.failure_class.as_ref().map(enum_text).transpose()?,
        reported.detail,
        member_retry_at,
    ])?;
    Ok(())
}

/// Where a requeued job sits within its priority band.
#[derive(Clone, Copy)]
enum RequeueOrder {
    /// Keep the job's existing queue position.
    Preserve,
    /// Move behind jobs that arrived before `now` within the same priority band without
    /// mutating `created_at_ms`.
    BackOfBand,
    /// Demote to at most `PRIORITY_TIMEOUT_RETRY` and move behind jobs in that band.
    /// Used for non-`trusted_only` timeout retries; `trusted_only` escalations stay in
    /// `PRIORITY_TRUSTED_CONFIRM` via `BackOfBand` to avoid R1 priority-inversion.
    DemoteTimeoutRetry,
}

/// Put the job back into the queue. The lease is released already.
fn requeue(
    conn: &Connection,
    held: &Held,
    charge: Charge,
    order: RequeueOrder,
    now: i64,
) -> Result<u32> {
    let attempts = match charge {
        Charge::Keep => held.attempts,
        Charge::GiveBack => held.attempts.saturating_sub(u32::from(held.charged)),
    };
    match order {
        RequeueOrder::Preserve => {
            conn.prepare_cached(
                "UPDATE jobs SET state = 'queued', authoritative_attempts = ?2, updated_at_ms = ?3
                 WHERE job_id = ?1",
            )?
            .execute(params![held.job_id, attempts, now])?;
        }
        RequeueOrder::BackOfBand => {
            conn.prepare_cached(
                "UPDATE jobs SET state = 'queued', authoritative_attempts = ?2, updated_at_ms = ?3,
                        queue_at_ms = MAX(queue_at_ms, ?3)
                 WHERE job_id = ?1",
            )?
            .execute(params![held.job_id, attempts, now])?;
        }
        RequeueOrder::DemoteTimeoutRetry => {
            conn.prepare_cached(
                "UPDATE jobs SET state = 'queued', authoritative_attempts = ?2, updated_at_ms = ?3,
                        queue_at_ms = MAX(queue_at_ms, ?3), priority = MIN(priority, ?4)
                 WHERE job_id = ?1",
            )?
            .execute(params![held.job_id, attempts, now, PRIORITY_TIMEOUT_RETRY])?;
        }
    }
    Ok(held.max_attempts.saturating_sub(attempts))
}

fn prior_trusted_timeouts(conn: &Connection, job_id: i64) -> Result<u32> {
    let count: i64 = conn
        .prepare_cached(
            "SELECT COUNT(*) FROM job_leases
             WHERE job_id = ?1 AND trusted = 1 AND lease_state = 'faulted'
               AND reported_failure_class = 'timeout'",
        )?
        .query_row([job_id], |r| r.get(0))?;
    Ok(small(count))
}

fn prior_untrusted_timeout_members(conn: &Connection, job_id: i64, member_id: &str) -> Result<u32> {
    let count: i64 = conn
        .prepare_cached(
            "SELECT COUNT(DISTINCT lower(member_id)) FROM job_leases
             WHERE job_id = ?1 AND trusted = 0 AND lease_state = 'faulted'
               AND reported_failure_class = 'timeout'
               AND member_id <> ?2 COLLATE NOCASE",
        )?
        .query_row(params![job_id, member_id], |r| r.get(0))?;
    Ok(small(count))
}

pub(crate) fn settle(
    conn: &Connection,
    ctx: &mut WriterCtx,
    held: &Held,
    state: InternalJobState,
    verdict: &DraftResult,
    signed: Option<&SignedReceipt>,
    now: i64,
) -> Result<()> {
    let winner = state == InternalJobState::Completed;
    // Credit the executing lease, never the canonical signer or a draft/canary.
    if ctx.uptime
        && winner
        && !held.canary
        && signed.is_some()
        && verdict.outcome == Outcome::Passed
        && held.reported_outcome == Some(Outcome::Passed)
    {
        crate::uptime::record(
            conn,
            &held.worker_id,
            now,
            crate::uptime::Observation::Verified(held.min_tier.as_u8()),
        )?;
    }
    conn.prepare_cached(
        "UPDATE jobs SET state = :state, outcome = :outcome, failure_class = :class,
                trusted = :trusted, detail = :detail, winner_worker_id = :worker,
                winner_lease_id = :lease, winner_epoch = :epoch, signed_payload = :payload,
                signed_mac = :mac, signed_kid = :kid, updated_at_ms = :now
         WHERE job_id = :job",
    )?
    .execute(named_params! {
        ":job": held.job_id,
        ":state": enum_text(&state)?,
        ":outcome": enum_text(&verdict.outcome)?,
        ":class": verdict.failure_class.as_ref().map(enum_text).transpose()?,
        ":trusted": signed.is_some() && matches!(verdict.outcome, Outcome::Passed | Outcome::Failed),
        ":detail": verdict.detail,
        ":worker": winner.then_some(&verdict.worker_id),
        ":lease": winner.then_some(&held.lease.lease_id),
        ":epoch": winner.then_some(int(held.lease.epoch)?),
        ":payload": signed.map(|s| &s.payload),
        ":mac": signed.map(|s| &s.mac),
        ":kid": signed.and_then(|s| s.kid.as_ref()),
        ":now": now,
    })?;
    if !held.canary {
        ctx.unsettled = ctx.unsettled.saturating_sub(1);
    }
    Ok(())
}

/// Keep the lease, now held by the center, until `complete`. The result is delivered,
/// so from here on no delay of the center may cost it: the lease never expires.
fn hand_to_center(
    conn: &Connection,
    held: &Held,
    reported: &Reported<'_>,
    kproof: Option<(&str, i64)>,
    now: i64,
) -> Result<()> {
    conn.prepare_cached(
        "UPDATE job_leases SET lease_state = 'submitted', expires_at_ms = ?2, reported_outcome = ?3,
                reported_failure_class = ?4, reported_detail = ?5, kproof_sha256 = ?6,
                kproof_size_bytes = ?7
         WHERE lease_id = ?1",
    )?
    .execute(params![
        held.lease.lease_id,
        NEVER,
        reported.outcome.as_ref().map(enum_text).transpose()?,
        reported.failure_class.as_ref().map(enum_text).transpose()?,
        reported.detail,
        kproof.map(|k| k.0),
        kproof.map(|k| k.1),
    ])?;
    conn.prepare_cached(
        "UPDATE jobs SET state = 'verifying_central', updated_at_ms = ?2 WHERE job_id = ?1",
    )?
    .execute(params![held.job_id, now])?;
    Ok(())
}

/// Mark a lease as started and charge its attempt.
fn charge_start(
    conn: &Connection,
    ctx: &WriterCtx,
    held: &mut Held,
    expires_at: i64,
    now: i64,
) -> Result<()> {
    if let (None, Some(budget)) = (held.deadline_ms, held.run_budget_ms) {
        held.deadline_ms = Some(after(uint(now), uint(budget))?);
    }
    if held.give_up_at_ms.is_none() && !held.canary {
        // Whoever takes a job that waited all day must not end it with one fault.
        let limit = after(uint(held.created_at_ms), ctx.job_limit_ms)?;
        let grace = after(uint(now), MIN_JOB_LIMIT_MS)?;
        held.give_up_at_ms = Some(limit.max(grace));
    }
    conn.prepare_cached(
        "UPDATE job_leases SET lease_state = 'started', charged = 1, expires_at_ms = ?2,
                started_at_ms = ?3
         WHERE lease_id = ?1",
    )?
    .execute(params![held.lease.lease_id, expires_at, now])?;
    conn.prepare_cached(
        "UPDATE jobs SET authoritative_attempts = ?2, updated_at_ms = ?3, deadline_ms = ?4,
                first_started_at_ms = COALESCE(first_started_at_ms, ?3), give_up_at_ms = ?5,
                transient_failures = 0
         WHERE job_id = ?1",
    )?
    .execute(params![
        held.job_id,
        held.lease.attempt,
        now,
        held.deadline_ms,
        held.give_up_at_ms
    ])?;
    held.attempts = held.lease.attempt;
    held.charged = true;
    held.lease_state = LeaseState::Started;
    held.expires_at_ms = expires_at;
    Ok(())
}

/// End the job with this verdict: drafts settle here, formal jobs wait for a
/// signed receipt, and canaries with a result wait for their judgement.
fn conclude(
    conn: &Connection,
    ctx: &mut WriterCtx,
    held: &Held,
    reported: &Reported<'_>,
    now: i64,
) -> Result<SubmitOutcome> {
    let outcome = reported.outcome.unwrap_or(Outcome::InfraFault);
    if held.canary && outcome != Outcome::InfraFault {
        hand_to_center(conn, held, reported, None, now)?;
        return Ok(SubmitOutcome::DraftCompleted);
    }
    if held.is_draft() || held.canary {
        release_lease(
            conn,
            held,
            LeaseState::Submitted,
            Bar::Nobody,
            reported,
            now,
        )?;
        let verdict = DraftResult {
            outcome,
            failure_class: reported.failure_class,
            detail: reported.detail.map(str::to_owned),
            worker_id: held.worker_id.clone(),
        };
        settle(
            conn,
            ctx,
            held,
            InternalJobState::Completed,
            &verdict,
            None,
            now,
        )?;
        return Ok(SubmitOutcome::DraftCompleted);
    }
    hand_to_center(conn, held, reported, None, now)?;
    Ok(SubmitOutcome::NeedsReceipt {
        outcome,
        failure_class: reported.failure_class.unwrap_or(FailureClass::Environment),
    })
}

const JOB_COLUMNS: &str = "j.lane_id, j.request_envelope, j.payload_sha256, j.submitter_member_id,
    j.allow_sorry, j.required_closure_id, j.minhash_a1, j.minhash_a2, j.minhash_a3,
    j.min_memory_tier, j.est_peak_ram_mb, j.timeout_secs, j.priority, j.escalation_allowed,
    j.run_budget_ms, j.max_attempts, j.canary_kind, j.verification_mode, j.state,
    j.authoritative_attempts, j.infra_oom_escalations, j.created_at_ms, j.updated_at_ms,
    j.first_started_at_ms";

fn parse_envelope(text: &str) -> Result<Request> {
    serde_json::from_str(text)
        .map_err(|_| StoreError::BadRecord("stored request is invalid".into()))
}

fn job_record(r: &Row<'_>) -> Result<JobRecord> {
    let hash = |index| -> Result<u64> { Ok(r.get::<_, i64>(index)? as u64) };
    Ok(JobRecord {
        lane_id: r.get(0)?,
        request: parse_envelope(&r.get::<_, String>(1)?)?,
        payload_sha256: r.get(2)?,
        submitter_member_id: r.get(3)?,
        allow_sorry: r.get(4)?,
        schedule: JobSchedule {
            required_closure_id: r.get(5)?,
            minhash: [hash(6)?, hash(7)?, hash(8)?],
            min_memory_tier: tier(r.get(9)?)?,
            est_peak_ram_mb: small(r.get(10)?),
            timeout_secs: small(r.get(11)?),
            priority: r.get(12)?,
            escalation_allowed: r.get(13)?,
            run_budget_ms: r.get::<_, Option<i64>>(14)?.map(uint),
            max_attempts: small(r.get(15)?),
            canary_kind: r.get(16)?,
        },
        mode: parse_enum(r.get(17)?)?,
        state: parse_enum(r.get(18)?)?,
        attempts: small(r.get(19)?),
        oom_escalations: small(r.get(20)?),
        created_at_ms: uint(r.get(21)?),
        updated_at_ms: uint(r.get(22)?),
        first_started_at_ms: r.get::<_, Option<i64>>(23)?.map(uint),
    })
}

/// Lease columns in the order `lease_from_row` expects.
pub(crate) const LEASE_COLUMNS: &str =
    "l.lease_id, j.request_id, l.worker_id, l.epoch, l.attempt_no, l.acquired_at_ms, l.expires_at_ms";

pub(crate) fn lease_from_row(r: &Row<'_>) -> Result<JobLease> {
    Ok(JobLease {
        lease_id: r.get(0)?,
        request_id: r.get(1)?,
        worker_id: r.get(2)?,
        epoch: uint(r.get(3)?),
        attempt: small(r.get(4)?),
        acquired_at_ms: uint(r.get(5)?),
        expires_at_ms: uint(r.get(6)?),
    })
}

// ------------------------------------------------------------------ enqueue

pub(crate) struct PreparedJob {
    pub lane_id: String,
    pub request: Request,
    envelope: String,
    payload: LeanPayload,
    pub sha256: String,
    schedule: JobSchedule,
}

enum Existing {
    Absent,
    Same {
        job_id: i64,
    },
    Conflict,
    /// Written under another encoding; compare the stored payload itself.
    OtherFormat {
        job_id: i64,
        sha256: String,
    },
}

fn find_existing(conn: &Connection, job: &PreparedJob) -> Result<Existing> {
    let row = conn
        .prepare_cached(
            "SELECT job_id, payload_format, payload_sha256 FROM jobs
             WHERE lane_id = ?1 AND request_id = ?2",
        )?
        .query_row([&job.lane_id, &job.request.request_id], |r| {
            Ok((r.get(0)?, r.get::<_, i64>(1)?, r.get::<_, String>(2)?))
        })
        .optional()?;
    Ok(match row {
        None => Existing::Absent,
        Some((job_id, _, sha256)) if sha256 == job.sha256 => Existing::Same { job_id },
        Some((_, format, _)) if format == i64::from(PAYLOAD_FORMAT) => Existing::Conflict,
        Some((job_id, _, sha256)) => Existing::OtherFormat { job_id, sha256 },
    })
}

fn has_recent_trusted_timeout(
    conn: &Connection,
    request: &Request,
    timeout_secs: u32,
    since_ms: i64,
) -> Result<bool> {
    let found: bool = conn
        .prepare_cached(
            "SELECT EXISTS (
                SELECT 1 FROM jobs INDEXED BY idx_jobs_content_p16
                WHERE SUBSTR(content_sha256, 1, 16) = SUBSTR(?1, 1, 16)
                  AND content_sha256 = ?1
                  AND environment_id = ?2
                  AND capability = ?3
                  AND timeout_secs >= ?4
                  AND state = 'completed'
                  AND outcome = 'infra_fault'
                  AND failure_class = 'timeout'
                  AND updated_at_ms >= ?5
                  AND canary_kind IS NULL
                  AND EXISTS (
                      SELECT 1 FROM job_leases l
                      WHERE l.job_id = jobs.job_id
                        AND l.trusted = 1
                        AND l.lease_state IN ('faulted', 'submitted')
                        AND l.reported_failure_class = 'timeout'
                  )
            )",
        )?
        .query_row(
            params![
                request.content_sha256,
                request.environment_id,
                request.capability,
                timeout_secs,
                since_ms,
            ],
            |r| r.get(0),
        )?;
    Ok(found)
}

pub(crate) fn insert_job(
    conn: &Connection,
    ctx: &mut WriterCtx,
    job: &PreparedJob,
    now: i64,
) -> Result<i64> {
    let canary = job.schedule.canary_kind.is_some();
    if !canary {
        if ctx.unsettled >= ctx.max_unsettled {
            return Err(StoreError::CapacityExceeded);
        }
        ctx.unsettled += 1;
    }
    let r = &job.request;
    let s = &job.schedule;
    let mode = if r.capability == DRAFT_CAPABILITY {
        VerificationMode::DraftRaw
    } else {
        VerificationMode::KproofCentral
    };
    let demote_repeat_timeout = !canary
        && ctx.repeat_timeout_window_ms > 0
        && has_recent_trusted_timeout(
            conn,
            r,
            s.timeout_secs,
            now.saturating_sub(int(ctx.repeat_timeout_window_ms)?),
        )?;
    let priority = if demote_repeat_timeout {
        PRIORITY_BACKGROUND
    } else {
        s.priority
    };
    let max_attempts = if demote_repeat_timeout {
        1
    } else {
        s.max_attempts
    };
    let trusted_only = demote_repeat_timeout && mode == VerificationMode::KproofCentral;
    conn.prepare_cached(
        "INSERT INTO jobs (lane_id, request_id, schema_version, project_id, bench_id,
            manifest_version, work_id, work_version, delivery_id, capability, environment_id,
            content_sha256, request_envelope, payload_format, payload_sha256, payload_path,
            submitter_member_id, allow_sorry, canary_kind, required_closure_id, minhash_a1,
            minhash_a2, minhash_a3, priority, min_memory_tier, est_peak_ram_mb, timeout_secs,
            verification_mode, escalation_allowed, run_budget_ms, max_attempts, created_at_ms,
            queue_at_ms, updated_at_ms, preferred_tier, trusted_only)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18,
            ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28, ?29, ?30, ?31, ?32, ?32, ?32, ?25, ?33)",
    )?
    .execute(params![
        job.lane_id,
        r.request_id,
        r.schema_version,
        r.project_id,
        r.bench_id,
        r.manifest_version,
        r.work_id,
        r.work_version as i64,
        r.delivery_id,
        r.capability,
        r.environment_id,
        r.content_sha256,
        job.envelope,
        PAYLOAD_FORMAT,
        job.sha256,
        relative_path(&job.sha256),
        job.payload.submitter_member_id,
        job.payload.allow_sorry,
        s.canary_kind,
        s.required_closure_id,
        s.minhash[0] as i64,
        s.minhash[1] as i64,
        s.minhash[2] as i64,
        priority,
        s.min_memory_tier.as_u8(),
        s.est_peak_ram_mb,
        s.timeout_secs,
        enum_text(&mode)?,
        s.escalation_allowed,
        s.run_budget_ms.map(int).transpose()?,
        max_attempts,
        now,
        trusted_only,
    ])?;
    Ok(conn.last_insert_rowid())
}

fn encode_payload(payload: &LeanPayload) -> Result<Vec<u8>> {
    serde_json::to_vec(payload).map_err(|_| StoreError::Invalid("payload is not serializable"))
}

/// Validate a job and encode its payload.
pub(crate) fn prepare_job(new: NewJob) -> Result<(PreparedJob, Vec<u8>)> {
    let NewJob {
        lane_id,
        payload,
        request_envelope,
        schedule,
    } = new;
    check(is_valid_identifier(&lane_id), "invalid lane_id")?;
    check(payload.validate().is_ok(), "invalid payload")?;
    check(
        is_valid_identifier(&schedule.required_closure_id),
        "invalid required_closure_id",
    )?;
    check(
        (1..=MAX_ATTEMPTS_LIMIT).contains(&schedule.max_attempts),
        "invalid max_attempts",
    )?;
    check(schedule.timeout_secs > 0, "invalid timeout_secs")?;
    check(
        schedule
            .run_budget_ms
            .is_none_or(|ms| (1..=MAX_RUN_BUDGET_MS).contains(&ms)),
        "invalid run_budget_ms",
    )?;
    check(
        schedule
            .canary_kind
            .as_deref()
            .is_none_or(is_valid_identifier),
        "invalid canary_kind",
    )?;
    let request = payload.request.clone();
    let envelope = match request_envelope {
        Some(text) => {
            check(
                text.len() <= MAX_ENVELOPE_BYTES
                    && serde_json::from_str::<Request>(&text).is_ok_and(|r| r == request),
                "request_envelope does not match the payload",
            )?;
            text
        }
        None => serde_json::to_string(&request)
            .map_err(|_| StoreError::Invalid("request is not serializable"))?,
    };
    let bytes = encode_payload(&payload)?;
    check(bytes.len() <= MAX_PAYLOAD_BYTES, "payload too large")?;
    let job = PreparedJob {
        sha256: sha256_hex(&bytes),
        lane_id,
        request,
        envelope,
        payload,
        schedule,
    };
    Ok((job, bytes))
}

impl Store {
    /// Add a job and return once it is on disk. Repeating the call with an equal
    /// payload answers `Replayed`; any difference in the payload is a
    /// `RequestConflict`. Lanes do not see each other's request IDs.
    pub fn enqueue(&self, new: NewJob, now_ms: u64) -> Result<EnqueueAck> {
        check(new.schedule.canary_kind.is_none(), "use insert_canary")?;
        check(
            new.payload.request.capability != DAG_CAPABILITY,
            "use enqueue_dag",
        )?;
        let (job, bytes) = prepare_job(new)?;
        let files = vec![(job.sha256.clone(), bytes)];
        self.enqueue_prepared(job, &files, |_, _| Ok(()), int(now_ms)?)
    }

    /// Record a job refuted immediately at enqueue time by the central text guard,
    /// bypassing the edge worker queue while preserving idempotency (`Replayed` /
    /// `RequestConflict`) and the signed-receipt contract (`verifying_central` -> `Settler`).
    pub fn enqueue_rejected(&self, new: NewJob, detail: &str, now_ms: u64) -> Result<EnqueueAck> {
        check(
            !matches!(
                new.payload.request.capability.as_str(),
                DAG_CAPABILITY | DAG_MODULE_CAPABILITY
            ),
            "use enqueue_dag",
        )?;
        check(
            new.schedule.canary_kind.is_none(),
            "canaries cannot be guard-rejected at enqueue",
        )?;
        check_detail(Some(detail))?;
        let now = int(now_ms)?;
        let (job, bytes) = prepare_job(new)?;
        let existing = self.read(|conn| find_existing(conn, &job))?;
        if !matches!(existing, Existing::Absent) {
            return self.replay(&job, existing);
        }
        let _held = self.inner.payloads.hold_one(&job.sha256);
        self.inner.payloads.put(&job.sha256, &bytes)?;
        let detail = detail.to_owned();
        let (job, existing) = self.write(Durability::Full, move |conn, ctx| {
            let existing = match find_existing(conn, &job)? {
                Existing::Absent => {
                    let job_id = insert_job(conn, ctx, &job, now)?;
                    let held = center_lease(conn, ctx, job_id, "center-guard", "center", now)?;
                    let reported = Reported {
                        outcome: Some(Outcome::Failed),
                        failure_class: Some(FailureClass::ProofRejected),
                        detail: Some(&detail),
                    };
                    conclude(conn, ctx, &held, &reported, now)?;
                    return Ok((job, Ok(job_id)));
                }
                other => other,
            };
            Ok((job, Err(existing)))
        })?;
        match existing {
            Ok(job_id) => Ok(ack(&job, EnqueueStatus::Enqueued, job_id)),
            Err(existing) => self.replay(&job, existing),
        }
    }

    /// Write `files`, then the job row, and in the same transaction whatever `also` adds
    /// for the new job ID. Nothing is written for a repeated job.
    pub(crate) fn enqueue_prepared(
        &self,
        job: PreparedJob,
        files: &[(String, Vec<u8>)],
        also: impl FnOnce(&Connection, i64) -> Result<()> + Send + 'static,
        now: i64,
    ) -> Result<EnqueueAck> {
        // Settle repeats without touching the payload directory.
        let existing = self.read(|conn| find_existing(conn, &job))?;
        if !matches!(existing, Existing::Absent) {
            return self.replay(&job, existing);
        }
        let _held = self
            .inner
            .payloads
            .hold_for(files.iter().map(|(sha256, _)| sha256.as_str()));
        for (sha256, bytes) in files {
            self.inner.payloads.put(sha256, bytes)?;
        }
        let (job, existing) = self.write(Durability::Full, move |conn, ctx| {
            let existing = match find_existing(conn, &job)? {
                Existing::Absent => {
                    let job_id = insert_job(conn, ctx, &job, now)?;
                    also(conn, job_id)?;
                    return Ok((job, Ok(job_id)));
                }
                other => other,
            };
            Ok((job, Err(existing)))
        })?;
        match existing {
            Ok(job_id) => Ok(ack(&job, EnqueueStatus::Enqueued, job_id)),
            // Another thread was faster.
            Err(existing) => self.replay(&job, existing),
        }
    }

    fn replay(&self, job: &PreparedJob, existing: Existing) -> Result<EnqueueAck> {
        let job_id = match existing {
            Existing::Same { job_id } => job_id,
            Existing::OtherFormat { job_id, sha256 }
                if self.parse_payload(&sha256)? == job.payload =>
            {
                job_id
            }
            _ => return Err(StoreError::RequestConflict),
        };
        Ok(ack(job, EnqueueStatus::Replayed, job_id))
    }

    pub(crate) fn parse_payload(&self, sha256: &str) -> Result<LeanPayload> {
        serde_json::from_slice(&self.inner.payloads.load(sha256)?)
            .map_err(|_| StoreError::Corrupt("stored payload is invalid".into()))
    }

    /// Read a payload without a lease. For the center only; never expose it to
    /// workers, which use [`Store::leased_payload`].
    pub fn load_payload(&self, lane_id: &str, request_id: &str) -> Result<LeanPayload> {
        let sha256: Option<String> = self.read(|conn| {
            Ok(conn
                .prepare_cached(
                    "SELECT payload_sha256 FROM jobs WHERE lane_id = ?1 AND request_id = ?2",
                )?
                .query_row([lane_id, request_id], |r| r.get(0))
                .optional()?)
        })?;
        self.parse_payload(&sha256.ok_or(StoreError::UnknownJob)?)
    }

    /// Payload for the holder of a running lease, without the submitter.
    pub fn leased_payload(
        &self,
        lease: &LeaseRef,
        worker_id: &str,
        now_ms: u64,
    ) -> Result<LeanPayload> {
        check_lease(lease, worker_id)?;
        let now = int(now_ms)?;
        let sha256 = self.read(|conn| {
            let held = Held::fenced(conn, lease, worker_id)?;
            held.running(now)?;
            Ok(held.payload_sha256)
        })?;
        let mut payload = self.parse_payload(&sha256)?;
        payload.submitter_member_id = None;
        Ok(payload)
    }

    /// Payload for the holder of a started, still-running lease, without the submitter.
    /// Rejects unstarted (`LeaseState::Claimed`) leases with [`StoreError::NotStarted`]
    /// in the same read transaction as the fencing and expiry checks.
    pub fn started_payload(
        &self,
        lease: &LeaseRef,
        worker_id: &str,
        now_ms: u64,
    ) -> Result<LeanPayload> {
        check_lease(lease, worker_id)?;
        let now = int(now_ms)?;
        let sha256 = self.read(|conn| {
            let held = Held::fenced(conn, lease, worker_id)?;
            held.running(now)?;
            if held.lease_state != LeaseState::Started {
                return Err(StoreError::NotStarted);
            }
            Ok(held.payload_sha256)
        })?;
        let mut payload = self.parse_payload(&sha256)?;
        payload.submitter_member_id = None;
        Ok(payload)
    }

    /// What the host may know about a job. Canaries, internal DAG module jobs, and
    /// jobs of other lanes are absent. Reads only.
    pub fn job_status(&self, lane_id: &str, request_id: &str) -> Result<Option<JobStatus>> {
        self.read_single(|conn| {
            let mut stmt = conn.prepare_cached(
                "SELECT request_envelope, state, authoritative_attempts, outcome, failure_class,
                        detail, winner_worker_id, signed_payload, signed_mac, signed_kid
                 FROM jobs
                 WHERE lane_id = ?1 AND request_id = ?2
                   AND canary_kind IS NULL AND capability <> ?3",
            )?;
            let mut rows = stmt.query([lane_id, request_id, DAG_MODULE_CAPABILITY])?;
            let Some(r) = rows.next()? else {
                return Ok(None);
            };
            let request_envelope: String = r.get(0)?;
            let request = parse_envelope(&request_envelope)?;
            let state = JobState::from(parse_enum::<InternalJobState>(r.get(1)?)?);
            let attempts = small(r.get(2)?);
            let view = if state != JobState::Completed {
                StatusView::unsettled(request, state, attempts)
            } else if request.capability == DRAFT_CAPABILITY {
                let result = DraftResult {
                    outcome: parse_enum(r.get(3)?)?,
                    failure_class: optional_enum(r.get(4)?)?,
                    detail: r.get(5)?,
                    worker_id: r.get(6)?,
                };
                StatusView::draft(request, attempts, result)
            } else {
                let signed = SignedReceipt {
                    payload: r.get(7)?,
                    mac: r.get(8)?,
                    kid: r.get(9)?,
                };
                StatusView::signed(request, attempts, signed)
            };
            Ok(Some(JobStatus {
                request_envelope,
                view,
            }))
        })
    }

    /// Internal view, including canaries.
    pub fn job(&self, lane_id: &str, request_id: &str) -> Result<Option<JobRecord>> {
        self.read(|conn| {
            let mut stmt = conn.prepare_cached(&format!(
                "SELECT {JOB_COLUMNS} FROM jobs j WHERE j.lane_id = ?1 AND j.request_id = ?2"
            ))?;
            let mut rows = stmt.query([lane_id, request_id])?;
            rows.next()?.map(job_record).transpose()
        })
    }

    /// All leases of a job, oldest first.
    pub fn lease_history(&self, lane_id: &str, request_id: &str) -> Result<Vec<LeaseRecord>> {
        self.read(|conn| {
            let mut stmt = conn.prepare_cached(&format!(
                "SELECT {LEASE_COLUMNS}, l.member_id, l.lease_state, l.released_at_ms IS NULL,
                        l.reported_outcome, l.reported_failure_class, l.reported_detail,
                        l.kproof_sha256
                 FROM job_leases l JOIN jobs j USING (job_id)
                 WHERE j.lane_id = ?1 AND j.request_id = ?2 ORDER BY l.epoch"
            ))?;
            let mut rows = stmt.query([lane_id, request_id])?;
            let mut out = Vec::new();
            while let Some(r) = rows.next()? {
                out.push(LeaseRecord {
                    lease: lease_from_row(r)?,
                    member_id: r.get(7)?,
                    state: parse_enum(r.get(8)?)?,
                    active: r.get(9)?,
                    reported_outcome: optional_enum(r.get(10)?)?,
                    reported_failure_class: optional_enum(r.get(11)?)?,
                    reported_detail: r.get(12)?,
                    kproof_sha256: r.get(13)?,
                });
            }
            Ok(out)
        })
    }

    /// Where the escalation of a job stands. `None` for unknown jobs and canaries.
    pub fn escalation(&self, lane_id: &str, request_id: &str) -> Result<Option<JobEscalation>> {
        self.read(|conn| {
            let mut stmt = conn.prepare_cached(
                "SELECT job_id, min_memory_tier, infra_oom_escalations, escalation_allowed,
                        trusted_only, escalation_state, first_started_at_ms, preferred_tier
                 FROM jobs WHERE lane_id = ?1 AND request_id = ?2 AND canary_kind IS NULL",
            )?;
            let mut rows = stmt.query([lane_id, request_id])?;
            let Some(r) = rows.next()? else {
                return Ok(None);
            };
            Ok(Some(JobEscalation {
                excluded_members: texts(conn, EXCLUDED_MEMBERS, [r.get::<_, i64>(0)?])?,
                min_tier: tier(r.get(1)?)?,
                preferred_tier: tier(r.get(7)?)?,
                escalations: small(r.get(2)?),
                escalation_allowed: r.get(3)?,
                trusted_only: r.get(4)?,
                state: r.get(5)?,
                first_started_at_ms: r.get::<_, Option<i64>>(6)?.map(uint),
            }))
        })
    }

    /// All jobs of a lane without a lease, in dispatch order, canaries left out. Read
    /// on from the cursor of the last one, so that jobs nobody can run do not hide
    /// the rest. `claim` checks the choice again.
    pub fn waiting_jobs(
        &self,
        lane_id: &str,
        after: Option<WaitingCursor>,
        limit: u32,
        now_ms: u64,
    ) -> Result<Vec<WaitingJob>> {
        let now = int(now_ms)?;
        let limit = limit.min(1_024);
        self.read(|conn| {
            let mut out = Vec::new();
            // Seek on one more index column at each tie. A tuple comparison alone
            // would still walk the prefix of jobs created in the same millisecond.
            if let Some(c) = after {
                append_waiting(
                    conn,
                    WAITING_SAME_TIME,
                    params![lane_id, now, limit, c.priority, c.queue_at_ms, c.job_id],
                    &mut out,
                )?;
                if out.len() < limit as usize {
                    append_waiting(
                        conn,
                        WAITING_LATER,
                        params![
                            lane_id,
                            now,
                            limit - out.len() as u32,
                            c.priority,
                            c.queue_at_ms
                        ],
                        &mut out,
                    )?;
                }
            }
            // A bound above the highest priority reads the first page in one seek.
            let below = after.map_or(256, |c| u16::from(c.priority));
            if below > 0 && out.len() < limit as usize {
                append_waiting(
                    conn,
                    WAITING_LOWER,
                    params![lane_id, now, limit - out.len() as u32, below],
                    &mut out,
                )?;
            }
            waiting_history(conn, &mut out, now)?;
            Ok(out)
        })
    }

    /// Revalidate reserved heads that fell outside the rotating page window.
    /// Cursors supply row IDs only. Recheck lane, state, hold and exclusions.
    pub fn waiting_reserved(
        &self,
        lane_id: &str,
        cursors: &[WaitingCursor],
        now_ms: u64,
    ) -> Result<Vec<WaitingJob>> {
        let now = int(now_ms)?;
        let ids: Vec<_> = cursors.iter().map(|c| c.job_id).collect();
        let json =
            serde_json::to_string(&ids).map_err(|_| StoreError::Invalid("invalid reserved IDs"))?;
        self.read(|conn| {
            let mut jobs = Vec::new();
            append_waiting(
                conn,
                WAITING_RESERVED,
                params![lane_id, now, ids.len() as i64, json],
                &mut jobs,
            )?;
            waiting_history(conn, &mut jobs, now)?;
            Ok(jobs)
        })
    }

    /// Keep a cooled queue prefix from taking all the scheduler's picks. This
    /// snapshot is advisory. Both claim paths check the same gate under the
    /// writer lock, even when an offer changes between planning and claiming.
    pub fn mark_resource_backoffs(
        &self,
        jobs: &mut [WaitingJob],
        offers: &[(&str, u32)],
        now_ms: u64,
    ) -> Result<()> {
        let policy = self.inner.resources;
        if policy.window_ms == 0 || jobs.is_empty() || offers.is_empty() {
            return Ok(());
        }
        let now = int(now_ms)?;
        self.read(|conn| {
            // Use the same two-confirmation predicate as claim. The preview must
            // never hide a worker after only one historical report.
            let affected: Vec<usize> = jobs
                .iter()
                .enumerate()
                .filter(|(_, job)| {
                    job.first_started_at_ms.is_none()
                        && !matches!(
                            job.capability.as_str(),
                            DRAFT_CAPABILITY | DAG_MODULE_CAPABILITY
                        )
                })
                .map(|(index, _)| index)
                .collect();
            if affected.is_empty() {
                return Ok(());
            }
            let mut groups = BTreeMap::new();
            for &(worker, cap) in offers {
                let who = match claimant(conn, worker) {
                    Ok(who) => who,
                    Err(StoreError::UnknownWorker | StoreError::WorkerQuarantined) => continue,
                    Err(e) => return Err(e),
                };
                groups
                    .entry((who.resource_profile(policy), who.tier.as_u8(), cap))
                    .or_insert_with(Vec::new)
                    .push(worker);
            }
            let mut eligible = conn.prepare_cached(&format!(
                "SELECT {} FROM jobs j WHERE j.job_id = :job",
                RESOURCE_GATE
            ))?;
            for index in affected {
                let job = &mut jobs[index];
                for ((profile, tier, cap), workers) in &groups {
                    let mut allowed = |worker: Option<&str>| {
                        eligible.query_row(
                            named_params! {
                                ":job": job.cursor.job_id, ":now": now, ":window": policy.window_ms,
                                ":profile": profile, ":worker_tier": tier, ":memory_cap": cap,
                                ":worker": worker,
                            },
                            |row| row.get::<_, bool>(0),
                        )
                    };
                    // NULL includes every edge worker. If even that history
                    // is insufficient, the whole group can run. An empty ID
                    // matches none, leaving only the profile-wide evidence.
                    if workers.len() > 1 && allowed(None)? {
                        continue;
                    }
                    let all = workers.len() > 1 && !allowed(Some(""))?;
                    for &worker in workers {
                        if all || !allowed(Some(worker))? {
                            job.backing_off.push(worker.to_owned());
                        }
                    }
                }
            }
            Ok(())
        })
    }

    /// Find a lease by its ID alone, also one that is over. Proves nothing about the
    /// caller: every worker call still checks the full lease and the worker.
    pub fn find_lease(&self, lease_id: &str) -> Result<Option<LeaseLookup>> {
        self.read(|conn| {
            let mut stmt = conn.prepare_cached(&format!(
                "SELECT {LEASE_COLUMNS}, j.lane_id, j.canary_kind IS NOT NULL, l.worker_tier,
                        l.memory_cap_mb
                 FROM job_leases l JOIN jobs j USING (job_id) WHERE l.lease_id = ?1"
            ))?;
            let mut rows = stmt.query([lease_id])?;
            let Some(r) = rows.next()? else {
                return Ok(None);
            };
            Ok(Some(LeaseLookup {
                lease: lease_from_row(r)?,
                lane_id: r.get(7)?,
                canary: r.get(8)?,
                worker_tier: tier(r.get(9)?)?,
                memory_cap_mb: small(r.get(10)?),
            }))
        })
    }

    /// One indexed snapshot per nonempty plan, independent of lease history.
    /// Expiry fences liveness, but the renewable lease can be much shorter
    /// than the execution budget. Anchor the estimate to start (or claim
    /// during setup), with the live expiry as a floor. The planner pins
    /// the first reservation so later renewals cannot extend the window.
    pub fn active_allocations(&self, now_ms: u64) -> Result<Vec<ActiveAllocation>> {
        let now = int(now_ms)?;
        self.read_single(|conn| {
            let mut stmt = conn.prepare_cached(
                "SELECT l.worker_id, l.memory_cap_mb, l.expires_at_ms,
                        COALESCE(l.started_at_ms, l.acquired_at_ms), j.timeout_secs,
                        j.submitter_member_id, j.canary_kind IS NOT NULL
                 FROM job_leases l INDEXED BY idx_leases_expiry
                 JOIN jobs j USING (job_id)
                 WHERE l.released_at_ms IS NULL AND l.lease_state <> 'submitted'
                   AND l.expires_at_ms > ?1 ORDER BY l.expires_at_ms",
            )?;
            let mut rows = stmt.query([now])?;
            let mut active = Vec::new();
            while let Some(r) = rows.next()? {
                let start = uint(r.get(3)?);
                let timeout = u64::from(small(r.get(4)?).min(MAX_EDGE_TIMEOUT_SECS)) * 1_000;
                active.push(ActiveAllocation {
                    worker_id: r.get(0)?,
                    memory_cap_mb: small(r.get(1)?),
                    release_ms: uint(r.get(2)?).max(start.saturating_add(timeout)),
                    submitter_member_id: r.get(5)?,
                    canary: r.get(6)?,
                });
            }
            Ok(active)
        })
    }

    /// Leases a worker is holding now, canaries included, submitted ones not. Cheap
    /// enough for every poll.
    pub fn active_leases(&self, worker_id: &str, now_ms: u64) -> Result<u32> {
        let now = int(now_ms)?;
        self.read_single(|conn| {
            let count = conn
                .prepare_cached(
                    "SELECT COUNT(*) FROM job_leases
                     WHERE worker_id = ?1 AND released_at_ms IS NULL
                       AND lease_state <> 'submitted' AND expires_at_ms > ?2",
                )?
                .query_row(params![worker_id, now], |r| r.get(0))?;
            Ok(small(count))
        })
    }

    /// Counts for `GET /v1/stats`. Touches unfinished jobs only. As in the previous
    /// verifier, a job whose lease has run out counts as queued.
    pub fn lane_stats(&self, lane_id: &str, now_ms: u64) -> Result<LaneStats> {
        let now = int(now_ms)?;
        self.read(|conn| LaneStats::load(conn, lane_id, now, true))
    }
}

impl LaneStats {
    pub(crate) fn load(
        conn: &Connection,
        lane_id: &str,
        now: i64,
        by_worker: bool,
    ) -> Result<Self> {
        let mut stats = LaneStats::default();
        let mut queued = conn.prepare_cached(
            "SELECT capability = ?3, COUNT(*) FROM jobs
             WHERE state = 'queued' AND canary_kind IS NULL
               AND capability <> ?2
               AND lane_id = ?1 GROUP BY capability",
        )?;
        let mut rows = queued.query([lane_id, DAG_MODULE_CAPABILITY, DRAFT_CAPABILITY])?;
        while let Some(r) = rows.next()? {
            stats.counts(r.get(0)?).queued += uint(r.get(1)?);
        }
        // CROSS JOIN keeps the open-lease index on the outside of the loop,
        // avoiding a scan of historical jobs in this lane. Stream the counts
        // without a GROUP BY sort or a per-worker map for the Host.
        let mut leased = conn.prepare_cached(
            "SELECT j.capability = ?4, l.worker_id, l.lease_state = 'submitted',
                    l.expires_at_ms > ?2
             FROM job_leases l INDEXED BY idx_leases_one_active
             CROSS JOIN jobs j USING (job_id)
             WHERE l.released_at_ms IS NULL AND j.canary_kind IS NULL
               AND j.capability <> ?3 AND j.lane_id = ?1",
        )?;
        let mut rows = leased.query(params![
            lane_id,
            now,
            DAG_MODULE_CAPABILITY,
            DRAFT_CAPABILITY
        ])?;
        while let Some(r) = rows.next()? {
            let counts = stats.counts(r.get(0)?);
            if r.get::<_, bool>(2)? {
                // The Host still sees a leased job, but the worker is free.
                counts.leased += 1;
            } else if r.get::<_, bool>(3)? {
                counts.leased += 1;
                if by_worker {
                    *stats.active_by_worker.entry(r.get(1)?).or_default() += 1;
                }
            } else {
                counts.queued += 1;
            }
        }
        Ok(stats)
    }

    fn counts(&mut self, draft: bool) -> &mut QueueCounts {
        if draft {
            &mut self.draft
        } else {
            &mut self.formal
        }
    }
}

fn ack(job: &PreparedJob, status: EnqueueStatus, job_id: i64) -> EnqueueAck {
    EnqueueAck {
        status,
        request_id: job.request.request_id.clone(),
        enqueue_seq: (job.request.capability != DRAFT_CAPABILITY).then(|| uint(job_id)),
    }
}

// -------------------------------------------------------------------- claim

pub(crate) struct Claimant {
    member_id: String,
    tier: MemoryTier,
    version: String,
}

impl Claimant {
    fn resource_profile(&self, policy: crate::db::ResourcePolicy) -> Vec<u8> {
        // resource_backoff.sql compares the fixed 32-byte runtime prefix
        // separately when an edge and a center run different worker versions.
        [policy.runtime.as_slice(), self.version.as_bytes()].concat()
    }
}

pub(crate) fn claimant(conn: &Connection, worker_id: &str) -> Result<Claimant> {
    let (member_id, memory_tier, trust, version): (String, i64, String, String) = conn
        .prepare_cached(
            "SELECT member_id, memory_tier, trust_state, COALESCE(client_version, '') FROM workers WHERE worker_id = ?1",
        )?
        .query_row([worker_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
        .optional()?
        .ok_or(StoreError::UnknownWorker)?;
    if trust == "quarantined" {
        return Err(StoreError::WorkerQuarantined);
    }
    Ok(Claimant {
        member_id,
        version,
        tier: tier(memory_tier)?,
    })
}

const RESOURCE_GATE: &str = include_str!("resource_backoff.sql");

/// Query for the eligible jobs of one capability and tier, in dispatch
/// order. That is one ordered range of `idx_jobs_dispatch`, or a single job when
/// `named`. The planner prefers other indexes on its own, so the index is forced;
/// being partial, it also needs its WHERE terms repeated.
fn candidate_sql(named: bool) -> String {
    let (index, scope) = if named {
        (
            "",
            "j.request_id = :request AND (j.canary_kind IS NULL OR EXISTS
                (SELECT 1 FROM canaries c WHERE c.job_id = j.job_id AND c.worker_id = :worker))",
        )
    } else {
        (
            "INDEXED BY idx_jobs_dispatch",
            "j.canary_kind IS NULL AND :request IS NULL",
        )
    };
    format!(
        "SELECT j.request_id, j.required_closure_id, j.minhash_a1, j.minhash_a2, j.minhash_a3,
                j.est_peak_ram_mb, j.priority, j.created_at_ms, j.job_id,
                j.authoritative_attempts, j.last_epoch, j.queue_at_ms
         FROM jobs j {index}
         WHERE {scope} AND j.state = 'queued' AND j.lane_id = :lane
           AND j.capability = :capability AND j.min_memory_tier = :tier
           AND j.est_peak_ram_mb <= :memory_cap
           AND (j.submitter_member_id IS NULL
                OR j.submitter_member_id <> :member COLLATE NOCASE)
           AND j.isolated = 0 AND j.hold_until_ms <= :now
           AND (:trusted OR NOT j.trusted_only AND NOT j.center_only
                AND j.authoritative_attempts < j.max_attempts)
           AND j.environment_id IN (SELECT value FROM json_each(:environments))
           AND {RESOURCE_GATE}
           AND NOT EXISTS (SELECT 1 FROM job_leases l WHERE l.job_id = j.job_id AND (
                (l.worker_id = :worker AND l.retry_at_ms > :now)
                OR (l.member_id = :member COLLATE NOCASE AND (
                    l.member_retry_at_ms > :now OR l.reported_outcome = 'failed' OR (l.member_excluded AND NOT :trusted)))))
         ORDER BY j.priority DESC, j.queue_at_ms, j.job_id LIMIT :limit"
    )
}

const WAITING_SAME_TIME: &str = "priority = ?4 AND queue_at_ms = ?5 AND job_id > ?6";
const WAITING_LATER: &str = "priority = ?4 AND queue_at_ms > ?5";
const WAITING_LOWER: &str = "priority < ?4";

const WAITING_RESERVED: &str = "job_id IN (SELECT value FROM json_each(?4))";

fn waiting_sql(range: &str) -> String {
    let index = if range == WAITING_RESERVED {
        "NOT INDEXED"
    } else {
        "INDEXED BY idx_jobs_waiting"
    };
    format!(
        "SELECT job_id, priority, created_at_ms, request_id, capability, environment_id,
                required_closure_id, minhash_a1, minhash_a2, minhash_a3, est_peak_ram_mb, deadline_ms,
                min_memory_tier, infra_oom_escalations, escalation_allowed,
                trusted_only OR center_only OR authoritative_attempts >= max_attempts,
                submitter_member_id, first_started_at_ms, preferred_tier, queue_at_ms, timeout_secs, last_epoch
         FROM jobs {index}
         WHERE state = 'queued' AND canary_kind IS NULL AND lane_id = ?1
           AND NOT EXISTS (SELECT 1 FROM dags d WHERE d.job_id = jobs.job_id)
           AND isolated = 0 AND hold_until_ms <= ?2 AND {range}
         ORDER BY priority DESC, queue_at_ms, job_id LIMIT ?3"
    )
}

fn append_waiting(
    conn: &Connection,
    range: &str,
    values: impl rusqlite::Params,
    out: &mut Vec<WaitingJob>,
) -> Result<()> {
    let mut stmt = conn.prepare_cached(&waiting_sql(range))?;
    let mut rows = stmt.query(values)?;
    while let Some(r) = rows.next()? {
        let hash = |index| -> Result<u64> { Ok(r.get::<_, i64>(index)? as u64) };
        let job_id: i64 = r.get(0)?;
        let cursor = WaitingCursor {
            priority: r.get(1)?,
            queue_at_ms: r.get(19)?,
            job_id,
        };
        out.push(WaitingJob {
            cursor,
            request_id: r.get(3)?,
            capability: r.get(4)?,
            environment_id: r.get(5)?,
            required_closure_id: r.get(6)?,
            minhash: [hash(7)?, hash(8)?, hash(9)?],
            est_peak_ram_mb: small(r.get(10)?),
            priority: cursor.priority,
            timeout_secs: small(r.get(20)?),
            last_epoch: uint(r.get(21)?),
            created_at_ms: uint(r.get(2)?),
            deadline_ms: r.get::<_, Option<i64>>(11)?.map(uint),
            min_tier: tier(r.get(12)?)?,
            preferred_tier: tier(r.get(18)?)?,
            oom_escalations: small(r.get(13)?),
            escalation_allowed: r.get(14)?,
            trusted_only: r.get(15)?,
            submitter_member_id: r.get(16)?,
            first_started_at_ms: r.get::<_, Option<i64>>(17)?.map(uint),
            excluded_members: Vec::new(),
            spent_members: Vec::new(),
            backing_off: Vec::new(),
        });
    }
    Ok(())
}

const EXCLUDED_MEMBERS: &str =
    "SELECT DISTINCT member_id FROM job_leases WHERE job_id = ?1 AND member_excluded";

// Single-pass history lookup: avoids 3x UNION ALL + 3x TEMP B-TREE FOR DISTINCT
// while driving from the short `json_each` page via `job_leases(job_id, epoch)`.
const WAITING_HISTORY: &str = "WITH page AS (SELECT key, value FROM json_each(?1))
     SELECT page.key,
            CASE WHEN member_excluded THEN member_id END,
            CASE WHEN reported_outcome = 'failed' OR member_retry_at_ms > ?2 THEN member_id END,
            CASE WHEN retry_at_ms > ?2 THEN worker_id END
     FROM page CROSS JOIN job_leases ON job_id = page.value
     WHERE member_excluded
        OR reported_outcome = 'failed'
        OR member_retry_at_ms > ?2
        OR retry_at_ms > ?2";

fn push_unique(list: &mut Vec<String>, item: Option<String>) {
    if let Some(value) = item {
        if !list.iter().any(|existing| existing == &value) {
            list.push(value);
        }
    }
}

fn waiting_history(conn: &Connection, jobs: &mut [WaitingJob], now: i64) -> Result<()> {
    if jobs.is_empty() {
        return Ok(());
    }
    let ids: Vec<_> = jobs.iter().map(|job| job.cursor.job_id).collect();
    let ids =
        serde_json::to_string(&ids).map_err(|_| StoreError::Invalid("invalid waiting job IDs"))?;
    let mut stmt = conn.prepare_cached(WAITING_HISTORY)?;
    let mut rows = stmt.query(params![ids, now])?;
    while let Some(row) = rows.next()? {
        let job = &mut jobs[row.get::<_, u32>(0)? as usize];
        push_unique(&mut job.excluded_members, row.get::<_, Option<String>>(1)?);
        push_unique(&mut job.spent_members, row.get::<_, Option<String>>(2)?);
        push_unique(&mut job.backing_off, row.get::<_, Option<String>>(3)?);
    }
    Ok(())
}

/// First column of all rows.
fn texts<const N: usize>(conn: &Connection, sql: &str, values: [i64; N]) -> Result<Vec<String>> {
    let mut stmt = conn.prepare_cached(sql)?;
    let rows = stmt.query_map(rusqlite::params_from_iter(values), |r| r.get(0))?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

fn find_candidates(
    conn: &Connection,
    filter: &ClaimFilter,
    who: &Claimant,
    policy: crate::db::ResourcePolicy,
    now: i64,
    limit: u32,
) -> Result<Vec<JobCandidate>> {
    let profile = who.resource_profile(policy);
    let mut found = Vec::new();
    let environments = serde_json::to_string(&filter.environment_ids)
        .map_err(|_| StoreError::Invalid("invalid environment_ids"))?;
    let mut stmt = conn.prepare_cached(&candidate_sql(filter.request_id.is_some()))?;
    // The center builds a DAG; no worker can take one as a whole.
    for capability in filter.capabilities.iter().filter(|c| *c != DAG_CAPABILITY) {
        for min_memory_tier in MemoryTier::ALL.into_iter().filter(|t| *t <= who.tier) {
            let mut rows = stmt.query(named_params! {
                ":request": filter.request_id,
                ":profile": profile,
                ":worker_tier": who.tier.as_u8(),
                ":window": if matches!(capability.as_str(), DRAFT_CAPABILITY | DAG_MODULE_CAPABILITY) { 0 } else { policy.window_ms },
                ":lane": filter.lane_id,
                ":capability": capability,
                ":tier": min_memory_tier.as_u8(),
                ":memory_cap": filter.memory_cap_mb,
                ":member": who.member_id,
                ":worker": filter.worker_id,
                ":trusted": filter.trusted,
                ":environments": environments,
                ":now": now,
                ":limit": limit,
            })?;
            while let Some(r) = rows.next()? {
                let hash = |index| -> Result<u64> { Ok(r.get::<_, i64>(index)? as u64) };
                found.push(JobCandidate {
                    request_id: r.get(0)?,
                    required_closure_id: r.get(1)?,
                    minhash: [hash(2)?, hash(3)?, hash(4)?],
                    min_memory_tier,
                    est_peak_ram_mb: small(r.get(5)?),
                    priority: r.get(6)?,
                    created_at_ms: uint(r.get(7)?),
                    queue_at_ms: r.get(11)?,
                    job_id: r.get(8)?,
                    attempts: small(r.get(9)?),
                    last_epoch: r.get(10)?,
                });
            }
        }
    }
    found.sort_by_key(|c| (std::cmp::Reverse(c.priority), c.queue_at_ms, c.job_id));
    found.truncate(limit as usize);
    Ok(found)
}

fn check_filter(filter: &ClaimFilter) -> Result<()> {
    check(is_valid_identifier(&filter.lane_id), "invalid lane_id")?;
    check(is_valid_worker_id(&filter.worker_id), "invalid worker_id")?;
    check(
        (1..=MAX_CAPABILITIES).contains(&filter.capabilities.len())
            && filter.capabilities.iter().all(|c| is_valid_identifier(c)),
        "invalid capabilities",
    )?;
    check(
        filter.environment_ids.len() <= MAX_ENVIRONMENTS
            && filter
                .environment_ids
                .iter()
                .all(|e| is_valid_identifier(e)),
        "invalid environment_ids",
    )?;
    check(
        (1..=64).contains(&filter.ip_prefix_16.len()),
        "invalid ip_prefix_16",
    )?;
    check(filter.memory_cap_mb >= 1, "invalid memory_cap_mb")?;
    check_ttl(filter.start_ttl_ms)
}

impl Store {
    /// Jobs this worker could claim now, best first. A later `claim` with the chosen
    /// `request_id` checks everything again.
    pub fn candidates(
        &self,
        filter: &ClaimFilter,
        now_ms: u64,
        limit: u32,
    ) -> Result<Vec<JobCandidate>> {
        check_filter(filter)?;
        let now = int(now_ms)?;
        self.read(|conn| {
            let who = claimant(conn, &filter.worker_id)?;
            find_candidates(
                conn,
                filter,
                &who,
                self.inner.resources,
                now,
                limit.clamp(1, 1_024),
            )
        })
    }

    /// Lease the best eligible job. Atomically rules out the submitter, members who
    /// already reported a failure, workers that are backing off and, unless
    /// `trusted`, excluded members and jobs reserved for trusted nodes. Does
    /// not reap expired leases.
    pub fn claim(&self, filter: ClaimFilter, now_ms: u64) -> Result<Option<ClaimedJob>> {
        // Idle polls stay off the writer.
        if self.candidates(&filter, now_ms, 1)?.is_empty() {
            return Ok(None);
        }
        let now = int(now_ms)?;
        let expires_at = after(now_ms, filter.start_ttl_ms)?;
        let policy = self.inner.resources;
        self.write(Durability::Normal, move |conn, ctx| {
            let who = claimant(conn, &filter.worker_id)?;
            let Some(found) = find_candidates(conn, &filter, &who, policy, now, 1)?.pop() else {
                return Ok(None);
            };
            let attempt = found.attempts + 1;
            let epoch = found
                .last_epoch
                .checked_add(1)
                .ok_or_else(|| StoreError::BadRecord("epoch overflow".into()))?;
            let lease_id = format_lease_id(ctx.take_lease_seq()?);
            conn.prepare_cached(
                "INSERT INTO job_leases (lease_id, job_id, worker_id, member_id, ip_prefix_16,
                    worker_tier, epoch, attempt_no, acquired_at_ms, expires_at_ms, memory_cap_mb,
                    trusted, claim_resource_profile)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            )?
            .execute(params![
                lease_id,
                found.job_id,
                filter.worker_id,
                who.member_id,
                filter.ip_prefix_16,
                who.tier.as_u8(),
                epoch,
                attempt,
                now,
                expires_at,
                filter.memory_cap_mb,
                filter.trusted,
                who.resource_profile(policy),
            ])?;
            conn.prepare_cached(
                "UPDATE jobs SET state = 'leased', last_epoch = ?2, updated_at_ms = ?3
                 WHERE job_id = ?1",
            )?
            .execute(params![found.job_id, epoch, now])?;
            let mut stmt = conn.prepare_cached(&format!(
                "SELECT {JOB_COLUMNS} FROM jobs j WHERE j.job_id = ?1"
            ))?;
            let mut rows = stmt.query([found.job_id])?;
            let job = rows
                .next()?
                .map(job_record)
                .transpose()?
                .ok_or(StoreError::UnknownJob)?;
            Ok(Some(ClaimedJob {
                lease: JobLease {
                    lease_id,
                    request_id: found.request_id,
                    worker_id: filter.worker_id,
                    epoch: uint(epoch),
                    attempt,
                    acquired_at_ms: uint(now),
                    expires_at_ms: uint(expires_at),
                },
                job,
            }))
        })
    }

    /// Atomically claim and immediately start a matching job in a single `Durability::Normal`
    /// transaction. Coalescing `claim` + `start` eliminates one full `WriterLoop` round-trip
    /// and duplicate `jobs`/`job_leases` B-tree updates per job while preserving exact
    /// `charge_start` attempt/deadline/give-up accounting.
    pub fn claim_and_start(
        &self,
        filter: ClaimFilter,
        lease_ttl_ms: u64,
        now_ms: u64,
    ) -> Result<Option<ClaimedJob>> {
        check_ttl(lease_ttl_ms)?;
        if self.candidates(&filter, now_ms, 1)?.is_empty() {
            return Ok(None);
        }
        let now = int(now_ms)?;
        let initial_expires = after(now_ms, filter.start_ttl_ms)?;
        let run_expires = after(now_ms, lease_ttl_ms)?;
        let policy = self.inner.resources;
        self.write(Durability::Normal, move |conn, ctx| {
            let who = claimant(conn, &filter.worker_id)?;
            let Some(found) = find_candidates(conn, &filter, &who, policy, now, 1)?.pop() else {
                return Ok(None);
            };
            let attempt = found.attempts + 1;
            let epoch = found
                .last_epoch
                .checked_add(1)
                .ok_or_else(|| StoreError::BadRecord("epoch overflow".into()))?;
            let lease_id = format_lease_id(ctx.take_lease_seq()?);
            conn.prepare_cached(
                "INSERT INTO job_leases (lease_id, job_id, worker_id, member_id, ip_prefix_16,
                    worker_tier, epoch, attempt_no, acquired_at_ms, expires_at_ms, memory_cap_mb,
                    trusted, claim_resource_profile)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            )?
            .execute(params![
                lease_id,
                found.job_id,
                filter.worker_id,
                who.member_id,
                filter.ip_prefix_16,
                who.tier.as_u8(),
                epoch,
                attempt,
                now,
                initial_expires,
                filter.memory_cap_mb,
                filter.trusted,
                who.resource_profile(policy),
            ])?;
            conn.prepare_cached(
                "UPDATE jobs SET state = 'leased', last_epoch = ?2, updated_at_ms = ?3
                 WHERE job_id = ?1",
            )?
            .execute(params![found.job_id, epoch, now])?;

            let lease_ref = LeaseRef {
                lease_id: lease_id.clone(),
                request_id: found.request_id.clone(),
                epoch: uint(epoch),
                attempt,
            };
            let mut held = Held::fenced(conn, &lease_ref, &filter.worker_id)?;
            let capped_expires = run_expires.min(held.run_cap(now, ctx)?);
            charge_start(conn, ctx, &mut held, capped_expires, now)?;

            let mut stmt = conn.prepare_cached(&format!(
                "SELECT {JOB_COLUMNS} FROM jobs j WHERE j.job_id = ?1"
            ))?;
            let mut rows = stmt.query([found.job_id])?;
            let job = rows
                .next()?
                .map(job_record)
                .transpose()?
                .ok_or(StoreError::UnknownJob)?;
            Ok(Some(ClaimedJob {
                lease: JobLease {
                    lease_id,
                    request_id: found.request_id,
                    worker_id: filter.worker_id,
                    epoch: uint(epoch),
                    attempt,
                    acquired_at_ms: uint(now),
                    expires_at_ms: uint(held.expires_at_ms),
                },
                job,
            }))
        })
    }

    /// Begin execution. This is what consumes the attempt. Repeating the call
    /// changes nothing. Returns the time the lease expires.
    pub fn start(
        &self,
        lease: &LeaseRef,
        worker_id: &str,
        lease_ttl_ms: u64,
        now_ms: u64,
    ) -> Result<u64> {
        check_lease(lease, worker_id)?;
        check_ttl(lease_ttl_ms)?;
        let (now, expires_at) = (int(now_ms)?, after(now_ms, lease_ttl_ms)?);
        let (lease, worker_id) = (lease.clone(), worker_id.to_owned());
        self.write(Durability::Normal, move |conn, ctx| {
            let mut held = Held::fenced(conn, &lease, &worker_id)?;
            held.running(now)?;
            if held.lease_state == LeaseState::Claimed {
                let expires_at = expires_at.min(held.run_cap(now, ctx)?);
                charge_start(conn, ctx, &mut held, expires_at, now)?;
            }
            Ok(uint(held.expires_at_ms))
        })
    }

    /// Let a started lease be renewed for longer, because its worker began to upload a
    /// large certificate, see decision D36. Compute `extension_ms` from the checked size.
    /// Works once per lease: the first value stands and later calls change nothing.
    /// Returns the latest time the lease can be renewed to. This does not renew it.
    pub fn extend_for_upload(
        &self,
        lease: &LeaseRef,
        worker_id: &str,
        extension_ms: u64,
        now_ms: u64,
    ) -> Result<u64> {
        check_lease(lease, worker_id)?;
        check(extension_ms <= MAX_TTL_MS, "invalid extension_ms")?;
        let (now, extension) = (int(now_ms)?, int(extension_ms)?);
        let (lease, worker_id) = (lease.clone(), worker_id.to_owned());
        self.write(Durability::Normal, move |conn, ctx| {
            let mut held = Held::fenced(conn, &lease, &worker_id)?;
            held.running(now)?;
            let started_at = held.started_at_ms.ok_or(StoreError::NotStarted)?;
            if held.upload_extension_ms.is_none() {
                conn.prepare_cached(
                    "UPDATE job_leases SET upload_extension_ms = ?2 WHERE lease_id = ?1",
                )?
                .execute(params![held.lease.lease_id, extension])?;
                held.upload_extension_ms = Some(extension);
            }
            Ok(uint(held.run_cap(started_at, ctx)?))
        })
    }

    /// Extend a lease to `now + ttl`, but not beyond `max_unstarted_ms` after the
    /// claim or, once started, the job's timeout plus `run_grace_ms` after the start
    /// (both in [`StoreOptions`](crate::StoreOptions)). Returns the time it expires.
    pub fn renew(
        &self,
        lease: &LeaseRef,
        worker_id: &str,
        lease_ttl_ms: u64,
        now_ms: u64,
    ) -> Result<u64> {
        check_lease(lease, worker_id)?;
        check_ttl(lease_ttl_ms)?;
        let (now, wanted) = (int(now_ms)?, after(now_ms, lease_ttl_ms)?);
        let (lease, worker_id) = (lease.clone(), worker_id.to_owned());
        self.write(Durability::Normal, move |conn, ctx| {
            let held = Held::fenced(conn, &lease, &worker_id)?;
            held.running(now)?;
            let expires_at = if held.lease_state == LeaseState::Claimed {
                let cap = after(uint(held.acquired_at_ms), ctx.max_unstarted_ms)?;
                wanted.min(cap.max(held.expires_at_ms))
            } else {
                wanted.min(held.run_cap(held.started_at_ms.unwrap_or(held.acquired_at_ms), ctx)?)
            };
            if expires_at != held.expires_at_ms {
                conn.prepare_cached(
                    "UPDATE job_leases SET expires_at_ms = ?2 WHERE lease_id = ?1",
                )?
                .execute(params![held.lease.lease_id, expires_at])?;
            }
            Ok(uint(expires_at))
        })
    }

    /// The node gives a lease back before `start`. Costs no attempt. The worker may not
    /// claim this job again before `retry_after_ms` has passed; `None` means never.
    /// Counts like a lease that expired unstarted: from the second one for this job on,
    /// the whole member waits and it adds to `member_faults`, see decision D35.
    /// Repeating the call succeeds.
    pub fn decline(
        &self,
        lease: &LeaseRef,
        worker_id: &str,
        retry_after_ms: Option<u64>,
        now_ms: u64,
    ) -> Result<()> {
        self.hand_back(lease, worker_id, retry_after_ms, false, now_ms)
    }

    /// The center takes an unstarted lease back for reasons of its own, for example
    /// because it could not be delivered. Like `decline`, but never held against the
    /// member. See `postpone` for trouble with the job itself.
    pub fn give_back(
        &self,
        lease: &LeaseRef,
        worker_id: &str,
        retry_after_ms: u64,
        now_ms: u64,
    ) -> Result<()> {
        self.hand_back(lease, worker_id, Some(retry_after_ms), true, now_ms)
    }

    fn hand_back(
        &self,
        lease: &LeaseRef,
        worker_id: &str,
        retry_after_ms: Option<u64>,
        by_center: bool,
        now_ms: u64,
    ) -> Result<()> {
        check_lease(lease, worker_id)?;
        let now = int(now_ms)?;
        let retry_at = match retry_after_ms {
            Some(delay) => after(now_ms, delay)?,
            None => NEVER,
        };
        let (lease, worker_id) = (lease.clone(), worker_id.to_owned());
        self.write(Durability::Normal, move |conn, ctx| {
            let held = Held::fenced(conn, &lease, &worker_id)?;
            if held.lease_state == LeaseState::Declined {
                return Ok(());
            }
            held.running(now)?;
            if held.lease_state != LeaseState::Claimed {
                return Err(StoreError::AlreadyStarted);
            }
            let bar = if by_center {
                held.mark_given_back(conn)?;
                Bar::Worker(retry_at)
            } else if held.mark_hoarded(conn, false)? {
                Bar::Both {
                    worker: retry_at,
                    member: after(now_ms, ctx.member_backoff_ms)?,
                }
            } else {
                Bar::Worker(retry_at)
            };
            let none = Reported::default();
            release_lease(conn, &held, LeaseState::Declined, bar, &none, now)?;
            if held.canary && retry_at == NEVER {
                // No other worker may take it.
                return end_canary(conn, held.job_id, now);
            }
            requeue(conn, &held, Charge::Keep, RequeueOrder::Preserve, now).map(drop)
        })
    }
}

// ------------------------------------------------------------------- submit

fn check_report(report: &WorkerReport) -> Result<()> {
    match report {
        WorkerReport::Failed {
            detail,
            confirmations,
        } => {
            check((1..=8).contains(confirmations), "invalid confirmations")?;
            check_detail(Some(detail))
        }
        WorkerReport::OomExceededTier { detail, state, .. } => {
            check(
                (1..=MAX_ESCALATION_STATE_BYTES).contains(&state.len()),
                "invalid escalation state",
            )?;
            check_detail(Some(detail))
        }
        WorkerReport::InfraFault {
            failure_class,
            detail,
        } => {
            check(is_infra(*failure_class), "invalid failure_class")?;
            check_detail(detail.as_deref())
        }
        WorkerReport::DraftPassed { detail } => check_detail(detail.as_deref()),
        WorkerReport::KproofUploaded { sha256, size_bytes } => {
            check(is_valid_sha256_hex(sha256), "invalid kproof sha256")?;
            check(*size_bytes >= 1, "invalid kproof size")?;
            int(*size_bytes).map(drop)
        }
    }
}

impl Store {
    /// Record what a worker reports for a started lease and move the job on. The same
    /// report sent again, even after the lease ended, gets the same answer; another
    /// report for the same lease is a `StaleLease`.
    pub fn submit(&self, submission: Submission, now_ms: u64) -> Result<SubmitReply> {
        self.submit_with_center_confirmation(submission, false, now_ms)
    }

    /// Like [`Store::submit`], and when `confirm_failure_at_center` is set on a committed,
    /// non-replayed, non-canary [`WorkerReport::Failed`] submission, marks
    /// `jobs.center_confirms = 1` atomically inside the same write transaction so failed
    /// or unstarted submissions never leave uncommitted DB state behind.
    pub fn submit_with_center_confirmation(
        &self,
        submission: Submission,
        confirm_failure_at_center: bool,
        now_ms: u64,
    ) -> Result<SubmitReply> {
        check_lease(&submission.lease, &submission.worker_id)?;
        check(
            is_valid_sha256_hex(&submission.digest),
            "invalid submission digest",
        )?;
        check_report(&submission.report)?;
        let now = int(now_ms)?;
        self.write(Durability::Full, move |conn, ctx| {
            let mut held = Held::fenced(conn, &submission.lease, &submission.worker_id)?;
            if let Some((digest, reply)) = &held.submission {
                if *digest != submission.digest {
                    return Err(StoreError::StaleLease("a different result was submitted"));
                }
                let outcome = serde_json::from_str(reply)
                    .map_err(|_| StoreError::BadRecord("stored reply is invalid".into()))?;
                return Ok(SubmitReply {
                    outcome,
                    replayed: true,
                });
            }
            held.running(now)?;
            if held.lease_state != LeaseState::Started {
                return Err(StoreError::NotStarted);
            }
            if confirm_failure_at_center
                && !held.canary
                && !held.is_draft()
                && matches!(submission.report, WorkerReport::Failed { .. })
                && !held.center_confirms
            {
                conn.prepare_cached("UPDATE jobs SET center_confirms = 1 WHERE job_id = ?1")?
                    .execute([held.job_id])?;
                held.center_confirms = true;
            }
            let outcome = apply_report(conn, ctx, &held, &submission.report, now)?;
            // Only actual worker reports, after replay detection. The center can
            // also synthesize an environment fault when disputing evidence.
            if ctx.uptime && !held.canary {
                if let WorkerReport::InfraFault { failure_class, .. } = &submission.report {
                    crate::uptime::record(
                        conn,
                        &held.worker_id,
                        now,
                        crate::uptime::Observation::Fault(*failure_class),
                    )?;
                }
            }
            let reply = serde_json::to_string(&outcome)
                .map_err(|_| StoreError::Invalid("reply is not serializable"))?;
            conn.prepare_cached(
                "UPDATE job_leases SET submission_sha256 = ?2, submission_reply = ?3
                 WHERE lease_id = ?1",
            )?
            .execute(params![held.lease.lease_id, submission.digest, reply])?;
            Ok(SubmitReply {
                outcome,
                replayed: false,
            })
        })
    }

    /// Give an unstarted lease back because the center had trouble that may pass, such as
    /// a read error. Costs no attempt and is not held against the worker. Nobody gets the
    /// job for the given time. If this happens `max_transient_failures` times without a
    /// start in between, the job is isolated: not dispatched and not ended either, until
    /// `release_isolated`. An isolated canary simply ends.
    pub fn postpone(
        &self,
        lease: &LeaseRef,
        worker_id: &str,
        retry_after_ms: u64,
        now_ms: u64,
    ) -> Result<Postponed> {
        check_lease(lease, worker_id)?;
        let (now, hold_until) = (int(now_ms)?, after(now_ms, retry_after_ms)?);
        let (lease, worker_id) = (lease.clone(), worker_id.to_owned());
        self.write(Durability::Normal, move |conn, ctx| {
            let held = Held::fenced(conn, &lease, &worker_id)?;
            let answer = |count| {
                if count >= ctx.max_transient_failures {
                    Postponed::Isolated
                } else {
                    Postponed::Again { count }
                }
            };
            if held.lease_state == LeaseState::Declined {
                return Ok(answer(held.transient_failures));
            }
            held.running(now)?;
            if held.lease_state != LeaseState::Claimed {
                return Err(StoreError::AlreadyStarted);
            }
            let none = Reported::default();
            held.mark_given_back(conn)?;
            release_lease(conn, &held, LeaseState::Declined, Bar::Nobody, &none, now)?;
            let count = held.transient_failures.saturating_add(1);
            let isolated = answer(count) == Postponed::Isolated;
            if isolated && held.canary {
                end_canary(conn, held.job_id, now)?;
            } else {
                requeue(conn, &held, Charge::Keep, RequeueOrder::Preserve, now)?;
            }
            conn.prepare_cached(
                "UPDATE jobs SET transient_failures = ?2, hold_until_ms = ?3, isolated = ?4
                 WHERE job_id = ?1",
            )?
            .execute(params![
                held.job_id,
                count,
                hold_until,
                isolated && !held.canary
            ])?;
            Ok(answer(count))
        })
    }

    /// Lane and request ID of isolated jobs, oldest first. They look queued to the host.
    pub fn isolated_jobs(&self, limit: u32) -> Result<Vec<(String, String)>> {
        self.read(|conn| {
            let mut stmt = conn.prepare_cached(
                "SELECT lane_id, request_id FROM jobs WHERE isolated = 1 ORDER BY job_id LIMIT ?1",
            )?;
            let rows = stmt.query_map([limit], |r| Ok((r.get(0)?, r.get(1)?)))?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
    }

    pub fn isolated_count(&self) -> Result<u64> {
        self.read(|conn| {
            let count = conn
                .prepare_cached("SELECT COUNT(*) FROM jobs WHERE isolated = 1")?
                .query_row([], |r| r.get(0))?;
            Ok(uint(count))
        })
    }

    /// Dispatch an isolated job again, once an operator removed the cause. It gets at least
    /// another hour. Returns whether it was isolated.
    pub fn release_isolated(&self, lane_id: &str, request_id: &str, now_ms: u64) -> Result<bool> {
        let (now, grace) = (int(now_ms)?, after(now_ms, MIN_JOB_LIMIT_MS)?);
        let (lane_id, request_id) = (lane_id.to_owned(), request_id.to_owned());
        self.write(Durability::Normal, move |conn, _| {
            let changed = conn
                .prepare_cached(
                    "UPDATE jobs SET isolated = 0, transient_failures = 0, hold_until_ms = 0,
                            updated_at_ms = ?3, give_up_at_ms = MAX(give_up_at_ms, ?4)
                     WHERE lane_id = ?1 AND request_id = ?2 AND isolated = 1",
                )?
                .execute(params![lane_id, request_id, now, grace])?;
            Ok(changed == 1)
        })
    }

    /// How reliable a member was across jobs since the given time. Canaries count like
    /// other jobs; drafts, lack of memory, trouble of the center, and honest wall-clock
    /// timeouts do not count against the member.
    ///
    /// **Security invariant (anti-timeout-spoofing D33 redline)**:
    /// An explicit `timeout` report (`lease_state = 'faulted'`) is exempted ONLY when ALL
    /// of the following hold:
    ///   1. `j.canary_kind IS NULL` (timing out on a canary is always blamed),
    ///   2. `(l.released_at_ms - l.started_at_ms) >= (j.timeout_secs * 900)` (at least 90%
    ///      of the wall-clock timeout actually elapsed; early/instant spoofs are blamed
    ///      immediately even while the job is still pending), AND
    ///   3. The job is either still awaiting center confirmation (`NOT IN ('completed',
    ///      'exhausted')`) or settled as a genuine confirmed `infra_fault/timeout`.
    ///
    /// If a malicious untrusted node lies and reports `timeout` on an easy job that the
    /// trusted center subsequently proves (`passed`) or refutes (`failed`), condition (3)
    /// becomes false and the lease IS charged as a fault, triggering D33 throttling.
    /// Silent/abandoned leases (`lease_state = 'expired'`) are always charged as faults.
    pub fn member_faults(&self, member_id: &str, since_ms: u64) -> Result<MemberFaults> {
        let since = int(since_ms)?;
        self.read(|conn| {
            let (runs, faults) = conn
                .prepare_cached(
                    "SELECT COUNT(*), COALESCE(SUM(
                        l.fault
                        AND l.reported_failure_class IS NOT 'resource_limit'
                        AND NOT (
                            l.lease_state = 'faulted'
                            AND l.reported_failure_class = 'timeout'
                            AND j.canary_kind IS NULL
                            AND l.released_at_ms IS NOT NULL
                            AND (l.released_at_ms - l.started_at_ms) >= (j.timeout_secs * 900)
                            AND (
                                j.state NOT IN ('completed', 'exhausted')
                                OR (j.outcome = 'infra_fault' AND j.failure_class = 'timeout')
                            )
                        )), 0)
                     FROM job_leases l JOIN jobs j USING (job_id)
                     WHERE l.member_id = ?1 COLLATE NOCASE AND l.started_at_ms >= ?2
                       AND l.ip_prefix_16 <> 'center'
                       AND j.capability <> 'lean4:l1-draft'",
                )?
                .query_row(params![member_id, since], |r| Ok((r.get(0)?, r.get(1)?)))?;
            let hoarded: i64 = conn
                .prepare_cached(
                    "SELECT COUNT(*) FROM job_leases l JOIN jobs j USING (job_id)
                     WHERE l.hoarded AND l.member_id = ?1 COLLATE NOCASE
                       AND l.released_at_ms >= ?2 AND j.capability <> 'lean4:l1-draft'",
                )?
                .query_row(params![member_id, since], |r| r.get(0))?;
            Ok(MemberFaults {
                runs: small(runs).saturating_add(small(hoarded)),
                faults: small(faults).saturating_add(small(hoarded)),
            })
        })
    }

    /// Fast D33 claim pre-check aligned with `idx_leases_member_faults` (migration v4):
    /// computes both countable faults and in-flight unconfirmed formal timeouts in a single
    /// partial-index query (zero full scan, zero `TEMP B-TREE`), skipping the 1-hour `runs`
    /// scan whenever `total_faults < min_faults`.
    ///
    /// **R1 Byzantine pending-timeout blackhole defense**:
    /// Returning `unconfirmed_timeouts` lets the edge claim gate pause an untrusted member
    /// once it accumulates `MAX_UNCONFIRMED_TIMEOUTS` (3) unconfirmed formal timeouts during
    /// a center backlog, bounding blackhole blast radius even if a malicious node sleeps the
    /// full wall-clock `timeout_secs` to bypass the 90% elapsed-time check.
    pub fn member_fault_status(
        &self,
        member_id: &str,
        since_ms: u64,
        min_faults: u32,
    ) -> Result<MemberFaultStatus> {
        let since = int(since_ms)?;
        self.read(|conn| {
            let (faults, unconfirmed): (i64, i64) = conn
                .prepare_cached(
                    "SELECT
                        COALESCE(SUM(NOT (
                            l.lease_state = 'faulted'
                            AND l.reported_failure_class = 'timeout'
                            AND j.canary_kind IS NULL
                            AND l.released_at_ms IS NOT NULL
                            AND (l.released_at_ms - l.started_at_ms) >= (j.timeout_secs * 900)
                            AND (
                                j.state NOT IN ('completed', 'exhausted')
                                OR (j.outcome = 'infra_fault' AND j.failure_class = 'timeout')
                            )
                        )), 0),
                        COALESCE(SUM(
                            l.lease_state = 'faulted'
                            AND l.reported_failure_class = 'timeout'
                            AND j.canary_kind IS NULL
                            AND l.released_at_ms IS NOT NULL
                            AND (l.released_at_ms - l.started_at_ms) >= (j.timeout_secs * 900)
                            AND j.state NOT IN ('completed', 'exhausted')
                        ), 0)
                     FROM job_leases l JOIN jobs j USING (job_id)
                     WHERE l.fault = 1
                       AND l.member_id = ?1 COLLATE NOCASE
                       AND l.started_at_ms >= ?2
                       AND l.reported_failure_class IS NOT 'resource_limit'
                       AND l.ip_prefix_16 <> 'center'
                       AND j.capability <> 'lean4:l1-draft'",
                )?
                .query_row(params![member_id, since], |r| Ok((r.get(0)?, r.get(1)?)))?;
            let hoarded: i64 = conn
                .prepare_cached(
                    "SELECT COUNT(*) FROM job_leases l JOIN jobs j USING (job_id)
                     WHERE l.hoarded AND l.member_id = ?1 COLLATE NOCASE
                       AND l.released_at_ms >= ?2 AND j.capability <> 'lean4:l1-draft'",
                )?
                .query_row(params![member_id, since], |r| r.get(0))?;
            let total_faults = small(faults).saturating_add(small(hoarded));
            let unconfirmed_timeouts = small(unconfirmed);
            if total_faults < min_faults {
                return Ok(MemberFaultStatus {
                    faults: None,
                    unconfirmed_timeouts,
                });
            }
            let runs: i64 = conn
                .prepare_cached(
                    "SELECT COUNT(*) FROM job_leases l JOIN jobs j USING (job_id)
                     WHERE l.member_id = ?1 COLLATE NOCASE AND l.started_at_ms >= ?2
                       AND l.ip_prefix_16 <> 'center'
                       AND j.capability <> 'lean4:l1-draft'",
                )?
                .query_row(params![member_id, since], |r| r.get(0))?;
            Ok(MemberFaultStatus {
                faults: Some(MemberFaults {
                    runs: small(runs).saturating_add(small(hoarded)),
                    faults: total_faults,
                }),
                unconfirmed_timeouts,
            })
        })
    }

    /// Backwards-compatible wrapper over [`Store::member_fault_status`].
    pub fn member_faults_if_at_least(
        &self,
        member_id: &str,
        since_ms: u64,
        min_faults: u32,
    ) -> Result<Option<MemberFaults>> {
        Ok(self
            .member_fault_status(member_id, since_ms, min_faults)?
            .faults)
    }

    /// End a job that can never be served, for example because its payload is missing or
    /// damaged. It is not dispatched again. A formal job then needs an `infra_fault`
    /// receipt through `complete`. Also works while a certificate waits for the center.
    /// After an error that may pass, use `postpone` or `postpone_verification` instead.
    pub fn abandon(
        &self,
        lease: &LeaseRef,
        worker_id: &str,
        failure_class: FailureClass,
        detail: &str,
        now_ms: u64,
    ) -> Result<SubmitOutcome> {
        check(is_infra(failure_class), "invalid failure_class")?;
        self.end_unserved(
            lease,
            worker_id,
            Outcome::InfraFault,
            failure_class,
            detail,
            now_ms,
        )
    }

    /// End a job the center refutes itself without running it: `failed/proof_rejected`,
    /// needing no second member. Refused for canaries, whose verdict belongs to the
    /// worker.
    pub fn reject(
        &self,
        lease: &LeaseRef,
        worker_id: &str,
        detail: &str,
        now_ms: u64,
    ) -> Result<SubmitOutcome> {
        self.end_unserved(
            lease,
            worker_id,
            Outcome::Failed,
            FailureClass::ProofRejected,
            detail,
            now_ms,
        )
    }

    fn end_unserved(
        &self,
        lease: &LeaseRef,
        worker_id: &str,
        outcome: Outcome,
        failure_class: FailureClass,
        detail: &str,
        now_ms: u64,
    ) -> Result<SubmitOutcome> {
        check_lease(lease, worker_id)?;
        check_detail(Some(detail))?;
        let now = int(now_ms)?;
        let (lease, worker_id, detail) = (lease.clone(), worker_id.to_owned(), detail.to_owned());
        self.write(Durability::Full, move |conn, ctx| {
            let mut held = Held::fenced(conn, &lease, &worker_id)?;
            if outcome == Outcome::InfraFault && held.lease_state == LeaseState::Submitted {
                Held::with_certificate(conn, &lease, &worker_id)?;
            } else {
                held.running(now)?;
            }
            if held.canary && outcome != Outcome::InfraFault {
                return Err(StoreError::VerdictNotPermitted("job is a canary"));
            }
            if held.lease_state == LeaseState::Claimed {
                // A receipt needs an attempt number of at least one.
                charge_start(conn, ctx, &mut held, NEVER, now)?;
            }
            let reported = Reported {
                outcome: Some(outcome),
                failure_class: Some(failure_class),
                detail: Some(&detail),
            };
            conclude(conn, ctx, &held, &reported, now)
        })
    }
}

fn apply_report(
    conn: &Connection,
    ctx: &mut WriterCtx,
    held: &Held,
    report: &WorkerReport,
    now: i64,
) -> Result<SubmitOutcome> {
    match report {
        WorkerReport::Failed {
            detail,
            confirmations,
        } => {
            let reported = Reported {
                outcome: Some(Outcome::Failed),
                failure_class: Some(FailureClass::ProofRejected),
                detail: Some(detail),
            };
            if held.canary && *confirmations > 1 {
                conclude(conn, ctx, held, &reported, now)?;
                return Ok(SubmitOutcome::AwaitingConfirmation);
            }
            let others: i64 = conn
                .prepare_cached(
                    "SELECT COUNT(DISTINCT member_id COLLATE NOCASE) FROM job_leases
                     WHERE job_id = ?1 AND reported_outcome = 'failed'
                       AND member_id <> ?2 COLLATE NOCASE",
                )?
                .query_row(params![held.job_id, held.member_id], |r| r.get(0))?;
            let confirmed = held.is_draft()
                || small(others) + 1 >= *confirmations
                || held.trusted && held.center_only;
            if confirmed && !held.failure_needs_center(conn)? {
                return conclude(conn, ctx, held, &reported, now);
            }
            if confirmed {
                // Fast-lane 3.9 s center confirmation for already-agreed rejections.
                conn.prepare_cached(
                    "UPDATE jobs SET center_only = 1, priority = MAX(priority, ?2)
                     WHERE job_id = ?1",
                )?
                .execute(params![held.job_id, PRIORITY_FAST])?;
            }
            release_lease(
                conn,
                held,
                LeaseState::Submitted,
                Bar::Nobody,
                &reported,
                now,
            )?;
            requeue(conn, held, Charge::GiveBack, RequeueOrder::Preserve, now)?;
            Ok(SubmitOutcome::AwaitingConfirmation)
        }
        WorkerReport::OomExceededTier {
            detail,
            next,
            exclude_member,
            state,
        } => {
            let reported = Reported {
                outcome: Some(Outcome::InfraFault),
                failure_class: Some(FailureClass::ResourceLimit),
                detail: Some(detail),
            };
            let ResourceDecision::Retry {
                min_tier,
                min_offer_mb,
                preferred_tier,
                trusted_only,
            } = *next
            else {
                return conclude(conn, ctx, held, &reported, now);
            };
            let escalated = preferred_tier > held.preferred_tier;
            let may_become = |new: MemoryTier, old| {
                let highest = held.worker_tier.next();
                new == old
                    || new > old && held.escalation_allowed && highest.is_some_and(|t| new <= t)
            };
            check(
                may_become(min_tier, held.min_tier)
                    && may_become(preferred_tier, held.preferred_tier)
                    && min_tier <= preferred_tier
                    && (trusted_only || !held.trusted_only)
                    && held.confirms_memory_change(conn, min_tier, min_offer_mb)?,
                "escalation not permitted",
            )?;
            // Always honor a real increase in tier or required sandbox memory.
            if (held.is_draft() && held.is_final(now))
                || (!escalated
                    && min_tier <= held.worker_tier
                    && min_offer_mb <= held.memory_cap_mb
                    && held.final_resource_limit(conn)?)
            {
                return conclude(conn, ctx, held, &reported, now);
            }
            let outcome = SubmitOutcome::Escalated {
                tier: preferred_tier,
            };
            if held.canary {
                // Its only worker is too small or excluded now.
                conclude(conn, ctx, held, &reported, now)?;
                return Ok(outcome);
            }
            // Too small from now on, or it has to wait for its next try.
            let bar = if min_tier > held.worker_tier {
                Bar::Nobody
            } else {
                Bar::Worker(after(uint(now), ctx.retry_backoff_ms)?)
            };
            release_lease(conn, held, LeaseState::OomEscalated, bar, &reported, now)?;
            conn.prepare_cached("UPDATE job_leases SET member_excluded = ?2 WHERE lease_id = ?1")?
                .execute(params![held.lease.lease_id, exclude_member])?;
            conn.prepare_cached(
                "UPDATE jobs SET trusted_only = ?2, escalation_state = ?3, min_memory_tier = ?4,
                        preferred_tier = ?5, infra_oom_escalations = infra_oom_escalations + ?6,
                        est_peak_ram_mb = MAX(est_peak_ram_mb, ?7)
                 WHERE job_id = ?1",
            )?
            .execute(params![
                held.job_id,
                trusted_only,
                state,
                min_tier.as_u8(),
                preferred_tier.as_u8(),
                escalated,
                min_offer_mb
            ])?;
            requeue(conn, held, Charge::GiveBack, RequeueOrder::Preserve, now)?;
            Ok(outcome)
        }
        WorkerReport::InfraFault {
            failure_class,
            detail,
        } => {
            let reported = Reported {
                outcome: Some(Outcome::InfraFault),
                failure_class: Some(*failure_class),
                detail: detail.as_deref(),
            };
            let charge = held.blame_with_class(conn, Some(*failure_class))?;
            let mut escalate_to_trusted = false;
            let timeout_final = if *failure_class == FailureClass::Timeout && !held.canary {
                if held.trusted {
                    let limit = ctx.max_trusted_timeout_attempts.min(held.max_attempts);
                    prior_trusted_timeouts(conn, held.job_id)?.saturating_add(1) >= limit
                } else {
                    let distinct =
                        prior_untrusted_timeout_members(conn, held.job_id, &held.member_id)?
                            .saturating_add(1);
                    if held.is_formal() {
                        let limit = ctx.max_untrusted_timeout_attempts.min(held.max_attempts);
                        if distinct >= limit {
                            // Decision D33: untrusted workers never finalize a formal job;
                            // route directly to a trusted center confirmation run instead.
                            escalate_to_trusted = true;
                        }
                        false
                    } else {
                        // A single untrusted member must never unilaterally kill a draft job.
                        let limit = ctx
                            .max_untrusted_timeout_attempts
                            .max(2)
                            .min(held.max_attempts);
                        distinct >= limit
                    }
                }
            } else {
                false
            };
            if held.is_final(now)
                || timeout_final
                || (*failure_class == FailureClass::ResourceLimit
                    && held.final_resource_limit(conn)?)
            {
                return conclude(conn, ctx, held, &reported, now);
            }
            if escalate_to_trusted {
                // Priority-inherited adjudication (PRIORITY_TRUSTED_CONFIRM = 30): prevents
                // trusted center workers from starving unconfirmed timeout adjudications behind
                // fresh priority=20 jobs while an honest untrusted member's R1 quota is held.
                conn.prepare_cached(
                    "UPDATE jobs SET trusted_only = 1, priority = MAX(priority, ?2)
                     WHERE job_id = ?1",
                )?
                .execute(params![held.job_id, PRIORITY_TRUSTED_CONFIRM])?;
            }
            release_lease(
                conn,
                held,
                LeaseState::Faulted,
                Bar::after_fault(held, ctx, now)?,
                &reported,
                now,
            )?;
            let order = if *failure_class == FailureClass::Timeout {
                if escalate_to_trusted {
                    RequeueOrder::BackOfBand
                } else {
                    RequeueOrder::DemoteTimeoutRetry
                }
            } else {
                RequeueOrder::Preserve
            };
            let remaining_attempts = requeue(conn, held, charge, order, now)?;
            Ok(SubmitOutcome::Requeued { remaining_attempts })
        }
        WorkerReport::DraftPassed { detail } => {
            if !held.is_draft() {
                return Err(StoreError::VerdictNotPermitted("job is not a draft"));
            }
            let reported = Reported {
                outcome: Some(Outcome::Passed),
                failure_class: None,
                detail: detail.as_deref(),
            };
            conclude(conn, ctx, held, &reported, now)
        }
        WorkerReport::KproofUploaded { sha256, size_bytes } => {
            if held.is_draft() {
                return Err(StoreError::VerdictNotPermitted("job is a draft"));
            }
            let reported = Reported {
                outcome: Some(Outcome::Passed),
                ..Reported::default()
            };
            let kproof = Some((sha256.as_str(), int(*size_bytes)?));
            hand_to_center(conn, held, &reported, kproof, now)?;
            Ok(SubmitOutcome::VerifyingCentral)
        }
    }
}

// ----------------------------------------------------------- central verdict

fn check_signed(signed: &SignedReceipt) -> Result<()> {
    check(
        signed.payload.len() <= MAX_RECEIPT_BYTES,
        "receipt too large",
    )?;
    check(is_valid_sha256_hex(&signed.mac), "invalid mac")?;
    check(
        signed.kid.as_deref().is_none_or(is_valid_identifier),
        "invalid kid",
    )
}

fn pending_verifications_sql() -> String {
    format!(
        "SELECT {LEASE_COLUMNS}, j.lane_id, l.reported_outcome,
                l.reported_failure_class, l.reported_detail, l.kproof_sha256,
                j.verification_mode,
                EXISTS (SELECT 1 FROM quorums q WHERE q.lease_id = l.lease_id),
                l.kproof_size_bytes
         FROM job_leases l JOIN jobs j USING (job_id)
         WHERE l.released_at_ms IS NULL AND l.lease_state = 'submitted'
           AND l.reported_outcome IS NOT NULL
           AND j.canary_kind IS NULL AND l.lease_id > ?1
         ORDER BY l.lease_id LIMIT ?2"
    )
}

/// Parse the signed payload and check that it is the receipt for this lease.
pub(crate) fn check_receipt(held: &Held, signed: &SignedReceipt) -> Result<Receipt> {
    let receipt: Receipt = serde_json::from_str(&signed.payload)
        .map_err(|_| StoreError::Invalid("signed payload is not a receipt"))?;
    // A `Value` would lose the key order if some crate enabled `preserve_order`.
    let canonical = serde_json::from_str::<BTreeMap<String, serde_json::Value>>(&signed.payload)
        .and_then(|fields| serde_json::to_string(&fields));
    check(
        canonical.is_ok_and(|text| text == signed.payload),
        "signed payload is not canonical",
    )?;
    check(receipt.validate().is_ok(), "invalid receipt")?;
    check(
        receipt.matches_request(&parse_envelope(&held.envelope)?)
            && receipt.lease_id == held.lease.lease_id
            && receipt.epoch == held.lease.epoch
            && receipt.attempt == held.lease.attempt
            && receipt.attempt == held.attempts,
        "receipt does not match the lease",
    )?;
    Ok(receipt)
}

/// Settle an active central lease after checking the receipt against its job.
fn record_verdict(
    conn: &Connection,
    ctx: &mut WriterCtx,
    held: &Held,
    signed: &SignedReceipt,
    now: i64,
) -> Result<CompletionStatus> {
    let receipt = check_receipt(held, signed)?;
    let result = DraftResult {
        outcome: receipt.outcome,
        failure_class: receipt.failure_class,
        detail: receipt.detail,
        worker_id: held.worker_id.clone(),
    };
    match result.outcome {
        Outcome::NotRun => return Err(StoreError::VerdictNotPermitted("not_run settles nothing")),
        Outcome::Passed if held.capability == DAG_CAPABILITY => {
            return Err(StoreError::VerdictNotPermitted(
                "use complete_dag_passed with a closure certificate",
            ))
        }
        Outcome::Passed if held.reported_outcome != Some(Outcome::Passed) => {
            return Err(StoreError::VerdictNotPermitted(
                "no certificate was submitted",
            ))
        }
        Outcome::Passed | Outcome::Failed if has_quorum(conn, &held.lease.lease_id)? => {
            return Err(StoreError::VerdictNotPermitted("a quorum proves nothing"))
        }
        _ => {}
    }
    conn.prepare_cached("UPDATE job_leases SET released_at_ms = ?2 WHERE lease_id = ?1")?
        .execute(params![held.lease.lease_id, now])?;
    settle(
        conn,
        ctx,
        held,
        InternalJobState::Completed,
        &result,
        Some(signed),
        now,
    )?;
    Ok(CompletionStatus::Completed)
}

impl Store {
    /// Record the final verdict of a job in `verifying_central`, together with its
    /// signed receipt, in one synced transaction. A completed job never changes; the
    /// same receipt again answers `Replayed`, another one `AlreadySettled`.
    ///
    /// `worker_id` is the worker holding the lease. The receipt may name another one,
    /// because specialized lanes report a canonical worker. Once a quorum was opened on
    /// the lease, only `infra_fault` is accepted. Nothing is accepted for `lean4:dag-module`
    /// until the DAG lanes are enabled.
    pub fn complete(
        &self,
        lease: &LeaseRef,
        worker_id: &str,
        verdict: Verdict,
        now_ms: u64,
    ) -> Result<CompletionStatus> {
        self.complete_with_sidecar(lease, worker_id, verdict, now_ms, |_| Ok(()))
    }

    /// Same as `complete`, with a small, synchronous receipt sidecar write
    /// before commit. Never invoke the writer on a stale or settled lease.
    /// The callback may not reenter this store or perform network I/O.
    pub fn complete_with_sidecar(
        &self,
        lease: &LeaseRef,
        worker_id: &str,
        verdict: Verdict,
        now_ms: u64,
        persist: impl FnOnce(&SignedReceipt) -> Result<()> + Send + 'static,
    ) -> Result<CompletionStatus> {
        check_lease(lease, worker_id)?;
        let Verdict::Signed(signed) = verdict;
        check_signed(&signed)?;
        let now = int(now_ms)?;
        let (lease, worker_id) = (lease.clone(), worker_id.to_owned());
        self.write(Durability::Full, move |conn, ctx| {
            let held = Held::fenced(conn, &lease, &worker_id)?;
            if held.capability == DAG_MODULE_CAPABILITY {
                return Err(StoreError::VerdictNotPermitted(
                    "modules of a dag are not signed yet",
                ));
            }
            if held.state == InternalJobState::Completed {
                return replay_completion(conn, &held, &signed);
            }
            held.check_awaiting_verdict()?;
            let status = record_verdict(conn, ctx, &held, &signed, now)?;
            persist(&signed)?;
            Ok(status)
        })
    }

    /// Issue a receipt for a centrally reviewed certificate only while this exact
    /// lease and digest still await review. A late review cannot replace a newer
    /// receipt sidecar. Settled jobs return `AlreadySettled` without calling `issue`.
    ///
    /// `issue` runs inside the writer transaction. Limit it to signing and local
    /// sidecar persistence, and never call back into the store. A failed commit can
    /// leave a sidecar, so a retry must be able to replace it.
    pub fn complete_certificate(
        &self,
        lease: &LeaseRef,
        worker_id: &str,
        kproof_sha256: &str,
        now_ms: u64,
        issue: impl FnOnce() -> Result<SignedReceipt> + Send + 'static,
    ) -> Result<CompletionStatus> {
        check_lease(lease, worker_id)?;
        check(is_valid_sha256_hex(kproof_sha256), "invalid kproof sha256")?;
        let now = int(now_ms)?;
        let (lease, worker_id) = (lease.clone(), worker_id.to_owned());
        let digest = kproof_sha256.to_owned();
        self.write(Durability::Full, move |conn, ctx| {
            let held = Held::fenced(conn, &lease, &worker_id)?;
            if held.state == InternalJobState::Completed {
                return Err(StoreError::AlreadySettled);
            }
            held.check_certificate()?;
            if !held.is_formal()
                || held.capability == DAG_CAPABILITY
                || held.capability == DAG_MODULE_CAPABILITY
                || has_quorum(conn, &lease.lease_id)?
            {
                return Err(StoreError::VerdictNotPermitted("not a central certificate"));
            }
            let matches: bool = conn
                .prepare_cached("SELECT kproof_sha256 IS ?2 FROM job_leases WHERE lease_id = ?1")?
                .query_row(params![lease.lease_id, digest], |r| r.get(0))?;
            if !matches {
                return Err(StoreError::StaleLease("certificate does not match"));
            }
            let signed = issue()?;
            check_signed(&signed)?;
            record_verdict(conn, ctx, &held, &signed, now)
        })
    }

    /// Members must not refute this job on their own, see decision D41. Call before
    /// `submit` of a failure if a machine of the center is there that can run the job.
    /// Once enough members agree, only such a machine (`ClaimFilter::trusted`) can claim
    /// it, and its result decides. Not undone when that machine goes away: the job then
    /// waits until its limit and ends as `infra_fault/environment`.
    pub fn let_center_confirm_failure(&self, lane_id: &str, request_id: &str) -> Result<()> {
        let (lane_id, request_id) = (lane_id.to_owned(), request_id.to_owned());
        self.write(Durability::Normal, move |conn, _| {
            let found = conn
                .prepare_cached(
                    "UPDATE jobs SET center_confirms = 1 WHERE lane_id = ?1 AND request_id = ?2",
                )?
                .execute(params![lane_id, request_id])?;
            if found == 0 {
                return Err(StoreError::UnknownJob);
            }
            Ok(())
        })
    }

    /// The center cannot decide about a certificate, or its kernels disagree, see
    /// decisions D34 and D40. Counts as a fault of the node, so its member has to wait and
    /// pays one attempt at most, but is not barred for good. The job goes on with others.
    /// It ends, and the answer is `NeedsReceipt`, only if that happened to a certificate of
    /// another member as well, or on the last try of a machine of the center.
    pub fn dispute_evidence(
        &self,
        lease: &LeaseRef,
        worker_id: &str,
        detail: &str,
        now_ms: u64,
    ) -> Result<SubmitOutcome> {
        check_lease(lease, worker_id)?;
        check_detail(Some(detail))?;
        let now = int(now_ms)?;
        let (lease, worker_id, detail) = (lease.clone(), worker_id.to_owned(), detail.to_owned());
        self.write(Durability::Full, move |conn, ctx| {
            let held = Held::with_certificate(conn, &lease, &worker_id)?;
            conn.prepare_cached("UPDATE job_leases SET disputed = 1 WHERE lease_id = ?1")?
                .execute([&held.lease.lease_id])?;
            let others: bool = conn
                .prepare_cached(
                    "SELECT EXISTS (SELECT 1 FROM job_leases WHERE job_id = ?1 AND disputed
                        AND member_id <> ?2 COLLATE NOCASE)",
                )?
                .query_row(params![held.job_id, held.member_id], |r| r.get(0))?;
            if others {
                held.blame(conn)?;
                let reported = Reported {
                    outcome: Some(Outcome::InfraFault),
                    failure_class: Some(FailureClass::Environment),
                    detail: Some(&detail),
                };
                return conclude(conn, ctx, &held, &reported, now);
            }
            let report = WorkerReport::InfraFault {
                failure_class: FailureClass::Environment,
                detail: Some(detail),
            };
            apply_report(conn, ctx, &held, &report, now)
        })
    }

    /// The certificate of a job in `verifying_central` proves nothing: it is damaged or
    /// forged. That does not refute the statement, so the job goes back to the queue at
    /// no cost, and this member never gets it again. Not for trouble of the center
    /// itself: then try again later with `begin_verification`.
    pub fn reject_evidence(
        &self,
        lease: &LeaseRef,
        worker_id: &str,
        detail: &str,
        now_ms: u64,
    ) -> Result<()> {
        self.reject_certificate(lease, worker_id, detail, false, now_ms)
    }

    /// Like `reject_evidence`, and from now on only a machine of the center
    /// (`ClaimFilter::trusted`) can claim the job, whose result decides. For the second
    /// member with a worthless certificate, if such a machine is there, see decision D41.
    pub fn reject_evidence_for_center(
        &self,
        lease: &LeaseRef,
        worker_id: &str,
        detail: &str,
        now_ms: u64,
    ) -> Result<()> {
        self.reject_certificate(lease, worker_id, detail, true, now_ms)
    }

    fn reject_certificate(
        &self,
        lease: &LeaseRef,
        worker_id: &str,
        detail: &str,
        for_center: bool,
        now_ms: u64,
    ) -> Result<()> {
        check_lease(lease, worker_id)?;
        check_detail(Some(detail))?;
        let now = int(now_ms)?;
        let (lease, worker_id, detail) = (lease.clone(), worker_id.to_owned(), detail.to_owned());
        self.write(Durability::Full, move |conn, _| {
            let held = Held::awaiting_verdict(conn, &lease, &worker_id)?;
            let reported = Reported {
                outcome: Some(Outcome::InfraFault),
                failure_class: Some(FailureClass::Environment),
                detail: Some(&detail),
            };
            release_lease(
                conn,
                &held,
                LeaseState::Faulted,
                Bar::Member(NEVER),
                &reported,
                now,
            )?;
            // Unified anti-forgery blame: mark `fault = 1` on confirmed invalid/forged
            // certificate rejections so hybrid Byzantine attackers cannot split sabotage
            // across `faults < 5` and `invalid_certificates < 3` buckets. The job itself
            // keeps `Charge::GiveBack` below and loses zero attempts; center infra errors
            // take `postpone_verification` instead of `reject_evidence`.
            let _ = held.blame(conn)?;
            conn.prepare_cached(
                "UPDATE job_leases SET evidence_rejected_at_ms = ?2 WHERE lease_id = ?1",
            )?
            .execute(params![held.lease.lease_id, now])?;
            if for_center {
                conn.prepare_cached("UPDATE jobs SET center_only = 1 WHERE job_id = ?1")?
                    .execute([held.job_id])?;
            }
            requeue(conn, &held, Charge::GiveBack, RequeueOrder::Preserve, now).map(drop)
        })
    }

    /// Call right before each check of a submitted certificate, when the kernel is ready
    /// to take it. Counted before the work, so a certificate that brings the center down
    /// is counted too. After `max_central_attempts` the answer is `GaveUp` and nothing
    /// changes: hand the job to another member with `dispute_evidence`.
    pub fn begin_verification(
        &self,
        lease: &LeaseRef,
        worker_id: &str,
        now_ms: u64,
    ) -> Result<CentralAttempt> {
        check_lease(lease, worker_id)?;
        int(now_ms)?;
        let (lease, worker_id) = (lease.clone(), worker_id.to_owned());
        self.write(Durability::Full, move |conn, ctx| {
            let held = Held::with_certificate(conn, &lease, &worker_id)?;
            if held.central_attempts >= ctx.max_central_attempts {
                return Ok(CentralAttempt::GaveUp);
            }
            let number = held.central_attempts + 1;
            held.set_central_attempts(conn, number)?;
            Ok(CentralAttempt::Begun { number })
        })
    }

    /// The center could not check a certificate for reasons of its own. Takes back the
    /// count of the last `begin_verification`. The certificate stays where it is, for
    /// another try, and the answer is `None`. Past the limit for the whole job, the job
    /// ends as `infra_fault/environment` instead and needs a receipt. Neither is held
    /// against the member.
    pub fn postpone_verification(
        &self,
        lease: &LeaseRef,
        worker_id: &str,
        detail: &str,
        now_ms: u64,
    ) -> Result<Option<SubmitOutcome>> {
        check_lease(lease, worker_id)?;
        check_detail(Some(detail))?;
        let now = int(now_ms)?;
        let (lease, worker_id, detail) = (lease.clone(), worker_id.to_owned(), detail.to_owned());
        self.write(Durability::Full, move |conn, ctx| {
            let held = Held::with_certificate(conn, &lease, &worker_id)?;
            held.set_central_attempts(conn, held.central_attempts.saturating_sub(1))?;
            if held.give_up_at_ms.is_none_or(|at| now < at) {
                return Ok(None);
            }
            let reported = Reported {
                outcome: Some(Outcome::InfraFault),
                failure_class: Some(FailureClass::Environment),
                detail: Some(&detail),
            };
            conclude(conn, ctx, &held, &reported, now).map(Some)
        })
    }

    /// How many certificates of this member the center found worthless since the given
    /// time, that is, calls of `reject_evidence`. For limits and alarms.
    pub fn invalid_certificates(&self, member_id: &str, since_ms: u64) -> Result<u32> {
        let since = int(since_ms)?;
        self.read_single(|conn| {
            let count = conn
                .prepare_cached(
                    "SELECT COUNT(*) FROM job_leases
                     WHERE member_id = ?1 COLLATE NOCASE AND evidence_rejected_at_ms >= ?2",
                )?
                .query_row(params![member_id, since], |r| r.get(0))?;
            Ok(small(count))
        })
    }

    /// How many unverified `.kproof` certificates submitted by this member are currently
    /// waiting for central review. Backed by partial index
    /// `idx_leases_member_pending_certs` (zero table scan, zero `TEMP B-TREE`).
    pub fn pending_certificates(&self, member_id: &str) -> Result<u32> {
        self.read(|conn| {
            let count = conn
                .prepare_cached(
                    "SELECT COUNT(*) FROM job_leases
                     WHERE released_at_ms IS NULL
                       AND lease_state = 'submitted'
                       AND kproof_sha256 IS NOT NULL
                       AND member_id = ?1 COLLATE NOCASE",
                )?
                .query_row([member_id], |r| r.get(0))?;
            Ok(small(count))
        })
    }

    /// Whether this member has at least `min_accepted` centrally-verified, settled formal
    /// `.kproof` certificates accepted since `since_ms` (excluding drafts, canaries,
    /// pending/unverified certs, faults, disputes, and rejected evidence).
    ///
    /// Uses `EXISTS (... ORDER BY l.started_at_ms DESC LIMIT 1 OFFSET min_accepted - 1)`
    /// walking existing index `idx_leases_member_runs (member_id COLLATE NOCASE, started_at_ms)`
    /// backwards: zero new SQL migrations, zero table `SCAN`, zero `TEMP B-TREE`, and
    /// `O(min_accepted)` work (`~5–11 us` on 50k rows even for mega-donors).
    pub fn has_verified_accepted_certificates(
        &self,
        member_id: &str,
        since_ms: u64,
        min_accepted: u32,
    ) -> Result<bool> {
        if min_accepted == 0 {
            return Ok(true);
        }
        let since = int(since_ms)?;
        let offset = i64::from(min_accepted - 1);
        self.read_single(|conn| {
            let ok: bool = conn
                .prepare_cached(
                    "SELECT EXISTS (
                         SELECT 1
                         FROM job_leases l
                         JOIN jobs j USING (job_id)
                         WHERE l.member_id = ?1 COLLATE NOCASE
                           AND l.started_at_ms >= ?2
                           AND l.lease_state = 'submitted'
                           AND l.reported_outcome = 'passed'
                           AND l.kproof_sha256 IS NOT NULL
                           AND l.released_at_ms IS NOT NULL
                           AND l.evidence_rejected_at_ms IS NULL
                           AND l.fault = 0
                           AND l.disputed = 0
                           AND j.state = 'completed'
                           AND j.outcome = 'passed'
                           AND j.winner_lease_id = l.lease_id
                           AND j.canary_kind IS NULL
                           AND j.capability <> 'lean4:l1-draft'
                         ORDER BY l.started_at_ms DESC
                         LIMIT 1 OFFSET ?3
                     )",
                )?
                .query_row(params![member_id, since, offset], |r| r.get(0))?;
            Ok(ok)
        })
    }

    /// Real jobs in `verifying_central` by ascending lease ID, after the one given. Go
    /// through all pages, or certificates still being checked hide verdicts that only
    /// lack a signature. These jobs wait as long as it takes; nothing needs extending.
    /// Whether any unsettled non-canary submitted lease still references `sha256`.
    pub fn certificate_is_needed(&self, sha256: &str) -> Result<bool> {
        check(is_valid_sha256_hex(sha256), "invalid kproof digest")?;
        let sha256 = sha256.to_owned();
        self.read_single(move |conn| {
            let needed: bool = conn
                .prepare_cached(
                    "SELECT EXISTS (
                         SELECT 1 FROM job_leases l JOIN jobs j USING (job_id)
                         WHERE l.released_at_ms IS NULL AND l.lease_state = 'submitted'
                           AND l.reported_outcome IS NOT NULL
                           AND j.canary_kind IS NULL AND l.kproof_sha256 = ?1
                     )",
                )?
                .query_row([&sha256], |r| r.get(0))?;
            Ok(needed)
        })
    }

    pub fn pending_verifications(
        &self,
        after: Option<&str>,
        limit: u32,
    ) -> Result<Vec<PendingVerification>> {
        self.read(|conn| {
            let mut stmt = conn.prepare_cached(&pending_verifications_sql())?;
            let mut rows = stmt.query(params![after.unwrap_or(""), limit])?;
            let mut out = Vec::new();
            while let Some(r) = rows.next()? {
                out.push(PendingVerification {
                    lease: lease_from_row(r)?,
                    lane_id: r.get(7)?,
                    reported_outcome: parse_enum(r.get(8)?)?,
                    reported_failure_class: optional_enum(r.get(9)?)?,
                    reported_detail: r.get(10)?,
                    kproof_sha256: r.get(11)?,
                    kproof_size_bytes: r.get::<_, Option<i64>>(14)?.map(uint),
                    mode: parse_enum(r.get(12)?)?,
                    has_quorum: r.get(13)?,
                });
            }
            Ok(out)
        })
    }

    /// Return expired leases to the queue and end waiting jobs whose run budget is used
    /// up, at most `limit` of each per call. Each job appears in just one list.
    /// Jobs that never started wait for as long as it takes, see decision D29.
    /// An expired claim costs no attempt. A started execution follows the member
    /// fault rules in D33. Submitted results stay with the center.
    pub fn reap_expired(&self, now_ms: u64, limit: u32) -> Result<ReapSummary> {
        let now = int(now_ms)?;
        let overdue = move |conn: &Connection| overdue(conn, now, limit);
        let find = move |conn: &Connection| -> Result<Vec<String>> {
            let mut stmt = conn.prepare_cached(
                "SELECT lease_id FROM job_leases
                 WHERE released_at_ms IS NULL AND expires_at_ms <= ?1
                   AND lease_state IN ('claimed', 'started')
                 ORDER BY expires_at_ms LIMIT ?2",
            )?;
            let ids = stmt.query_map(params![now, limit], |r| r.get(0))?;
            Ok(ids.collect::<rusqlite::Result<_>>()?)
        };
        if self.read(|conn| Ok(find(conn)?.is_empty() && overdue(conn)?.is_empty()))? {
            return Ok(ReapSummary::default());
        }
        self.write_with_lease_budget(Durability::Full, limit, move |conn, ctx| {
            let mut summary = ReapSummary::default();
            for lease_id in find(conn)? {
                let Some(held) = Held::load(conn, &lease_id)? else {
                    continue;
                };
                let (key, canary) = (held.key(), held.canary);
                let list = match expire(conn, ctx, held, now)? {
                    Expired::Requeued => &mut summary.requeued,
                    Expired::Exhausted => &mut summary.exhausted,
                };
                if !canary {
                    list.push(key);
                }
            }
            for end in overdue(conn)? {
                // The verdict needs a lease to sign for.
                let held =
                    center_lease(conn, ctx, end.job_id, &end.worker_id, &end.member_id, now)?;
                time_out(conn, ctx, &held, end.class, "deadline_exceeded", now)?;
                if !held.canary {
                    summary.timed_out.push(held.key());
                }
            }
            // A lease may expire after its job has already run out of time.
            // Only advertise work that the next worker can actually claim.
            if !summary.requeued.is_empty() && !summary.timed_out.is_empty() {
                let ended: HashSet<_> = summary.timed_out.iter().collect();
                summary.requeued.retain(|key| !ended.contains(key));
            }
            Ok(summary)
        })
    }
}

/// Checks via existing partial index `idx_leases_hoarded` (`member_id COLLATE NOCASE,
/// released_at_ms WHERE hoarded`, ~4-6 us, 0 SCAN) whether `member_id` already triggered a hoarded
/// unstarted expiry within the active 1-hour window.
fn has_recent_hoarded_lease(conn: &Connection, member_id: &str, since_ms: i64) -> Result<bool> {
    Ok(conn
        .prepare_cached(
            "SELECT EXISTS (
                 SELECT 1 FROM job_leases
                 WHERE hoarded
                   AND member_id = ?1 COLLATE NOCASE
                   AND released_at_ms >= ?2
             )",
        )?
        .query_row(params![member_id, since_ms], |r| r.get(0))?)
}

enum Expired {
    Requeued,
    Exhausted,
}

/// The worker of an unsubmitted lease did not come back in time.
fn expire(conn: &Connection, ctx: &mut WriterCtx, held: Held, now: i64) -> Result<Expired> {
    if ctx.uptime && !held.canary {
        crate::uptime::record(
            conn,
            &held.worker_id,
            held.expires_at_ms,
            crate::uptime::Observation::Fault(FailureClass::Timeout),
        )?;
    }
    let started = held.lease_state == LeaseState::Started;
    let detail = if started {
        "lease_expired"
    } else {
        "lease_expired_before_start"
    };
    if !started {
        conn.prepare_cached(
            "UPDATE workers SET unstarted_leases = unstarted_leases + 1 WHERE worker_id = ?1",
        )?
        .execute([&held.worker_id])?;
    }
    let charge = if started {
        held.blame(conn)?
    } else {
        Charge::Keep
    };
    let reported = Reported {
        outcome: Some(Outcome::InfraFault),
        failure_class: Some(FailureClass::Timeout),
        detail: Some(detail),
    };
    // Wave 12 RT-2: detect cross-`job_id` gray-hat `/claim`-without-`/start` hoarding
    // without any unindexed table scan or new DDL migration:
    //  1) O(1) 1-hour sliding window in `WriterCtx::record_unstarted_expiry` trips at >= 3;
    //  2) Restart-persistent partial-index probe (`idx_leases_hoarded`, ~4-6 us, 0 SCAN)
    //     ensures a coordinator restart cannot wipe an active hoarder's 1h probation.
    let cross_job_hoarded = if !started && !held.trusted {
        ctx.record_unstarted_expiry(&held.member_id, now)
            || has_recent_hoarded_lease(
                conn,
                &held.member_id,
                now.saturating_sub(crate::db::UNSTARTED_HOARD_WINDOW_MS),
            )?
    } else {
        false
    };
    let bar = if started || held.mark_hoarded(conn, cross_job_hoarded)? {
        Bar::after_fault(&held, ctx, now)?
    } else {
        Bar::Worker(after(uint(now), ctx.retry_backoff_ms)?)
    };
    release_lease(conn, &held, LeaseState::Expired, bar, &reported, now)?;
    if started && held.attempts >= held.max_attempts && held.is_final(now) {
        let verdict = DraftResult {
            outcome: Outcome::InfraFault,
            failure_class: Some(FailureClass::Timeout),
            detail: Some(detail.into()),
            worker_id: held.worker_id.clone(),
        };
        settle(
            conn,
            ctx,
            &held,
            InternalJobState::Exhausted,
            &verdict,
            None,
            now,
        )?;
        return Ok(Expired::Exhausted);
    }
    let order = if started {
        RequeueOrder::BackOfBand
    } else {
        RequeueOrder::Preserve
    };
    requeue(conn, &held, charge, order, now)?;
    Ok(Expired::Requeued)
}

struct Overdue {
    job_id: i64,
    /// Of the last lease.
    worker_id: String,
    member_id: String,
    class: FailureClass,
}

/// Waiting jobs that ran before and are to end now:
/// - all of them at the limit for the whole job, for want of a usable environment;
/// - with the run budget used up, drafts, and formal jobs for which two members lacked
///   memory at the tier now required while no machine of the center is there to decide.
fn overdue(conn: &Connection, now: i64, limit: u32) -> Result<Vec<Overdue>> {
    const LAST_LEASE: &str = "SELECT j.job_id, l.worker_id, l.member_id, j.capability
        FROM jobs j JOIN job_leases l ON l.job_id = j.job_id AND l.epoch = j.last_epoch
        WHERE j.state = 'queued' AND NOT j.isolated";
    let mut found = Vec::new();
    let mut collect = |rest: &str, class: fn(String) -> FailureClass| -> Result<()> {
        // Both deadline queries share one limit and one lease-number reservation.
        let remaining = limit.saturating_sub(found.len() as u32);
        if remaining == 0 {
            return Ok(());
        }
        let mut stmt = conn.prepare_cached(&format!("{LAST_LEASE} {rest} LIMIT ?2"))?;
        let mut rows = stmt.query(params![now, remaining])?;
        while let Some(r) = rows.next()? {
            found.push(Overdue {
                job_id: r.get(0)?,
                worker_id: r.get(1)?,
                member_id: r.get(2)?,
                class: class(r.get(3)?),
            });
        }
        Ok(())
    };
    collect("AND j.give_up_at_ms <= ?1 ORDER BY j.give_up_at_ms", |_| {
        FailureClass::Environment
    })?;
    collect(
        "AND j.deadline_ms <= ?1 AND j.give_up_at_ms > ?1
         AND (j.capability = 'lean4:l1-draft' OR NOT j.trusted_only AND NOT j.center_only AND 2 <= (
            SELECT COUNT(DISTINCT o.member_id COLLATE NOCASE) FROM job_leases o
            WHERE o.job_id = j.job_id AND o.member_excluded
              AND o.worker_tier >= j.preferred_tier))
         ORDER BY j.deadline_ms",
        |capability| {
            if capability == DRAFT_CAPABILITY {
                FailureClass::Timeout
            } else {
                FailureClass::ResourceLimit
            }
        },
    )?;
    Ok(found)
}

/// End a job whose time is used up. The lease becomes, or stays, the one the
/// receipt is signed for. It waits for the signature without a time limit.
fn time_out(
    conn: &Connection,
    ctx: &mut WriterCtx,
    held: &Held,
    class: FailureClass,
    detail: &str,
    now: i64,
) -> Result<()> {
    let reported = Reported {
        outcome: Some(Outcome::InfraFault),
        failure_class: Some(class),
        detail: Some(detail),
    };
    conclude(conn, ctx, held, &reported, now).map(drop)
}

/// Give the center a lease of its own on a queued job, to sign a verdict no worker
/// reported. It runs nothing, so it uses an attempt only if there was none yet.
pub(crate) fn center_lease(
    conn: &Connection,
    ctx: &mut WriterCtx,
    job_id: i64,
    worker_id: &str,
    member_id: &str,
    now: i64,
) -> Result<Held> {
    let lease_id = format_lease_id(ctx.take_lease_seq()?);
    conn.prepare_cached(
        "UPDATE jobs SET state = 'verifying_central', last_epoch = last_epoch + 1,
                authoritative_attempts = MAX(authoritative_attempts, 1), updated_at_ms = ?2,
                first_started_at_ms = COALESCE(first_started_at_ms, ?2)
         WHERE job_id = ?1 AND state = 'queued'",
    )?
    .execute(params![job_id, now])?;
    conn.prepare_cached(
        "INSERT INTO job_leases (lease_id, job_id, worker_id, member_id, ip_prefix_16, worker_tier,
            memory_cap_mb, epoch, attempt_no, lease_state, acquired_at_ms, started_at_ms,
            expires_at_ms)
         SELECT ?2, job_id, ?3, ?4, 'center', min_memory_tier,
                MAX(est_peak_ram_mb, 1), last_epoch,
                authoritative_attempts, 'submitted', ?5, ?5, ?6
         FROM jobs WHERE job_id = ?1 AND state = 'verifying_central'",
    )?
    .execute(params![job_id, lease_id, worker_id, member_id, now, NEVER])?;
    Held::load(conn, &lease_id)?.ok_or(StoreError::UnknownJob)
}

/// Put a job the center holds back into the queue, at no cost.
pub(crate) fn take_back(conn: &Connection, job_id: i64, now: i64) -> Result<()> {
    let lease_id: Option<String> = conn
        .prepare_cached(
            "SELECT lease_id FROM job_leases WHERE job_id = ?1 AND released_at_ms IS NULL",
        )?
        .query_row([job_id], |r| r.get(0))
        .optional()?;
    let Some(lease_id) = lease_id else {
        return Ok(());
    };
    let held = Held::load(conn, &lease_id)?.ok_or(StoreError::UnknownJob)?;
    let none = Reported::default();
    release_lease(
        conn,
        &held,
        LeaseState::Revoked,
        Bar::Worker(NEVER),
        &none,
        now,
    )?;
    requeue(conn, &held, Charge::GiveBack, RequeueOrder::Preserve, now).map(drop)
}

/// Take all running leases away from a worker. The jobs lose no attempt, so a
/// quarantine can never exhaust them.
pub(crate) fn revoke_worker_leases(conn: &Connection, worker_id: &str, now: i64) -> Result<u32> {
    let ids: Vec<String> = conn
        .prepare_cached(
            "SELECT lease_id FROM job_leases WHERE worker_id = ?1 AND released_at_ms IS NULL",
        )?
        .query_map([worker_id], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    let mut revoked = 0;
    for lease_id in ids {
        let Some(held) = Held::load(conn, &lease_id)? else {
            continue;
        };
        release_lease(
            conn,
            &held,
            LeaseState::Revoked,
            Bar::Worker(NEVER),
            &Reported::default(),
            now,
        )?;
        if held.canary {
            end_canary(conn, held.job_id, now)?;
        } else {
            requeue(conn, &held, Charge::GiveBack, RequeueOrder::Preserve, now)?;
        }
        revoked += 1;
    }
    Ok(revoked)
}

pub(crate) fn replay_completion(
    conn: &Connection,
    held: &Held,
    signed: &SignedReceipt,
) -> Result<CompletionStatus> {
    let (lease_id, payload): (Option<String>, Option<String>) = conn
        .prepare_cached("SELECT winner_lease_id, signed_payload FROM jobs WHERE job_id = ?1")?
        .query_row([held.job_id], |r| Ok((r.get(0)?, r.get(1)?)))?;
    // The MAC may differ after a key rotation; the recorded one stays.
    if lease_id.as_deref() == Some(&held.lease.lease_id)
        && payload.as_deref() == Some(&signed.payload)
    {
        Ok(CompletionStatus::Replayed)
    } else {
        Err(StoreError::AlreadySettled)
    }
}

// ---------------------------------------------------------------- retention

/// Max digests verified and unlinked per exclusive payload-stripe hold. Bounds per-stripe
/// critical section time even during a large startup `sweep_payloads()`.
const PAYLOAD_REMOVE_CHUNK: usize = 16;
/// Max digests pre-filtered per lock-free reader snapshot so a large startup sweep never
/// trips the 2 s reader snapshot timeout or pins WAL reclamation.
const PAYLOAD_PREFILTER_CHUNK: usize = 1_024;
const PAYLOAD_REFERENCED_SQL: &str = "SELECT EXISTS (SELECT 1 FROM jobs
                                WHERE SUBSTR(payload_sha256, 1, 16) = SUBSTR(?1, 1, 16)
                                  AND payload_sha256 = ?1)
                     OR EXISTS (SELECT 1 FROM dag_sources WHERE source_sha256 = ?1)";

impl Store {
    /// Delete jobs settled before `before_ms`, oldest first, at most `limit`, with
    /// their leases, receipts and unshared payloads. Nothing is ever deleted unless
    /// this is called: the host treats an unknown request as a permanent failure.
    pub fn prune_settled(&self, before_ms: u64, limit: u32) -> Result<Vec<(String, String)>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let before = int(before_ms)?;
        // Idle fast-path: probe `idx_jobs_settled` on a reader connection before
        // enqueueing a writer transaction or touching any payload lock stripe.
        let has_due: bool = self.read_single(|conn| {
            Ok(conn
                .prepare_cached(
                    "SELECT EXISTS (
                         SELECT 1 FROM jobs
                         WHERE state IN ('completed', 'exhausted') AND updated_at_ms < ?1
                     )",
                )?
                .query_row([before], |r| r.get(0))?)
        })?;
        if !has_due {
            return Ok(Vec::new());
        }
        let (pruned, files) = self.write(Durability::Normal, move |conn, _| {
            let rows: Vec<(i64, String, String, String)> = conn
                .prepare_cached(
                    "SELECT job_id, lane_id, request_id, payload_sha256 FROM jobs
                     WHERE state IN ('completed', 'exhausted') AND updated_at_ms < ?1
                     ORDER BY updated_at_ms LIMIT ?2",
                )?
                .query_map(params![before, limit], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                })?
                .collect::<rusqlite::Result<_>>()?;
            if rows.is_empty() {
                return Ok((rows, Vec::new()));
            }
            // Most deployments have zero DAG rows; checking once avoids `limit` wasted
            // `dag_sources` lookups inside the single writer thread.
            let has_dags: bool = conn
                .prepare_cached("SELECT EXISTS (SELECT 1 FROM dag_sources)")?
                .query_row([], |r| r.get(0))?;
            let mut files = Vec::with_capacity(rows.len());
            for row in &rows {
                files.push(row.3.clone());
                if has_dags {
                    files.extend(texts(
                        conn,
                        "SELECT source_sha256 FROM dag_sources WHERE job_id = ?1",
                        [row.0],
                    )?);
                }
                conn.prepare_cached("DELETE FROM jobs WHERE job_id = ?1")?
                    .execute([row.0])?;
            }
            Ok((rows, files))
        })?;
        if !files.is_empty() {
            self.remove_unused_payloads(files)?;
        }
        Ok(pruned.into_iter().map(|row| (row.1, row.2)).collect())
    }

    /// Ask SQLite to refresh query-planner statistics for tables whose shape changed
    /// significantly (for example, after a retention prune drain cycle). Fast (~1-6 ms)
    /// and safe to run online under `Durability::Normal`.
    pub fn optimize(&self) -> Result<()> {
        self.write(Durability::Normal, |conn, _| {
            conn.execute_batch("PRAGMA optimize")?;
            Ok(())
        })
    }

    /// Remove payload and DAG source files no job refers to, left behind by a crash between writing
    /// the file and committing the job. Returns how many were removed.
    pub fn sweep_payloads(&self) -> Result<usize> {
        self.remove_unused_payloads(self.inner.payloads.list()?)
    }

    fn remove_unused_payloads(&self, mut digests: Vec<String>) -> Result<usize> {
        if digests.is_empty() {
            return Ok(0);
        }
        digests.sort_unstable();
        digests.dedup();

        // Pre-filter still-referenced digests lock-free in bounded reader snapshots so
        // shared payloads never contend on exclusive payload stripes.
        let mut by_stripe: [Vec<String>; crate::payload::STRIPE_COUNT] =
            std::array::from_fn(|_| Vec::new());
        for batch in digests.chunks(PAYLOAD_PREFILTER_CHUNK) {
            let unreferenced = self.read(|conn| {
                let mut stmt = conn.prepare_cached(PAYLOAD_REFERENCED_SQL)?;
                let mut keep = Vec::new();
                for (idx, sha256) in batch.iter().enumerate() {
                    if !stmt.query_row([sha256], |r| r.get::<_, bool>(0))? {
                        keep.push(idx);
                    }
                }
                Ok(keep)
            })?;
            for idx in unreferenced {
                let sha256 = &batch[idx];
                by_stripe[crate::payload::PayloadStore::stripe_index(sha256)].push(sha256.clone());
            }
        }

        // Re-verify and unlink one stripe at a time in micro-chunks of `PAYLOAD_REMOVE_CHUNK`,
        // dropping the SQLite reader snapshot before filesystem `unlink` so file deletion
        // never pins WAL reclamation while the exclusive stripe lock still prevents races
        // with concurrent `enqueue_prepared` / `enqueue_rejected` / `insert_canary`.
        let mut removed = 0;
        for (stripe, stripe_digests) in by_stripe.into_iter().enumerate() {
            for chunk in stripe_digests.chunks(PAYLOAD_REMOVE_CHUNK) {
                let _held = self.inner.payloads.hold_exclusive_stripe(stripe);
                let dead_indices = self.read(|conn| {
                    let mut stmt = conn.prepare_cached(PAYLOAD_REFERENCED_SQL)?;
                    let mut dead = Vec::new();
                    for (idx, sha256) in chunk.iter().enumerate() {
                        if !stmt.query_row([sha256], |r| r.get::<_, bool>(0))? {
                            dead.push(idx);
                        }
                    }
                    Ok(dead)
                })?;
                for idx in dead_indices {
                    self.inner.payloads.remove(&chunk[idx])?;
                    removed += 1;
                }
            }
        }
        Ok(removed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plan(conn: &Connection, sql: &str) -> String {
        let mut stmt = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
        let mut rows = stmt.raw_query();
        let mut out = String::new();
        while let Some(row) = rows.next().unwrap() {
            out += &row.get::<_, String>(3).unwrap();
            out.push('\n');
        }
        out
    }

    fn migrated_memory() -> Connection {
        let mut conn = Connection::open_in_memory().unwrap();
        crate::db::migrate(&mut conn).unwrap();
        conn
    }

    #[test]
    fn dispatch_reads_one_ordered_index_range() {
        let conn = migrated_memory();
        let any = plan(&conn, &candidate_sql(false));
        let range = "idx_jobs_dispatch (lane_id=? AND capability=? AND min_memory_tier=?)";
        assert!(any.contains(range), "{any}");
        assert!(
            any.contains("SEARCH h USING INDEX idx_jobs_claim_resource_history"),
            "{any}"
        );
        assert!(!any.contains("SCAN j\n"), "{any}");
        assert!(!any.contains("SCAN jobs"), "{any}");
        assert!(!any.contains("TEMP B-TREE"), "{any}");
        let named = plan(&conn, &candidate_sql(true));
        assert!(named.contains("(lane_id=? AND request_id=?)"), "{named}");
    }

    #[test]
    fn waiting_jobs_are_read_in_index_order() {
        let conn = migrated_memory();
        for (range, seek) in [
            (
                WAITING_SAME_TIME,
                "priority=? AND queue_at_ms=? AND rowid>?",
            ),
            (WAITING_LATER, "priority=? AND queue_at_ms>?"),
            (WAITING_LOWER, "priority<?"),
        ] {
            let query = plan(&conn, &waiting_sql(range));
            assert!(
                query.contains(&format!("idx_jobs_waiting (lane_id=? AND {seek})")),
                "{query}"
            );
            assert!(!query.contains("TEMP B-TREE"), "{query}");
        }
        let history = plan(&conn, WAITING_HISTORY);
        assert_eq!(history.matches("SEARCH job_leases").count(), 1, "{history}");
        assert!(!history.contains("SCAN job_leases"), "{history}");
        assert!(!history.contains("TEMP B-TREE"), "{history}");
    }

    #[test]
    fn d33_fault_shortcircuit_and_repeat_timeout_use_indexes() {
        let conn = migrated_memory();
        let fault_plan = plan(
            &conn,
            "SELECT
                COALESCE(SUM(NOT (
                    l.lease_state = 'faulted'
                    AND l.reported_failure_class = 'timeout'
                    AND j.canary_kind IS NULL
                    AND l.released_at_ms IS NOT NULL
                    AND (l.released_at_ms - l.started_at_ms) >= (j.timeout_secs * 900)
                    AND (
                        j.state NOT IN ('completed', 'exhausted')
                        OR (j.outcome = 'infra_fault' AND j.failure_class = 'timeout')
                    )
                )), 0),
                COALESCE(SUM(
                    l.lease_state = 'faulted'
                    AND l.reported_failure_class = 'timeout'
                    AND j.canary_kind IS NULL
                    AND l.released_at_ms IS NOT NULL
                    AND (l.released_at_ms - l.started_at_ms) >= (j.timeout_secs * 900)
                    AND j.state NOT IN ('completed', 'exhausted')
                ), 0)
             FROM job_leases l JOIN jobs j USING (job_id)
             WHERE l.fault = 1
               AND l.member_id = ?1 COLLATE NOCASE
               AND l.started_at_ms >= ?2
               AND l.reported_failure_class IS NOT 'resource_limit'
               AND l.ip_prefix_16 <> 'center'
               AND j.capability <> 'lean4:l1-draft'",
        );
        assert!(
            fault_plan.contains("idx_leases_member_faults (member_id=? AND started_at_ms>?)"),
            "{fault_plan}"
        );
        assert!(!fault_plan.contains("SCAN job_leases"), "{fault_plan}");
        assert!(!fault_plan.contains("SCAN l"), "{fault_plan}");
        assert!(!fault_plan.contains("TEMP B-TREE"), "{fault_plan}");

        let repeat_plan = plan(
            &conn,
            "SELECT EXISTS (
                SELECT 1 FROM jobs INDEXED BY idx_jobs_content_p16
                WHERE SUBSTR(content_sha256, 1, 16) = SUBSTR(?1, 1, 16)
                  AND content_sha256 = ?1
                  AND environment_id = ?2
                  AND capability = ?3
                  AND timeout_secs >= ?4
                  AND state = 'completed'
                  AND outcome = 'infra_fault'
                  AND failure_class = 'timeout'
                  AND updated_at_ms >= ?5
                  AND canary_kind IS NULL
                  AND EXISTS (
                      SELECT 1 FROM job_leases l
                      WHERE l.job_id = jobs.job_id
                        AND l.trusted = 1
                        AND l.lease_state = 'faulted'
                        AND l.reported_failure_class = 'timeout'
                  )
            )",
        );
        assert!(
            repeat_plan.contains("idx_jobs_content_p16 (<expr>=?)"),
            "{repeat_plan}"
        );
        assert!(!repeat_plan.contains("SCAN jobs"), "{repeat_plan}");
        assert!(!repeat_plan.contains("SCAN job_leases"), "{repeat_plan}");

        let pending_cert_plan = plan(
            &conn,
            "SELECT COUNT(*) FROM job_leases
             WHERE released_at_ms IS NULL
               AND lease_state = 'submitted'
               AND kproof_sha256 IS NOT NULL
               AND member_id = ?1 COLLATE NOCASE",
        );
        assert!(
            pending_cert_plan.contains("idx_leases_member_pending_certs (member_id=?)"),
            "{pending_cert_plan}"
        );
        assert!(
            !pending_cert_plan.contains("SCAN job_leases"),
            "{pending_cert_plan}"
        );
        assert!(
            !pending_cert_plan.contains("TEMP B-TREE"),
            "{pending_cert_plan}"
        );

        let accepted_plan = plan(
            &conn,
            "SELECT EXISTS (
                 SELECT 1
                 FROM job_leases l
                 JOIN jobs j USING (job_id)
                 WHERE l.member_id = ?1 COLLATE NOCASE
                   AND l.started_at_ms >= ?2
                   AND l.lease_state = 'submitted'
                   AND l.reported_outcome = 'passed'
                   AND l.kproof_sha256 IS NOT NULL
                   AND l.released_at_ms IS NOT NULL
                   AND l.evidence_rejected_at_ms IS NULL
                   AND l.fault = 0
                   AND l.disputed = 0
                   AND j.state = 'completed'
                   AND j.outcome = 'passed'
                   AND j.winner_lease_id = l.lease_id
                   AND j.canary_kind IS NULL
                   AND j.capability <> 'lean4:l1-draft'
                 ORDER BY l.started_at_ms DESC
                 LIMIT 1 OFFSET ?3
             )",
        );
        assert!(
            accepted_plan.contains("idx_leases_member_runs (member_id=? AND started_at_ms>?)"),
            "{accepted_plan}"
        );
        assert!(
            !accepted_plan.contains("SCAN job_leases"),
            "{accepted_plan}"
        );
        assert!(!accepted_plan.contains("SCAN jobs"), "{accepted_plan}");
        assert!(!accepted_plan.contains("TEMP B-TREE"), "{accepted_plan}");
    }

    #[test]
    fn pending_verifications_seek_by_lease_id_without_scanning_history() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), crate::StoreOptions::default()).unwrap();
        let plan = store
            .read(|conn| Ok(plan(conn, &pending_verifications_sql())))
            .unwrap();
        assert!(
            plan.contains("idx_leases_pending_verifications (lease_id>?)"),
            "{plan}"
        );
        assert!(!plan.contains("TEMP B-TREE"), "{plan}");
    }

    /// Partial indexes make SQLite compile a statement again for new parameters,
    /// unless the connection turns that off.
    #[test]
    fn new_parameters_do_not_recompile_the_dispatch_query() {
        let conn = migrated_memory();
        crate::db::configure(&conn).unwrap();
        let sql = candidate_sql(false);
        let mut stmt = conn.prepare(&sql).unwrap();
        for round in 0..3 {
            for i in 1..=stmt.parameter_count() {
                stmt.raw_bind_parameter(i, round).unwrap();
            }
            assert!(stmt.raw_query().next().unwrap().is_none());
        }
        assert_eq!(stmt.get_status(rusqlite::StatementStatus::RePrepare), 0);
    }

    #[test]
    fn wave6_pruned_and_prefix_indexes_never_scan_tables() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), crate::StoreOptions::default()).unwrap();
        store
            .read(|conn| {
                let checks = [
                    (
                        "overdue_give_up",
                        "SELECT j.job_id FROM jobs j
                         WHERE j.state = 'queued' AND NOT j.isolated
                           AND j.give_up_at_ms <= ?1 ORDER BY j.give_up_at_ms LIMIT 16",
                        "idx_jobs_give_up",
                    ),
                    (
                        "overdue_deadline",
                        "SELECT j.job_id FROM jobs j
                         WHERE j.state = 'queued' AND NOT j.isolated
                           AND j.deadline_ms <= ?1 AND j.give_up_at_ms > ?1
                         ORDER BY j.deadline_ms LIMIT 16",
                        "idx_jobs_deadline",
                    ),
                    (
                        "active_leases",
                        "SELECT COUNT(*) FROM job_leases
                         WHERE worker_id = ?1 AND released_at_ms IS NULL
                           AND lease_state <> 'submitted' AND expires_at_ms > ?2",
                        "idx_leases_worker_active",
                    ),
                    (
                        "payload_refcheck",
                        "SELECT EXISTS (SELECT 1 FROM jobs
                                        WHERE SUBSTR(payload_sha256, 1, 16) = SUBSTR(?1, 1, 16)
                                          AND payload_sha256 = ?1)",
                        "idx_jobs_payload_p16",
                    ),
                    (
                        "canary_content",
                        "SELECT EXISTS (SELECT 1 FROM jobs
                                        WHERE SUBSTR(content_sha256, 1, 16) = SUBSTR(?1, 1, 16)
                                          AND content_sha256 = ?1)",
                        "idx_jobs_content_p16",
                    ),
                ];
                for (name, sql, expected_index) in checks {
                    let qp = plan(conn, sql);
                    assert!(
                        qp.contains(expected_index),
                        "{name}: expected {expected_index}, got:\n{qp}"
                    );
                    assert!(
                        !qp.contains("SCAN jobs"),
                        "{name}: unexpected SCAN jobs:\n{qp}"
                    );
                    assert!(
                        !qp.contains("SCAN job_leases"),
                        "{name}: unexpected SCAN job_leases:\n{qp}"
                    );
                    assert!(
                        !qp.contains("TEMP B-TREE"),
                        "{name}: unexpected TEMP B-TREE:\n{qp}"
                    );
                }
                Ok(())
            })
            .unwrap();
    }

    #[test]
    fn wave7_prune_idle_and_dag_checks_use_indexes() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), crate::StoreOptions::default()).unwrap();
        store
            .read(|conn| {
                let idle_qp = plan(
                    conn,
                    "SELECT EXISTS (
                         SELECT 1 FROM jobs
                         WHERE state IN ('completed', 'exhausted') AND updated_at_ms < ?1
                     )",
                );
                assert!(idle_qp.contains("idx_jobs_settled"), "{idle_qp}");
                assert!(!idle_qp.contains("SCAN jobs"), "{idle_qp}");
                assert!(!idle_qp.contains("TEMP B-TREE"), "{idle_qp}");

                let dag_qp = plan(conn, "SELECT EXISTS (SELECT 1 FROM dag_sources)");
                assert!(dag_qp.contains("dag_sources"), "{dag_qp}");
                assert!(!dag_qp.contains("TEMP B-TREE"), "{dag_qp}");
                Ok(())
            })
            .unwrap();
        store.optimize().unwrap();
    }
}
