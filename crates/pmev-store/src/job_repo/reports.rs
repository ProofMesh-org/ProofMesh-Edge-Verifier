//! Worker submissions, escalation decisions and central verification results.

use super::{JobLease, VerificationMode};
#[cfg(doc)]
use crate::db::Store;
use pmev_contract::edge_v2::LeaseRef;
use pmev_contract::pm_v1::{FailureClass, Outcome, SignedReceipt};
use pmev_contract::tier::MemoryTier;
use serde::{Deserialize, Serialize};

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
