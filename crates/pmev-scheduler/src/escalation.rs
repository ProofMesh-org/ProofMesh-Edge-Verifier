//! Lossless escalation of resource failures through the memory tiers T1 to T4.
//!
//! A resource report never proves anything about the proof: it either sends the job to
//! another node under the same attempt number or ends it as `infra_fault/resource_limit`.
//! It never becomes `proof_rejected`, which the Host treats as final.
//!
//! Reports come from untrusted machines. One untrusted report only excludes its member and
//! names the next tier as preferred: the scheduler looks there first, but other members may
//! still run the job on the old tier. The smallest permitted tier rises, and a job ends
//! early, only when a trusted node or a second member agrees; see decision D35. Each
//! member has a budget of believed reports.

mod budget;
mod report;
mod state;

pub use budget::{ReportBudget, REPORT_QUOTA, REPORT_WINDOW_MS};
pub use report::{ResourceEvidence, ResourceReport};
pub use state::EscalationState;

use std::fmt;

use pmev_contract::pm_v1::{FailureClass, Outcome};
use pmev_contract::tier::MemoryTier;
use serde::{Deserialize, Serialize};

const MIB: u64 = 1 << 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TerminalCause {
    /// Confirmed out of memory on T4.
    TopTier,
    /// This kind of job may not move to a larger tier.
    EscalationNotAllowed,
    /// Confirmed runaway memory growth or disk writes.
    Runaway,
    /// No time left for another run.
    DeadlineExceeded,
    /// Even a trusted node sent a report that contradicts itself.
    Unverifiable,
}

impl fmt::Display for TerminalCause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TopTier => "memory limit exceeded on the largest tier",
            Self::EscalationNotAllowed => {
                "memory limit exceeded and this job is not eligible for a larger tier"
            }
            Self::Runaway => "runaway memory growth or disk writes",
            Self::DeadlineExceeded => "time budget exhausted before a run could finish",
            Self::Unverifiable => "resource failure could not be verified",
        })
    }
}

/// Final state of a job that ran out of resources: `completed` with a signed
/// `infra_fault/resource_limit` receipt. The Host may retry it under a new request ID.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Terminal {
    pub cause: TerminalCause,
    pub attempt: u32,
    pub detail: String,
}

impl Terminal {
    pub const OUTCOME: Outcome = Outcome::InfraFault;
    pub const FAILURE_CLASS: FailureClass = FailureClass::ResourceLimit;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decision {
    /// Queue again under the same `attempt`. `min_tier` and `trusted_only` are the new
    /// routing constraints and `preferred_tier` is advice. `escalated` means that the
    /// latter rose, which counts as one of `infra_oom_escalations`.
    Retry {
        attempt: u32,
        min_tier: MemoryTier,
        /// Tighten the existing estimate to at least this many MiB, or zero for no change.
        min_offer_mb: u32,
        preferred_tier: MemoryTier,
        trusted_only: bool,
        escalated: bool,
    },
    Finish(Terminal),
    /// The job has already moved past the reporter's tier. Drop the report.
    Stale,
}

/// Limits fixed when the job first ran. Waiting for that first run costs nothing, see
/// decision D29.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EscalationPolicy {
    /// Zero for glue checks, which must answer within the Host's 20 s wait.
    pub max_escalations: u8,
    /// Absolute end of the total budget, counted from the first start.
    pub deadline_ms: u64,
    /// Shortest run worth starting. With less time left the job ends when the center
    /// reports it.
    pub min_run_ms: u64,
}

/// Run budgets, counted from the first start. Jobs should be queued with the same value,
/// so that one nobody can take any more ends as well.
pub const LEAF_BUDGET_MS: u64 = 1_500_000;
pub const GLUE_BUDGET_MS: u64 = 18_000;

impl EscalationPolicy {
    pub fn leaf(first_start_ms: u64) -> Self {
        Self {
            max_escalations: 3,
            deadline_ms: first_start_ms.saturating_add(LEAF_BUDGET_MS),
            min_run_ms: 60_000,
        }
    }

    pub fn glue(first_start_ms: u64) -> Self {
        Self {
            max_escalations: 0,
            deadline_ms: first_start_ms.saturating_add(GLUE_BUDGET_MS),
            min_run_ms: 2_000,
        }
    }
}

#[cfg(test)]
mod tests;
