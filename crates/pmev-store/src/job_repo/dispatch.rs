//! Worker claim filters, candidates and the scheduler's view of waiting jobs.

#[cfg(doc)]
use super::ResourceDecision;
use super::{JobLease, JobRecord};
#[cfg(doc)]
use crate::db::Store;
use pmev_contract::tier::MemoryTier;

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

impl ClaimFilter {
    pub fn supports_large_source(&self) -> bool {
        self.capabilities
            .iter()
            .any(|c| c == pmev_contract::edge_v2::LARGE_SOURCE_CAPABILITY)
    }

    pub fn job_capabilities(&self) -> impl Iterator<Item = &String> {
        self.capabilities
            .iter()
            .filter(|c| *c != pmev_contract::edge_v2::LARGE_SOURCE_CAPABILITY)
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
    pub(super) queue_at_ms: i64,
    pub(super) job_id: i64,
    pub(super) attempts: u32,
    pub(super) last_epoch: i64,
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
    pub(super) priority: u8,
    pub(super) queue_at_ms: i64,
    pub job_id: i64,
}

/// A job without a lease, with everything that limits who may run it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WaitingJob {
    /// Pass to [`Store::waiting_jobs`] to continue after this job.
    pub cursor: WaitingCursor,
    pub large_source: bool,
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
