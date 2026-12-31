//! Canaries: jobs with a known answer that test whether a worker really runs them.
//!
//! A canary is a job row marked with `canary_kind`, so leases, limits and reports take
//! the same path as for real jobs. The host never sees it and it is never signed. It
//! belongs to at most one worker for life; only that worker can claim it, by naming its
//! request ID in the [`ClaimFilter`](crate::ClaimFilter).
//!
//! ```text
//! insert -> ready -> assign -> outstanding -> (claim, start, submit) -> reported -> settle
//! ```
//!
//! Declining, faulting or letting the lease run out puts it back for the same worker. A
//! passed or failed report waits, without expiring, until `settle_canary` judges it.

mod assignment;
mod draft;
mod formal;
mod inventory;
mod settlement;

pub(crate) use assignment::{
    pending_draft_probe, probe_claim_allowed, stored, FORMAL_SOURCE_PRESENT, MEMBER_SAW_WORK,
};
pub use draft::DraftProgress;
pub(crate) use draft::{defer_probe, ensure_draft_storage};
pub(crate) use formal::draft_allows_formal;
pub(crate) use inventory::memory_predicate;
pub use inventory::{StockOffer, StockPurpose};

use crate::{error::Result, job_repo::NewJob};
use pmev_contract::{
    edge_v2::LeaseRef,
    pm_v1::{InternalJobState, Outcome},
};
use rusqlite::Connection;

#[derive(Debug, Clone)]
pub struct NewCanary {
    pub canary_id: String,
    /// Opaque to the store and returned unchanged.
    pub record: String,
    /// `schedule.canary_kind` must be set.
    pub job: NewJob,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredCanary {
    pub canary_id: String,
    pub record: String,
    pub request_id: String,
    /// Can be claimed only while `Queued`.
    pub state: InternalJobState,
    pub worker_id: Option<String>,
}

/// A canary with a result that has not been judged yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportedCanary {
    pub canary_id: String,
    pub record: String,
    pub worker_id: String,
    pub member_id: String,
    pub lane_id: String,
    pub environment_id: String,
    /// Stored job kind, independent of the opaque record's decoder.
    pub is_draft_probe: bool,
    pub is_formal_probe: bool,
    pub kproof_sha256: Option<String>,
    pub kproof_size_bytes: Option<u64>,
    /// The age check for an issued sample is frozen at this time.
    pub lease_issued_at_ms: u64,
    /// When this result first went to the center for judgement.
    pub submitted_at_ms: u64,
    pub lease: LeaseRef,
    /// `Passed` or `Failed`.
    pub outcome: Outcome,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RescindOutcome {
    /// The host was told, or an attempt to tell it failed in an unknown way. If false,
    /// the report was withdrawn; one being sent right now makes `quarantine_report_done`
    /// answer false.
    pub host_may_know: bool,
}

/// End a canary that yields no evidence. Its lease must be released already.
pub(crate) fn end_canary(conn: &Connection, job_id: i64, now: i64) -> Result<()> {
    conn.prepare_cached(
        "UPDATE jobs SET state = 'exhausted', outcome = 'infra_fault',
                failure_class = 'environment', detail = 'canary_withdrawn', updated_at_ms = ?2
         WHERE job_id = ?1",
    )?
    .execute([job_id, now])?;
    Ok(())
}
