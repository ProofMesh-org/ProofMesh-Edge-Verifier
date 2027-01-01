//! Current lease state, fencing and attempt accounting.

mod accounting;
mod lookup;

use super::{JobLease, LeaseState, VerificationMode};
use crate::convert::{after, uint};
use crate::db::WriterCtx;
use crate::error::{Result, StoreError};
use pmev_contract::edge_v2::LeaseRef;
use pmev_contract::pm_v1::{InternalJobState, Outcome};
use pmev_contract::tier::MemoryTier;
use rusqlite::{params, Connection};

/// A lease joined with its job.
pub(crate) struct Held {
    pub(crate) job_id: i64,
    lane_id: String,
    pub(crate) capability: String,
    pub(super) envelope: String,
    pub(super) payload_sha256: String,
    pub(crate) state: InternalJobState,
    mode: VerificationMode,
    pub(crate) canary: bool,
    pub(super) attempts: u32,
    pub(super) max_attempts: u32,
    pub(super) min_tier: MemoryTier,
    pub(super) preferred_tier: MemoryTier,
    pub escalation_allowed: bool,
    pub(super) trusted_only: bool,
    pub(super) run_budget_ms: Option<i64>,
    pub(super) deadline_ms: Option<i64>,
    pub lease: LeaseRef,
    pub worker_id: String,
    pub(super) member_id: String,
    pub(super) worker_tier: MemoryTier,
    pub(super) memory_cap_mb: u32,
    pub(super) charged: bool,
    /// Claimed as a trusted node.
    pub(super) trusted: bool,
    pub(super) central_attempts: u32,
    pub(super) transient_failures: u32,
    pub(super) created_at_ms: i64,
    pub(super) give_up_at_ms: Option<i64>,
    pub(super) lease_state: LeaseState,
    pub reported_outcome: Option<Outcome>,
    pub(super) submission: Option<(String, String)>,
    pub(super) acquired_at_ms: i64,
    pub(super) started_at_ms: Option<i64>,
    pub(super) center_confirms: bool,
    /// Only machines of the center may run the job by now.
    pub(super) center_only: bool,
    /// Granted once for a large certificate.
    pub(super) upload_extension_ms: Option<i64>,
    timeout_secs: u32,
    pub(super) expires_at_ms: i64,
    /// A later claim already counted this lease as expired.
    pub(super) expired_at_claim: bool,
    pub(crate) released: bool,
}

impl Held {
    /// Load a lease of a real job that the center holds.
    pub fn awaiting_verdict(conn: &Connection, lease: &LeaseRef, worker_id: &str) -> Result<Self> {
        let held = Self::fenced(conn, lease, worker_id)?;
        held.check_awaiting_verdict()?;
        Ok(held)
    }

    pub(super) fn check_awaiting_verdict(&self) -> Result<()> {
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
    pub(super) fn with_certificate(
        conn: &Connection,
        lease: &LeaseRef,
        worker_id: &str,
    ) -> Result<Self> {
        let held = Self::fenced(conn, lease, worker_id)?;
        held.check_certificate()?;
        Ok(held)
    }

    pub(super) fn check_certificate(&self) -> Result<()> {
        self.check_awaiting_verdict()?;
        if self.reported_outcome != Some(Outcome::Passed) {
            return Err(StoreError::VerdictNotPermitted(
                "no certificate was submitted",
            ));
        }
        Ok(())
    }

    pub(super) fn set_central_attempts(&self, conn: &Connection, count: u32) -> Result<()> {
        conn.prepare_cached("UPDATE job_leases SET central_attempts = ?2 WHERE lease_id = ?1")?
            .execute(params![self.lease.lease_id, count])?;
        Ok(())
    }

    /// Whether the members agree on a failure but no machine of the center ran the job yet.
    pub(super) fn failure_needs_center(&self, conn: &Connection) -> Result<bool> {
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
        if self.expired_at_claim || self.expires_at_ms <= now {
            return Err(StoreError::StaleLease("lease has expired"));
        }
        Ok(())
    }

    /// Live and still in the hands of the worker.
    pub(super) fn running(&self, now: i64) -> Result<()> {
        self.live(now)?;
        match self.lease_state {
            LeaseState::Claimed | LeaseState::Started => Ok(()),
            _ => Err(StoreError::StaleLease("result already submitted")),
        }
    }

    /// Latest possible expiry of a run that began at `started_at`.
    pub(super) fn run_cap(&self, started_at: i64, ctx: &WriterCtx) -> Result<i64> {
        let run_ms = u64::from(self.timeout_secs) * 1_000;
        let run_ms = run_ms
            .saturating_add(ctx.run_grace_ms)
            .saturating_add(uint(self.upload_extension_ms.unwrap_or(0)));
        after(uint(started_at), run_ms)
    }

    pub fn is_draft(&self) -> bool {
        self.mode == VerificationMode::DraftRaw
    }

    pub(super) fn is_formal(&self) -> bool {
        !self.is_draft() && !self.canary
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

    pub(super) fn key(&self) -> (String, String) {
        (self.lane_id.clone(), self.lease.request_id.clone())
    }
}
