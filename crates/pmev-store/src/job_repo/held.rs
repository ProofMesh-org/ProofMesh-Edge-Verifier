//! Current lease state, fencing and attempt accounting.

use super::queries::{optional_enum, tier};
use super::transitions::Charge;
use super::{JobLease, LeaseState, VerificationMode};
use crate::convert::{after, parse_enum, small, uint};
use crate::dag_repo::DAG_MODULE_CAPABILITY;
use crate::db::WriterCtx;
use crate::error::{Result, StoreError};
use pmev_contract::edge_v2::LeaseRef;
use pmev_contract::pm_v1::{FailureClass, InternalJobState, Outcome};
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
    expired_at_claim: bool,
    pub(crate) released: bool,
}

impl Held {
    /// A successful claim makes the expiries it observed irreversible, even
    /// for requests timestamped before the claim and delayed on their way to
    /// the writer. Keep one cutoff per affected worker. The reaper still owns
    /// release, fault accounting and requeue, with the original expiry intact.
    pub(super) fn fence_expired(conn: &Connection, worker_id: &str, now: i64) -> Result<()> {
        // Once the reaper has handled the old leases the fence is obsolete.
        // A clock correction must not fence a future, unrelated lease.
        conn.prepare_cached(
            "DELETE FROM meta WHERE key = 'lease_expired_through:' || ?1
             AND NOT EXISTS (
                 SELECT 1 FROM job_leases WHERE worker_id = ?1 AND released_at_ms IS NULL
                   AND lease_state <> 'submitted' AND expires_at_ms <= meta.value
             )",
        )?
        .execute([worker_id])?;
        conn.prepare_cached(
            "INSERT INTO meta (key, value)
             SELECT 'lease_expired_through:' || ?1, MAX(expires_at_ms)
             FROM job_leases INDEXED BY idx_leases_worker_active
             WHERE worker_id = ?1 AND released_at_ms IS NULL
               AND lease_state <> 'submitted' AND expires_at_ms <= ?2
             HAVING MAX(expires_at_ms) IS NOT NULL
             ON CONFLICT(key) DO UPDATE SET value = excluded.value
             WHERE excluded.value > meta.value",
        )?
        .execute(params![worker_id, now])?;
        Ok(())
    }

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
                    l.memory_cap_mb, COALESCE(l.expires_at_ms <= fence.value, 0)
             FROM job_leases l JOIN jobs j USING (job_id)
             LEFT JOIN meta fence ON fence.key = 'lease_expired_through:' || l.worker_id
             WHERE l.lease_id = ?1",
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
            expired_at_claim: r.get(41)?,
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

    /// Whether a fault now ends the job. For formal jobs only a machine of the center
    /// can do that, see decision D33: the host never retries what ends unverified.
    pub(super) fn is_final(&self, now: i64) -> bool {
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
    pub(super) fn final_resource_limit(&self, conn: &Connection) -> Result<bool> {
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
    pub(super) fn blame(&self, conn: &Connection) -> Result<Charge> {
        self.blame_with_class(conn, None)
    }

    pub(super) fn blame_with_class(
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
    pub(super) fn confirms_memory_change(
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
    pub(super) fn mark_hoarded(&self, conn: &Connection, force_hoarded: bool) -> Result<bool> {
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
    pub(super) fn mark_given_back(&self, conn: &Connection) -> Result<()> {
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

    pub(super) fn key(&self) -> (String, String) {
        (self.lane_id.clone(), self.lease.request_id.clone())
    }
}
