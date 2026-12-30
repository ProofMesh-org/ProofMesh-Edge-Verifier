use super::Held;
use crate::dag_repo::DAG_MODULE_CAPABILITY;
use crate::error::Result;
use crate::job_repo::transitions::Charge;
use pmev_contract::pm_v1::FailureClass;
use pmev_contract::tier::MemoryTier;
use rusqlite::{params, Connection};

impl Held {
    /// Whether a fault now ends the job. For formal jobs only a machine of the center
    /// can do that, see decision D33: the host never retries what ends unverified.
    pub(in crate::job_repo) fn is_final(&self, now: i64) -> bool {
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
    pub(in crate::job_repo) fn final_resource_limit(&self, conn: &Connection) -> Result<bool> {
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
    pub(in crate::job_repo) fn blame(&self, conn: &Connection) -> Result<Charge> {
        self.blame_with_class(conn, None)
    }

    pub(in crate::job_repo) fn blame_with_class(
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
    pub(in crate::job_repo) fn confirms_memory_change(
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
    pub(in crate::job_repo) fn mark_hoarded(
        &self,
        conn: &Connection,
        force_hoarded: bool,
    ) -> Result<bool> {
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
    pub(in crate::job_repo) fn mark_given_back(&self, conn: &Connection) -> Result<()> {
        conn.prepare_cached("UPDATE job_leases SET given_back = 1 WHERE lease_id = ?1")?
            .execute([&self.lease.lease_id])?;
        Ok(())
    }
}
