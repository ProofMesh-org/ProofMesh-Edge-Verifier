use super::Held;
use crate::convert::{parse_enum, small, uint};
use crate::error::{Result, StoreError};
use crate::job_repo::queries::{optional_enum, tier};
use pmev_contract::edge_v2::LeaseRef;
use rusqlite::{params, Connection};

impl Held {
    /// A successful claim makes the expiries it observed irreversible, even
    /// for requests timestamped before the claim and delayed on their way to
    /// the writer. Keep one cutoff per affected worker. The reaper still owns
    /// release, fault accounting and requeue, with the original expiry intact.
    pub(in crate::job_repo) fn fence_expired(
        conn: &Connection,
        worker_id: &str,
        now: i64,
    ) -> Result<()> {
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
}
