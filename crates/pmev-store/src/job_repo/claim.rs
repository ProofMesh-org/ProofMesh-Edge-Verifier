//! Candidate selection, resource backoff and atomic claims.

mod backoff;
mod candidates;
mod lease;

use super::queries::tier;
use super::Claimant;
use crate::error::{Result, StoreError};
use rusqlite::{Connection, OptionalExtension};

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

fn resource_gate() -> &'static str {
    static GATE: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
        format!(
            include_str!("../resource_backoff.sql"),
            scope = include_str!("../resource_scope.sql"),
            key = include_str!("../resource_key.sql")
        )
    });
    &GATE
}

/// Query for the eligible jobs of one capability and tier, in dispatch
/// order. That is one ordered range of `idx_jobs_dispatch`, or a single job when
/// `named`. The planner prefers other indexes on its own, so the index is forced;
/// being partial, it also needs its WHERE terms repeated.
pub(super) fn candidate_sql(named: bool) -> String {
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
    scoped_sql(index, scope)
}

/// Only this mode allows the writer to take an unassigned probe. A normal
/// named claim always requires a previous reservation.
fn probe_sql(formal: bool) -> String {
    let kind = if formal {
        "formal_probe"
    } else {
        "draft_probe"
    };
    scoped_sql(
        "",
        &format!(
            "j.request_id = :request AND j.canary_kind = '{kind}' AND EXISTS
             (SELECT 1 FROM canaries c WHERE c.job_id = j.job_id
               AND (c.worker_id IS NULL OR c.worker_id = :worker))"
        ),
    )
}

fn scoped_sql(index: &str, scope: &str) -> String {
    let gate = resource_gate();
    let large = super::LARGE_PAYLOAD_FORMAT;
    format!(
        "SELECT j.request_id, j.required_closure_id, j.minhash_a1, j.minhash_a2, j.minhash_a3,
                j.est_peak_ram_mb, j.priority, j.created_at_ms, j.job_id,
                j.authoritative_attempts, j.last_epoch, j.queue_at_ms,
                j.canary_kind IS 'draft_probe'
         FROM jobs j {index}
         WHERE {scope} AND j.state = 'queued' AND j.lane_id = :lane
           AND j.capability = :capability AND j.min_memory_tier = :tier
           AND j.est_peak_ram_mb <= :memory_cap
           AND (:large_source OR j.payload_format != {large})
           AND (j.submitter_member_id IS NULL
                OR j.submitter_member_id <> :member COLLATE NOCASE)
           AND j.isolated = 0 AND j.hold_until_ms <= :now
           AND (:trusted OR NOT j.trusted_only AND NOT j.center_only
                AND j.authoritative_attempts < j.max_attempts)
           AND j.environment_id IN (SELECT value FROM json_each(:environments))
           AND {gate}
           AND NOT EXISTS (SELECT 1 FROM job_leases l WHERE l.job_id = j.job_id AND (
                (l.worker_id = :worker AND l.retry_at_ms > :now)
                OR (l.member_id = :member COLLATE NOCASE AND (
                    l.member_retry_at_ms > :now OR l.reported_outcome = 'failed' OR (l.member_excluded AND NOT :trusted)))))
         ORDER BY j.priority DESC, j.queue_at_ms, j.job_id LIMIT :limit"
    )
}
