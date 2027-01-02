//! Withdraw unfinished drafts when a member is blocked.

use super::take_back;
use crate::{canary_repo::end_canary, Result};
use rusqlite::{params, Connection};

/// Run in the block's write transaction, or for all existing blocks on open.
/// A submitted probe belongs to the judge and must retain its report for replay.
pub(crate) fn reclaim_blocked_drafts(
    conn: &Connection,
    member: Option<&str>,
    now: i64,
) -> Result<()> {
    if !conn.table_exists(None, "draft_restrictions")?
        || !conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM draft_restrictions INDEXED BY idx_draft_blocked
                            WHERE blocked = 1)",
            [],
            |r| r.get::<_, bool>(0),
        )?
    {
        return Ok(());
    }

    // Resolve permanent ownership once, including offline workers without scores.
    // Drive both lookups from those workers, never from the full job history.
    let jobs: Vec<(i64, bool, i64)> = conn
        .prepare_cached(
            "WITH affected AS MATERIALIZED (
                 SELECT worker_id FROM workers WHERE member_id COLLATE NOCASE IN (
                     SELECT w.member_id FROM draft_restrictions r INDEXED BY idx_draft_blocked
                     CROSS JOIN workers w USING (worker_id)
                     WHERE r.blocked = 1 AND (?1 IS NULL OR w.member_id = ?1 COLLATE NOCASE)
                 )
             )
             SELECT j.job_id, j.canary_kind IS NOT NULL,
                    MAX(?2, j.created_at_ms, j.updated_at_ms,
                        l.acquired_at_ms, COALESCE(l.started_at_ms, 0))
             FROM affected
             CROSS JOIN job_leases l INDEXED BY idx_leases_worker_active USING (worker_id)
             CROSS JOIN jobs j USING (job_id)
             WHERE l.released_at_ms IS NULL AND l.lease_state IN ('claimed', 'started')
               AND j.state = 'leased' AND j.capability = 'lean4:l1-draft'
             UNION ALL
             SELECT j.job_id, 1,
                    MAX(?2, j.created_at_ms, j.updated_at_ms, COALESCE(c.assigned_at_ms, 0))
             FROM affected
             CROSS JOIN canaries c INDEXED BY idx_canaries_worker USING (worker_id)
             CROSS JOIN jobs j USING (job_id)
             WHERE j.state = 'queued' AND j.capability = 'lean4:l1-draft'
               AND j.canary_kind IS NOT NULL
               AND NOT EXISTS (SELECT 1 FROM job_leases l
                               WHERE l.job_id = j.job_id AND l.released_at_ms IS NULL)",
        )?
        .query_map(params![member, now], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })?
        .collect::<rusqlite::Result<_>>()?;
    for (job_id, probe, at) in jobs {
        // Refund a charged attempt in place. An unclaimed reservation has no lease.
        take_back(conn, job_id, at)?;
        if probe {
            end_canary(conn, job_id, at)?;
        }
    }
    crate::formal_repo::reclaim_blocked(conn, member, now)
}
