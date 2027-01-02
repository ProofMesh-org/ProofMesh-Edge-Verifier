//! Ordered queue pages, reserved jobs and lease history for the scheduler.

use super::queries::tier;
use super::{WaitingCursor, WaitingJob};
use crate::convert::{int, small, uint};
use crate::db::Store;
use crate::error::{Result, StoreError};
use rusqlite::{params, Connection};

impl WaitingCursor {
    /// Normally creation time. A timeout explicitly sent to the back of
    /// its band begins waiting again from the requeue, per migration 003.
    pub fn queue_at_ms(self) -> u64 {
        uint(self.queue_at_ms)
    }
}

pub(super) const WAITING_SAME_TIME: &str = "priority = ?4 AND queue_at_ms = ?5 AND job_id > ?6";
pub(super) const WAITING_LATER: &str = "priority = ?4 AND queue_at_ms > ?5";
pub(super) const WAITING_LOWER: &str = "priority < ?4";

const WAITING_RESERVED: &str = "job_id IN (SELECT value FROM json_each(?4))";

pub(super) fn waiting_sql(range: &str) -> String {
    let index = if range == WAITING_RESERVED {
        "NOT INDEXED"
    } else {
        "INDEXED BY idx_jobs_waiting"
    };
    format!(
        "SELECT job_id, priority, created_at_ms, request_id, capability, environment_id,
                required_closure_id, minhash_a1, minhash_a2, minhash_a3, est_peak_ram_mb, deadline_ms,
                min_memory_tier, infra_oom_escalations, escalation_allowed,
                trusted_only OR center_only OR authoritative_attempts >= max_attempts,
                submitter_member_id, first_started_at_ms, preferred_tier, queue_at_ms, timeout_secs, last_epoch, payload_format
         FROM jobs {index}
         WHERE state = 'queued' AND canary_kind IS NULL AND lane_id = ?1
           AND NOT EXISTS (SELECT 1 FROM dags d WHERE d.job_id = jobs.job_id)
           AND isolated = 0 AND hold_until_ms <= ?2 AND {range}
         ORDER BY priority DESC, queue_at_ms, job_id LIMIT ?3"
    )
}

fn append_waiting(
    conn: &Connection,
    range: &str,
    values: impl rusqlite::Params,
    out: &mut Vec<WaitingJob>,
) -> Result<()> {
    let mut stmt = conn.prepare_cached(&waiting_sql(range))?;
    let mut rows = stmt.query(values)?;
    while let Some(r) = rows.next()? {
        let hash = |index| -> Result<u64> { Ok(r.get::<_, i64>(index)? as u64) };
        let job_id: i64 = r.get(0)?;
        let cursor = WaitingCursor {
            priority: r.get(1)?,
            queue_at_ms: r.get(19)?,
            job_id,
        };
        out.push(WaitingJob {
            cursor,
            large_source: r.get::<_, i64>(22)? == i64::from(super::LARGE_PAYLOAD_FORMAT),
            request_id: r.get(3)?,
            capability: r.get(4)?,
            environment_id: r.get(5)?,
            required_closure_id: r.get(6)?,
            minhash: [hash(7)?, hash(8)?, hash(9)?],
            est_peak_ram_mb: small(r.get(10)?),
            priority: cursor.priority,
            timeout_secs: small(r.get(20)?),
            last_epoch: uint(r.get(21)?),
            created_at_ms: uint(r.get(2)?),
            deadline_ms: r.get::<_, Option<i64>>(11)?.map(uint),
            min_tier: tier(r.get(12)?)?,
            preferred_tier: tier(r.get(18)?)?,
            oom_escalations: small(r.get(13)?),
            escalation_allowed: r.get(14)?,
            trusted_only: r.get(15)?,
            submitter_member_id: r.get(16)?,
            first_started_at_ms: r.get::<_, Option<i64>>(17)?.map(uint),
            excluded_members: Vec::new(),
            spent_members: Vec::new(),
            backing_off: Vec::new(),
        });
    }
    Ok(())
}

// Single-pass history lookup: avoids 3x UNION ALL + 3x TEMP B-TREE FOR DISTINCT
// while driving from the short `json_each` page via `job_leases(job_id, epoch)`.
pub(super) const WAITING_HISTORY: &str = "WITH page AS (SELECT key, value FROM json_each(?1))
     SELECT page.key,
            CASE WHEN member_excluded THEN member_id END,
            CASE WHEN reported_outcome = 'failed' OR member_retry_at_ms > ?2 THEN member_id END,
            CASE WHEN retry_at_ms > ?2 THEN worker_id END
     FROM page CROSS JOIN job_leases ON job_id = page.value
     WHERE member_excluded
        OR reported_outcome = 'failed'
        OR member_retry_at_ms > ?2
        OR retry_at_ms > ?2";

fn push_unique(list: &mut Vec<String>, item: Option<String>) {
    if let Some(value) = item {
        if !list.iter().any(|existing| existing == &value) {
            list.push(value);
        }
    }
}

fn waiting_history(conn: &Connection, jobs: &mut [WaitingJob], now: i64) -> Result<()> {
    if jobs.is_empty() {
        return Ok(());
    }
    let ids: Vec<_> = jobs.iter().map(|job| job.cursor.job_id).collect();
    let ids =
        serde_json::to_string(&ids).map_err(|_| StoreError::Invalid("invalid waiting job IDs"))?;
    let mut stmt = conn.prepare_cached(WAITING_HISTORY)?;
    let mut rows = stmt.query(params![ids, now])?;
    while let Some(row) = rows.next()? {
        let job = &mut jobs[row.get::<_, u32>(0)? as usize];
        push_unique(&mut job.excluded_members, row.get::<_, Option<String>>(1)?);
        push_unique(&mut job.spent_members, row.get::<_, Option<String>>(2)?);
        push_unique(&mut job.backing_off, row.get::<_, Option<String>>(3)?);
    }
    Ok(())
}

impl Store {
    /// All jobs of a lane without a lease, in dispatch order, canaries left out. Read
    /// on from the cursor of the last one, so that jobs nobody can run do not hide
    /// the rest. `claim` checks the choice again.
    pub fn waiting_jobs(
        &self,
        lane_id: &str,
        after: Option<WaitingCursor>,
        limit: u32,
        now_ms: u64,
    ) -> Result<Vec<WaitingJob>> {
        let now = int(now_ms)?;
        let limit = limit.min(1_024);
        self.read(|conn| {
            let mut out = Vec::new();
            // Seek on one more index column at each tie. A tuple comparison alone
            // would still walk the prefix of jobs created in the same millisecond.
            if let Some(c) = after {
                append_waiting(
                    conn,
                    WAITING_SAME_TIME,
                    params![lane_id, now, limit, c.priority, c.queue_at_ms, c.job_id],
                    &mut out,
                )?;
                if out.len() < limit as usize {
                    append_waiting(
                        conn,
                        WAITING_LATER,
                        params![
                            lane_id,
                            now,
                            limit - out.len() as u32,
                            c.priority,
                            c.queue_at_ms
                        ],
                        &mut out,
                    )?;
                }
            }
            // A bound above the highest priority reads the first page in one seek.
            let below = after.map_or(256, |c| u16::from(c.priority));
            if below > 0 && out.len() < limit as usize {
                append_waiting(
                    conn,
                    WAITING_LOWER,
                    params![lane_id, now, limit - out.len() as u32, below],
                    &mut out,
                )?;
            }
            waiting_history(conn, &mut out, now)?;
            Ok(out)
        })
    }

    /// Revalidate reserved heads that fell outside the rotating page window.
    /// Cursors supply row IDs only. Recheck lane, state, hold and exclusions.
    pub fn waiting_reserved(
        &self,
        lane_id: &str,
        cursors: &[WaitingCursor],
        now_ms: u64,
    ) -> Result<Vec<WaitingJob>> {
        let now = int(now_ms)?;
        let ids: Vec<_> = cursors.iter().map(|c| c.job_id).collect();
        let json =
            serde_json::to_string(&ids).map_err(|_| StoreError::Invalid("invalid reserved IDs"))?;
        self.read(|conn| {
            let mut jobs = Vec::new();
            append_waiting(
                conn,
                WAITING_RESERVED,
                params![lane_id, now, ids.len() as i64, json],
                &mut jobs,
            )?;
            waiting_history(conn, &mut jobs, now)?;
            Ok(jobs)
        })
    }
}
