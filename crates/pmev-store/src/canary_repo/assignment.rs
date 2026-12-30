//! Available canaries, worker assignments and prior exposure to work.

use super::StoredCanary;
use crate::{
    convert::{int, parse_enum},
    db::{Durability, Store},
    error::Result,
    job_repo::claimant,
};
use rusqlite::{params, Row};

const CANARY_COLUMNS: &str = "c.canary_id, c.record, j.request_id, j.state, c.worker_id";

fn stored(r: &Row<'_>) -> Result<StoredCanary> {
    Ok(StoredCanary {
        canary_id: r.get(0)?,
        record: r.get(1)?,
        request_id: r.get(2)?,
        state: parse_enum(r.get(3)?)?,
        worker_id: r.get(4)?,
    })
}

impl Store {
    /// Canaries no worker has been given yet, newest first.
    pub fn ready_canaries(
        &self,
        lane_id: &str,
        capability: &str,
        environment_id: &str,
        limit: u32,
    ) -> Result<Vec<StoredCanary>> {
        self.read(|conn| {
            let mut stmt = conn.prepare_cached(&format!(
                "SELECT {CANARY_COLUMNS} FROM canaries c JOIN jobs j USING (job_id)
                 WHERE c.worker_id IS NULL AND j.state = 'queued' AND j.lane_id = ?1
                   AND j.capability = ?2 AND j.environment_id = ?3
                 ORDER BY c.job_id DESC LIMIT ?4"
            ))?;
            let mut rows = stmt.query(params![
                lane_id,
                capability,
                environment_id,
                limit.min(1_024)
            ])?;
            let mut out = Vec::new();
            while let Some(r) = rows.next()? {
                out.push(stored(r)?);
            }
            Ok(out)
        })
    }

    /// Give a canary to this worker for good. False if it was given away or withdrawn.
    pub fn assign_canary(&self, canary_id: &str, worker_id: &str, now_ms: u64) -> Result<bool> {
        self.assign_canary_if_fits(canary_id, worker_id, u32::MAX, now_ms)
    }

    /// Before permanently reserving stock, check the current claim budget and the
    /// registered worker tier. Concurrent claims must not consume two samples.
    /// The actual lease still goes through the full ordinary claim filter.
    pub fn assign_canary_if_fits(
        &self,
        canary_id: &str,
        worker_id: &str,
        memory_cap_mb: u32,
        now_ms: u64,
    ) -> Result<bool> {
        let now = int(now_ms)?;
        let (canary_id, worker_id) = (canary_id.to_owned(), worker_id.to_owned());
        self.write(Durability::Full, move |conn, _| {
            claimant(conn, &worker_id)?;
            let changed = conn
                .prepare_cached(
                    "UPDATE canaries SET worker_id = ?2, assigned_at_ms = ?3
                     WHERE canary_id = ?1 AND worker_id IS NULL AND EXISTS
                        (SELECT 1 FROM jobs j JOIN workers w ON w.worker_id = ?2
                         WHERE j.job_id = canaries.job_id AND j.state = 'queued'
                           AND j.est_peak_ram_mb <= ?4 AND j.min_memory_tier <= w.memory_tier
                           AND (j.submitter_member_id IS NULL
                                OR j.submitter_member_id <> w.member_id COLLATE NOCASE)
                           AND NOT EXISTS (
                               SELECT 1 FROM canaries c JOIN jobs active USING (job_id)
                               WHERE c.worker_id = ?2 AND active.lane_id = j.lane_id
                                 AND active.capability = j.capability
                                 AND active.environment_id = j.environment_id
                                 AND active.state NOT IN ('completed', 'exhausted')))",
                )?
                .execute(params![canary_id, worker_id, now, memory_cap_mb])?;
            Ok(changed == 1)
        })
    }

    /// The unfinished canary of this worker, oldest first. It may be running or waiting
    /// for its judgement; see `state`.
    pub fn outstanding_canary(
        &self,
        worker_id: &str,
        lane_id: &str,
        capability: &str,
        environment_id: &str,
    ) -> Result<Option<StoredCanary>> {
        self.read(|conn| {
            let mut stmt = conn.prepare_cached(&format!(
                "SELECT {CANARY_COLUMNS} FROM canaries c JOIN jobs j USING (job_id)
                 WHERE c.worker_id = ?1 AND j.state NOT IN ('completed', 'exhausted')
                   AND j.lane_id = ?2 AND j.capability = ?3 AND j.environment_id = ?4
                 ORDER BY c.job_id LIMIT 1"
            ))?;
            let mut rows = stmt.query([worker_id, lane_id, capability, environment_id])?;
            rows.next()?.map(stored).transpose()
        })
    }

    /// Whether this member submitted, was given or claimed any job on this work,
    /// canaries included. Unknown submitters cannot be ruled out.
    pub fn member_saw_work(
        &self,
        member_id: &str,
        project_id: &str,
        work_id: &str,
    ) -> Result<bool> {
        self.read(|conn| {
            Ok(conn
                .prepare_cached(
                    "SELECT EXISTS (SELECT 1 FROM jobs j WHERE j.project_id = ?2 AND j.work_id = ?3
                        AND (j.submitter_member_id = ?1 COLLATE NOCASE
                          OR EXISTS (SELECT 1 FROM job_leases l WHERE l.job_id = j.job_id
                                     AND l.member_id = ?1 COLLATE NOCASE)
                          OR EXISTS (SELECT 1 FROM canaries c JOIN workers w USING (worker_id)
                                     WHERE c.job_id = j.job_id
                                       AND w.member_id = ?1 COLLATE NOCASE)))",
                )?
                .query_row([member_id, project_id, work_id], |r| r.get(0))?)
        })
    }
}
