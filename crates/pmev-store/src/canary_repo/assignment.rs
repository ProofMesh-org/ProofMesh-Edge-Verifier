//! Available canaries, worker assignments and prior exposure to work.

use super::{DraftProgress, StoredCanary};
use crate::{
    convert::{int, parse_enum, uint},
    db::{Durability, Store},
    error::Result,
    job_repo::claimant,
};
use pmev_contract::pm_v1::DRAFT_CAPABILITY;
use rusqlite::{params, Connection, OptionalExtension, Row};

/// The member of worker w has touched the work of job j, in any lane, on any
/// device. Check this before limiting the sample and again at assignment.
pub(crate) const MEMBER_SAW_WORK: &str = "EXISTS (SELECT 1 FROM jobs seen
             WHERE seen.project_id = j.project_id AND seen.work_id = j.work_id
               AND (seen.submitter_member_id = w.member_id COLLATE NOCASE
                 OR EXISTS (SELECT 1 FROM job_leases l WHERE l.job_id = seen.job_id
                            AND l.member_id = w.member_id COLLATE NOCASE)
                 OR EXISTS (SELECT 1 FROM canaries prior JOIN workers owner USING (worker_id)
                            WHERE prior.job_id = seen.job_id
                              AND owner.member_id = w.member_id COLLATE NOCASE)))";

const CANARY_COLUMNS: &str = "c.canary_id, c.record, j.request_id, j.state, c.worker_id";

/// A short retention window can remove the original execution history before
/// the sample expires. Never infer independence from missing leases. The
/// original also has to predate the sample, even if an ID was later reused.
pub(crate) const FORMAL_SOURCE_PRESENT: &str = "EXISTS (SELECT 1 FROM jobs origin
             WHERE origin.lane_id = j.lane_id AND origin.job_id < j.job_id
               AND origin.request_id = CASE WHEN json_valid(canaries.record)
                   THEN json_extract(canaries.record, '$.origin_request_id') END
               AND origin.environment_id = j.environment_id AND origin.capability = j.capability
               AND origin.project_id = j.project_id AND origin.work_id = j.work_id
               AND origin.submitter_member_id = j.submitter_member_id
               AND origin.state = 'completed' AND origin.outcome = 'passed'
               AND origin.canary_kind IS NULL AND origin.trusted
               AND origin.signed_payload IS NOT NULL AND origin.signed_mac IS NOT NULL)";

enum Assignment {
    Ordinary,
    Formal,
    Restricted,
    Draft(DraftProgress),
}

// Both reservation and claim must reject an effective member block, even
// when the caller has supplied a matching, already blocked snapshot.
fn probe_progress_allows(
    conn: &Connection,
    worker: &str,
    expected: Option<&DraftProgress>,
    now_ms: u64,
) -> Result<bool> {
    let current = DraftProgress::load(conn, worker)?;
    Ok(!current.blocked
        && current.cooldown_until_ms <= now_ms
        && expected.is_none_or(|p| p == &current))
}

/// Check even an existing reservation again in the lease transaction. A
/// promotion, another environment's judgement or a cooldown can intervene.
pub(crate) fn probe_claim_allowed(
    conn: &Connection,
    job_id: i64,
    worker: &str,
    expected: Option<&DraftProgress>,
    now: i64,
) -> Result<bool> {
    if !probe_progress_allows(conn, worker, expected, uint(now))? {
        return Ok(false);
    }
    Ok(conn
        .prepare_cached(
            "SELECT EXISTS (
             SELECT 1 FROM workers w JOIN jobs j ON j.job_id = ?1
             WHERE w.worker_id = ?2 AND w.trust_state = 'probation'
               AND j.capability = 'lean4:l1-draft' AND j.max_attempts = 1
               AND j.est_peak_ram_mb <= w.sandbox_cap_ram_mb
               AND NOT EXISTS (
                   SELECT 1 FROM canaries c JOIN jobs active USING (job_id)
                   WHERE c.worker_id = ?2 AND c.job_id <> ?1
                     AND active.canary_kind = 'draft_probe'
                     AND active.state NOT IN ('completed', 'exhausted')
                     -- An older center could queue two reservations across
                     -- environments. Only the oldest existing one may start.
                     -- An unassigned sample must still wait for every hold.
                     AND (active.state <> 'queued' OR c.job_id < ?1 OR NOT EXISTS (
                         SELECT 1 FROM canaries own
                         WHERE own.job_id = ?1 AND own.worker_id = ?2))))",
        )?
        .query_row(params![job_id, worker], |r| r.get(0))?)
}

pub(crate) fn stored(r: &Row<'_>) -> Result<StoredCanary> {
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
                   AND j.canary_kind <> 'formal_probe'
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

    /// Look only at unassigned, single-attempt draft probes for the requested
    /// budget. Filter the two sample kinds before LIMIT so excess stock of
    /// one cannot hide the other. This is a hint: the caller must still
    /// validate the whole record, its scope and its payload before use.
    pub fn ready_draft_probes(
        &self,
        lane_id: &str,
        environment_id: &str,
        memory_mb: u32,
        negative: bool,
        limit: u32,
    ) -> Result<Vec<StoredCanary>> {
        self.read(|conn| {
            let mut stmt = conn.prepare_cached(&format!(
                "SELECT {CANARY_COLUMNS} FROM canaries c JOIN jobs j USING (job_id)
                 WHERE c.worker_id IS NULL AND j.state = 'queued' AND j.lane_id = ?1
                   AND j.environment_id = ?2 AND j.capability = 'lean4:l1-draft'
                   AND j.canary_kind = 'draft_probe' AND j.max_attempts = 1
                   AND j.est_peak_ram_mb = ?3 AND j.min_memory_tier = 1
                   AND j.required_closure_id = 'none'
                   AND CASE WHEN json_valid(c.record)
                            THEN json_type(c.record, '$.rejection') END = ?4
                 ORDER BY c.job_id DESC LIMIT ?5"
            ))?;
            let mut rows = stmt.query(params![
                lane_id,
                environment_id,
                memory_mb,
                if negative { "object" } else { "null" },
                limit.min(1_024),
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
        self.assign_checked(
            canary_id,
            worker_id,
            memory_cap_mb,
            now_ms,
            Assignment::Ordinary,
        )
    }

    /// Formal dispatch additionally requires a retained, signed origin. Check
    /// in the reservation transaction so pruning cannot race the decision.
    pub fn assign_formal_canary_if_fits(
        &self,
        canary_id: &str,
        worker_id: &str,
        memory_cap_mb: u32,
        now_ms: u64,
    ) -> Result<bool> {
        self.assign_checked(
            canary_id,
            worker_id,
            memory_cap_mb,
            now_ms,
            Assignment::Formal,
        )
    }

    /// Restricted audits depend on draft eligibility. Recheck member blocks
    /// before permanently reserving stock. Independent trusted audits do not.
    pub fn assign_restricted_canary_if_fits(
        &self,
        canary_id: &str,
        worker_id: &str,
        memory_cap_mb: u32,
        now_ms: u64,
    ) -> Result<bool> {
        self.assign_checked(
            canary_id,
            worker_id,
            memory_cap_mb,
            now_ms,
            Assignment::Restricted,
        )
    }

    /// Reserve a draft probe only while the same worker still needs it.
    /// A missing expectation denotes a fresh worker. An intervening verdict,
    /// promotion, block or cooldown invalidates a speculative offer.
    pub fn assign_draft_probe_if_fits(
        &self,
        canary_id: &str,
        worker_id: &str,
        memory_cap_mb: u32,
        now_ms: u64,
        expected: Option<&DraftProgress>,
    ) -> Result<bool> {
        self.assign_checked(
            canary_id,
            worker_id,
            memory_cap_mb,
            now_ms,
            Assignment::Draft(expected.cloned().unwrap_or_default()),
        )
    }

    fn assign_checked(
        &self,
        canary_id: &str,
        worker_id: &str,
        memory_cap_mb: u32,
        now_ms: u64,
        assignment: Assignment,
    ) -> Result<bool> {
        let now = int(now_ms)?;
        let (canary_id, worker_id) = (canary_id.to_owned(), worker_id.to_owned());
        self.write(Durability::Full, move |conn, _| {
            let formal = matches!(assignment, Assignment::Formal | Assignment::Restricted);
            let probe = matches!(assignment, Assignment::Draft(_));
            if let Assignment::Draft(expected) = &assignment {
                if !probe_progress_allows(conn, &worker_id, Some(expected), now_ms)? {
                    return Ok(false);
                }
            } else {
                claimant(conn, &worker_id)?;
                // A generic canary can also use the draft capability. Check
                // the stored job before permanently reserving that stock.
                let draft: bool = conn
                    .prepare_cached(
                        "SELECT EXISTS (SELECT 1 FROM canaries c JOIN jobs j USING (job_id)
                         WHERE c.canary_id = ?1 AND j.capability = ?2)",
                    )?
                    .query_row(params![canary_id, DRAFT_CAPABILITY], |r| r.get(0))?;
                if (draft || matches!(assignment, Assignment::Restricted))
                    && DraftProgress::load(conn, &worker_id)?.blocked
                {
                    return Ok(false);
                }
            }
            let changed = conn
                .prepare_cached(&format!(
                    "UPDATE canaries SET worker_id = ?2, assigned_at_ms = ?3
                     WHERE canary_id = ?1 AND worker_id IS NULL AND EXISTS
                        (SELECT 1 FROM jobs j JOIN workers w ON w.worker_id = ?2
                         WHERE j.job_id = canaries.job_id AND j.state = 'queued'
                           AND ((NOT ?5 AND j.canary_kind NOT IN ('draft_probe', 'formal_probe'))
                             OR (?5 AND j.canary_kind = 'draft_probe'
                                 AND j.max_attempts = 1 AND j.est_peak_ram_mb <= w.sandbox_cap_ram_mb
                                 AND j.capability = 'lean4:l1-draft' AND w.trust_state = 'probation'))
                           AND j.est_peak_ram_mb <= ?4 AND j.min_memory_tier <= w.memory_tier
                           AND (j.submitter_member_id IS NULL
                                OR j.submitter_member_id <> w.member_id COLLATE NOCASE)
                           AND (?5 OR NOT {saw})
                           AND (NOT ?6 OR {FORMAL_SOURCE_PRESENT})
                           AND NOT EXISTS (
                               SELECT 1 FROM canaries c JOIN jobs active USING (job_id)
                               WHERE c.worker_id = ?2
                                 AND active.canary_kind <> 'formal_probe'
                                 AND ((?5 AND active.canary_kind = 'draft_probe')
                                      OR (active.lane_id = j.lane_id
                                          AND active.capability = j.capability
                                          AND active.environment_id = j.environment_id))
                                 AND active.state NOT IN ('completed', 'exhausted')))",
                    saw = MEMBER_SAW_WORK,
                ))?
                .execute(params![canary_id, worker_id, now, memory_cap_mb, probe, formal])?;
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
                   AND j.canary_kind <> 'formal_probe'
                   AND j.lane_id = ?2 AND j.capability = ?3 AND j.environment_id = ?4
                 ORDER BY c.job_id LIMIT 1"
            ))?;
            let mut rows = stmt.query([worker_id, lane_id, capability, environment_id])?;
            rows.next()?.map(stored).transpose()
        })
    }

    /// Include live offers, running exams and answers awaiting judgement
    /// even while new probes are disabled. Never scan the worker's history.
    pub fn has_pending_draft_probe(&self, worker_id: &str) -> Result<bool> {
        self.read(|conn| {
            Ok(conn
                .prepare_cached(
                    "SELECT EXISTS (
                    SELECT 1 FROM job_leases l INDEXED BY idx_leases_worker_active
                    JOIN jobs j USING (job_id)
                    WHERE l.worker_id = ?1 AND l.released_at_ms IS NULL
                      AND l.lease_state IN ('claimed', 'started', 'submitted')
                      AND j.canary_kind = 'draft_probe')",
                )?
                .query_row([worker_id], |r| r.get(0))?)
        })
    }

    /// One draft exam at a time, including a result in another environment
    /// that is still awaiting judgement.
    pub fn outstanding_draft_probe(&self, worker_id: &str) -> Result<Option<StoredCanary>> {
        self.read(|conn| {
            let mut stmt = conn.prepare_cached(&format!(
                "SELECT {CANARY_COLUMNS} FROM canaries c JOIN jobs j USING (job_id)
                 WHERE c.worker_id = ?1 AND j.state NOT IN ('completed', 'exhausted')
                   AND j.canary_kind = 'draft_probe' AND j.capability = 'lean4:l1-draft'
                 ORDER BY c.job_id LIMIT 1"
            ))?;
            let mut rows = stmt.query([worker_id])?;
            rows.next()?.map(stored).transpose()
        })
    }

    /// Retire stale stock only if nobody leased or submitted it between
    /// inspection of the record and this write.
    pub fn withdraw_queued_probe(&self, canary_id: &str, now_ms: u64) -> Result<bool> {
        self.withdraw_queued(canary_id, now_ms, true, false)
    }

    /// Retiring unusable restricted stock must never revoke a concurrently
    /// delivered lease or discard an answer already waiting for judgement.
    pub fn withdraw_queued_audit(&self, canary_id: &str, now_ms: u64) -> Result<bool> {
        self.withdraw_queued(canary_id, now_ms, false, false)
    }

    /// A stale internal formal sample may belong to a glue lane. The
    /// transaction must still see an undelivered, non-probe question.
    pub fn withdraw_queued_formal(&self, canary_id: &str, now_ms: u64) -> Result<bool> {
        self.withdraw_queued(canary_id, now_ms, false, true)
    }

    fn withdraw_queued(
        &self,
        canary_id: &str,
        now_ms: u64,
        probe: bool,
        all_formal: bool,
    ) -> Result<bool> {
        let now = int(now_ms)?;
        let id = canary_id.to_owned();
        self.write(Durability::Normal, move |conn, _| {
            let job_id = conn
                .prepare_cached(
                    "SELECT j.job_id FROM canaries c JOIN jobs j USING (job_id)
                 WHERE c.canary_id = ?1 AND j.state = 'queued'
                   AND ((?2 AND j.canary_kind = 'draft_probe' AND j.capability = 'lean4:l1-draft')
                     OR (?2 AND j.canary_kind = 'formal_probe' AND j.capability = 'lean4:l1')
                     OR (NOT ?2 AND j.canary_kind NOT IN ('draft_probe','formal_probe')
                         AND ((j.capability = 'lean4:l1' AND j.lane_id = 'L1')
                           OR (?3 AND j.capability IN ('lean4:l1','lean4:l1-glue')))))",
                )?
                .query_row(params![id, probe, all_formal], |r| r.get(0))
                .optional()?;
            let Some(job_id) = job_id else {
                return Ok(false);
            };
            super::end_canary(conn, job_id, now)?;
            Ok(true)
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
