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
use crate::{
    convert::{check, enum_text, int, parse_enum, small, uint},
    db::{Durability, Store},
    error::{Result, StoreError},
    job_repo::{
        claimant, insert_job, prepare_job, release_lease, settle, Bar, Held, LeaseState, NewJob,
        Reported,
    },
    payload::MAX_PAYLOAD_BYTES,
    worker_repo::{check_order, quarantine, QuarantineOrder, WorkerTrust},
};
use pmev_contract::{
    edge_v2::{LeaseRef, TrustState},
    pm_v1::{
        is_valid_identifier, DraftResult, FailureClass, InternalJobState, LeanPayload, Outcome,
        DRAFT_CAPABILITY,
    },
};
use rusqlite::{params, Connection, OptionalExtension, Row};

/// The record repeats the source, so allow for it and some metadata.
const MAX_RECORD_BYTES: usize = 2 * MAX_PAYLOAD_BYTES;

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

fn is_settled(state: InternalJobState) -> bool {
    matches!(
        state,
        InternalJobState::Completed | InternalJobState::Exhausted
    )
}

/// Job, state and running lease of a canary.
fn locate(conn: &Connection, canary_id: &str) -> Result<(i64, InternalJobState, Option<Held>)> {
    let (job_id, state, lease_id): (i64, String, Option<String>) = conn
        .prepare_cached(
            "SELECT j.job_id, j.state, l.lease_id FROM canaries c JOIN jobs j USING (job_id)
             LEFT JOIN job_leases l ON l.job_id = j.job_id AND l.released_at_ms IS NULL
             WHERE c.canary_id = ?1",
        )?
        .query_row([canary_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .optional()?
        .ok_or(StoreError::UnknownJob)?;
    let held = match lease_id {
        Some(id) => Held::load(conn, &id)?,
        None => None,
    };
    Ok((job_id, parse_enum(state)?, held))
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

impl Store {
    /// Skip an already known mutation before launching the expensive central checker.
    /// This is a hint only. `insert_canary` still enforces uniqueness in the transaction.
    pub fn canary_content_in_use(&self, content_sha256: &str) -> Result<bool> {
        self.read(|conn| {
            Ok(conn
                .prepare_cached(
                    "SELECT EXISTS (SELECT 1 FROM jobs
                       WHERE SUBSTR(content_sha256, 1, 16) = SUBSTR(?1, 1, 16)
                         AND content_sha256 = ?1)",
                )?
                .query_row([content_sha256], |r| r.get(0))?)
        })
    }

    /// Add a confirmed canary. Returns false, storing nothing, if its canary ID or
    /// content digest is in use anywhere, or its request ID in its lane.
    pub fn insert_canary(&self, new: NewCanary, now_ms: u64) -> Result<bool> {
        let NewCanary {
            canary_id,
            record,
            job,
        } = new;
        check(is_valid_identifier(&canary_id), "invalid canary_id")?;
        check(
            (1..=MAX_RECORD_BYTES).contains(&record.len()),
            "invalid canary record",
        )?;
        check(job.schedule.canary_kind.is_some(), "canary_kind is missing")?;
        let now = int(now_ms)?;
        let (job, bytes) = prepare_job(job)?;
        let _held = self.inner.payloads.hold_one(&job.sha256);
        self.inner.payloads.put(&job.sha256, &bytes)?;
        self.write(Durability::Normal, move |conn, ctx| {
            let taken: bool = conn
                .prepare_cached(
                    "SELECT EXISTS (SELECT 1 FROM canaries WHERE canary_id = ?1)
                         OR EXISTS (SELECT 1 FROM jobs
                                    WHERE SUBSTR(content_sha256, 1, 16) = SUBSTR(?2, 1, 16)
                                      AND content_sha256 = ?2)
                         OR EXISTS (SELECT 1 FROM jobs WHERE lane_id = ?3 AND request_id = ?4)",
                )?
                .query_row(
                    params![
                        canary_id,
                        job.request.content_sha256,
                        job.lane_id,
                        job.request.request_id
                    ],
                    |r| r.get(0),
                )?;
            if taken {
                return Ok(false);
            }
            let job_id = insert_job(conn, ctx, &job, now)?;
            conn.prepare_cached(
                "INSERT INTO canaries (canary_id, job_id, record) VALUES (?1, ?2, ?3)",
            )?
            .execute(params![canary_id, job_id, record])?;
            Ok(true)
        })
    }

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

    /// Withdraw a canary, for example because its environment changed. A running lease
    /// ends and a waiting report is dropped. False if it was finished already.
    pub fn conclude_canary(&self, canary_id: &str, now_ms: u64) -> Result<bool> {
        let now = int(now_ms)?;
        let canary_id = canary_id.to_owned();
        self.write(Durability::Normal, move |conn, _| {
            let (job_id, state, held) = locate(conn, &canary_id)?;
            if is_settled(state) {
                return Ok(false);
            }
            if let Some(held) = held {
                let none = Reported::default();
                release_lease(conn, &held, LeaseState::Revoked, Bar::Nobody, &none, now)?;
            }
            end_canary(conn, job_id, now)?;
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

    /// Canaries with a result to judge, oldest first. They survive restarts and never
    /// expire.
    pub fn reported_canaries(&self, limit: u32) -> Result<Vec<ReportedCanary>> {
        self.read(|conn| {
            let mut stmt = conn.prepare_cached(
                "SELECT c.canary_id, c.record, l.worker_id, l.member_id, j.lane_id, l.lease_id,
                        j.request_id, l.epoch, l.attempt_no, l.reported_outcome
                 FROM job_leases l JOIN jobs j USING (job_id) JOIN canaries c USING (job_id)
                 WHERE l.released_at_ms IS NULL AND l.lease_state = 'submitted'
                 ORDER BY l.lease_id LIMIT ?1",
            )?;
            let mut rows = stmt.query([limit])?;
            let mut out = Vec::new();
            while let Some(r) = rows.next()? {
                out.push(ReportedCanary {
                    canary_id: r.get(0)?,
                    record: r.get(1)?,
                    worker_id: r.get(2)?,
                    member_id: r.get(3)?,
                    lane_id: r.get(4)?,
                    lease: LeaseRef {
                        lease_id: r.get(5)?,
                        request_id: r.get(6)?,
                        epoch: uint(r.get(7)?),
                        attempt: small(r.get(8)?),
                    },
                    outcome: parse_enum(r.get(9)?)?,
                });
            }
            Ok(out)
        })
    }

    /// Judge a reported canary in one synced transaction: finish it, store the trust as
    /// changed by `judge`, and if `judge` returns an order, quarantine the worker as
    /// [`Store::quarantine_worker`] does. Returns false without calling `judge` if the
    /// canary was finished before.
    ///
    /// `judge` runs on the writer thread and must not call the store. Quarantine takes
    /// an order; a state set to `Quarantined` without one is an error.
    pub fn settle_canary<F>(&self, canary_id: &str, now_ms: u64, judge: F) -> Result<bool>
    where
        F: FnOnce(&mut WorkerTrust) -> Option<QuarantineOrder> + Send + 'static,
    {
        let now = int(now_ms)?;
        let canary_id = canary_id.to_owned();
        self.write(Durability::Full, move |conn, ctx| {
            let (_, state, held) = locate(conn, &canary_id)?;
            if is_settled(state) {
                return Ok(false);
            }
            let held = held
                .filter(|_| state == InternalJobState::VerifyingCentral)
                .ok_or(StoreError::VerdictNotPermitted("canary has no result yet"))?;
            let outcome = held
                .reported_outcome
                .ok_or_else(|| StoreError::BadRecord("canary report is missing".into()))?;
            conn.prepare_cached("UPDATE job_leases SET released_at_ms = ?2 WHERE lease_id = ?1")?
                .execute(params![held.lease.lease_id, now])?;
            let verdict = DraftResult {
                outcome,
                failure_class: (outcome == Outcome::Failed).then_some(FailureClass::ProofRejected),
                detail: None,
                worker_id: held.worker_id.clone(),
            };
            let done = InternalJobState::Completed;
            settle(conn, ctx, &held, done, &verdict, None, now)?;

            let before = WorkerTrust::load(conn, &held.worker_id)?;
            let mut after = before.clone();
            let Some(order) = judge(&mut after) else {
                after.save(conn, &held.worker_id, &before)?;
                return Ok(true);
            };
            check_order(&order)?;
            check(
                order.worker_id == held.worker_id,
                "order names another worker",
            )?;
            after.state = before.state;
            after.save(conn, &held.worker_id, &before)?;
            quarantine(conn, ctx, &order, Some(&canary_id), now)?;
            Ok(true)
        })
    }

    /// Undo the quarantine this canary caused, if it is still in force: the worker
    /// starts over in probation with one failure less. The leases and votes it lost
    /// stay lost. `None` if it is not quarantined because of this canary.
    pub fn rescind_quarantine(
        &self,
        worker_id: &str,
        canary_id: &str,
        now_ms: u64,
    ) -> Result<Option<RescindOutcome>> {
        let now = int(now_ms)?;
        let (worker_id, canary_id) = (worker_id.to_owned(), canary_id.to_owned());
        self.write(Durability::Full, move |conn, _| {
            let changed = conn.execute(
                "UPDATE workers SET trust_state = ?3, quarantined_by = NULL, canary_due = 1,
                        canary_failed = MAX(canary_failed - 1, 0)
                 WHERE worker_id = ?1 AND trust_state = 'quarantined' AND quarantined_by = ?2",
                params![worker_id, canary_id, enum_text(&TrustState::Probation)?],
            )?;
            if changed == 0 {
                return Ok(None);
            }
            // The latest report belongs to the quarantine in force.
            let (report_id, host_may_know): (i64, bool) = conn.query_row(
                "SELECT report_id, done_at_ms IS NOT NULL OR attempts > 0 FROM quarantine_outbox
                 WHERE worker_id = ?1 ORDER BY report_id DESC LIMIT 1",
                [&worker_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            conn.execute(
                "UPDATE quarantine_outbox SET done_at_ms = ?2
                 WHERE report_id = ?1 AND done_at_ms IS NULL",
                [report_id, now],
            )?;
            Ok(Some(RescindOutcome { host_may_know }))
        })
    }

    /// Payloads of signed real jobs that passed most recently, submitter included, to forge
    /// canaries from. Unreadable ones are skipped. Center only, in the background: it
    /// may walk through many settled jobs.
    pub fn canary_origins(
        &self,
        lane_id: &str,
        capability: &str,
        environment_id: &str,
        limit: u32,
    ) -> Result<Vec<LeanPayload>> {
        self.canary_origin_batch(lane_id, capability, environment_id, limit)
            .map(|(origins, _)| origins)
    }

    /// Return the formal origins and the number of unreadable payloads in the bounded
    /// sample. This distinguishes an empty draft pilot from damaged local storage.
    pub fn canary_origin_batch(
        &self,
        lane_id: &str,
        capability: &str,
        environment_id: &str,
        limit: u32,
    ) -> Result<(Vec<LeanPayload>, usize)> {
        if capability == DRAFT_CAPABILITY {
            return Ok((Vec::new(), 0));
        }
        // Keeps `prune_settled` from removing the files in between.
        let _held = self.inner.payloads.hold_all();
        let digests: Vec<String> = self.read(|conn| {
            let mut stmt = conn.prepare_cached(
                "SELECT payload_sha256 FROM jobs
                 WHERE state IN ('completed', 'exhausted') AND state = 'completed'
                   AND outcome = 'passed' AND canary_kind IS NULL AND lane_id = ?1
                   AND signed_payload IS NOT NULL AND signed_mac IS NOT NULL
                   AND capability = ?2 AND environment_id = ?3
                 ORDER BY updated_at_ms DESC, job_id DESC LIMIT ?4",
            )?;
            let rows = stmt.query_map(
                params![lane_id, capability, environment_id, limit.min(256)],
                |r| r.get(0),
            )?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })?;
        let origins: Vec<_> = digests
            .iter()
            .filter_map(|sha256| self.parse_payload(sha256).ok())
            .collect();
        let unreadable = digests.len() - origins.len();
        Ok((origins, unreadable))
    }
}
