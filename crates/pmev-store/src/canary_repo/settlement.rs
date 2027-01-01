//! Withdrawal, report settlement and quarantine reversal.

use super::{end_canary, ReportedCanary, RescindOutcome};
use crate::{
    convert::{check, enum_text, int, parse_enum, small, uint},
    db::{Durability, Store, WriterCtx},
    error::{Result, StoreError},
    job_repo::{release_lease, settle, Bar, Held, LeaseState, Reported},
    worker_repo::{check_order, quarantine, QuarantineOrder, WorkerTrust},
};
use pmev_contract::{
    edge_v2::{LeaseRef, TrustState},
    pm_v1::{DraftResult, FailureClass, InternalJobState, Outcome, DRAFT_CAPABILITY},
};
use rusqlite::{params, Connection, OptionalExtension};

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

pub(super) enum Assessment {
    Formal,
    FormalProbe,
    DraftProbe,
}

/// Close both the job and its submitted lease inside the transaction that
/// applies the judgement. Refuse to send evidence to the other ledger.
pub(super) fn finish_report(
    conn: &Connection,
    ctx: &mut WriterCtx,
    canary_id: &str,
    now: i64,
    assessment: Assessment,
) -> Result<Option<Held>> {
    let (_, state, held) = locate(conn, canary_id)?;
    if is_settled(state) {
        return Ok(None);
    }
    let held = held
        .filter(|_| state == InternalJobState::VerifyingCentral)
        .ok_or(StoreError::VerdictNotPermitted("canary has no result yet"))?;
    let matches = match assessment {
        Assessment::Formal | Assessment::FormalProbe => {
            !held.is_draft()
                && held.capability != DRAFT_CAPABILITY
                && conn
                    .prepare_cached(
                        "SELECT canary_kind = 'formal_probe' FROM jobs WHERE job_id = ?1",
                    )?
                    .query_row([held.job_id], |r| r.get::<_, bool>(0))?
                    == matches!(assessment, Assessment::FormalProbe)
        }
        Assessment::DraftProbe => {
            held.is_draft()
                && held.capability == DRAFT_CAPABILITY
                && conn
                    .prepare_cached(
                        "SELECT canary_kind = 'draft_probe' FROM jobs WHERE job_id = ?1",
                    )?
                    .query_row([held.job_id], |r| r.get::<_, bool>(0))?
        }
    };
    if !matches {
        return Err(StoreError::VerdictNotPermitted("wrong canary assessment"));
    }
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
    Ok(Some(held))
}

impl Store {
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

    /// Backlog by environment, including environments without a checker.
    /// Read no record bodies or worker identifiers.
    pub fn pending_canary_counts(&self) -> Result<Vec<(String, u64)>> {
        self.read(|conn| {
            let mut stmt = conn.prepare_cached(
                "SELECT j.environment_id, count(*)
                 FROM job_leases l INDEXED BY idx_leases_one_active
                 JOIN jobs j USING (job_id)
                 WHERE l.released_at_ms IS NULL AND l.lease_state = 'submitted'
                   AND j.canary_kind IS NOT NULL
                 GROUP BY j.environment_id ORDER BY j.environment_id",
            )?;
            let rows = stmt.query_map([], |r| Ok((r.get(0)?, uint(r.get(1)?))))?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
    }

    /// Pending reports in lease order. They survive restarts and never expire.
    pub fn reported_canaries(&self, limit: u32) -> Result<Vec<ReportedCanary>> {
        self.report_page(None, limit, 0)
    }

    /// Interleave groups of the same environment and assessment, oldest
    /// submission first within each. Only consider attached checkers. The
    /// cursor skips that many entries in the current queue, wrapping once to
    /// fill the page without duplicates. A stuck judgement need not block
    /// its own group. A restart can safely begin again at zero.
    pub fn reported_canaries_for(
        &self,
        environments: &[String],
        limit: u32,
        cursor: u64,
    ) -> Result<Vec<ReportedCanary>> {
        if limit == 0 || environments.is_empty() {
            return Ok(Vec::new());
        }
        let environments = serde_json::to_string(environments)
            .map_err(|_| StoreError::Invalid("invalid environments"))?;
        self.report_page(Some(environments), limit, int(cursor)?)
    }

    fn report_page(
        &self,
        environments: Option<String>,
        limit: u32,
        cursor: i64,
    ) -> Result<Vec<ReportedCanary>> {
        self.read(|conn| {
            // hand_to_center stamps updated_at_ms on first submission. Neither
            // a replay nor a delayed judgement touches that pending job.
            // Rank only keys. Fetch the potentially large record after LIMIT.
            let mut stmt = conn.prepare_cached(
                "WITH pending AS (
                    SELECT l.lease_id, j.updated_at_ms,
                           row_number() OVER (
                               PARTITION BY j.environment_id, CASE j.canary_kind
                                  WHEN 'draft_probe' THEN 1 WHEN 'formal_probe' THEN 2 ELSE 0 END
                               ORDER BY j.updated_at_ms, l.lease_id
                           ) AS turn
                    FROM job_leases l INDEXED BY idx_leases_one_active
                    JOIN jobs j USING (job_id)
                    WHERE l.released_at_ms IS NULL AND l.lease_state = 'submitted'
                      AND j.canary_kind IS NOT NULL
                      AND (?1 IS NULL OR j.environment_id IN (SELECT value FROM json_each(?1)))
                 ), ordered AS (
                    SELECT lease_id, count(*) OVER () AS total,
                           row_number() OVER (
                               ORDER BY CASE WHEN ?1 IS NOT NULL THEN turn END,
                                        CASE WHEN ?1 IS NOT NULL THEN updated_at_ms END, lease_id
                           ) AS pos
                    FROM pending
                 ), page AS (
                    SELECT lease_id, pos, pos <= (?2 % total) AS wrapped
                    FROM ordered ORDER BY wrapped, pos LIMIT ?3
                 )
                 SELECT c.canary_id, c.record, l.worker_id, l.member_id, j.lane_id, l.lease_id,
                        j.request_id, l.epoch, l.attempt_no, l.reported_outcome,
                        j.environment_id, j.canary_kind = 'draft_probe', j.updated_at_ms,
                        l.acquired_at_ms, j.canary_kind = 'formal_probe',
                        l.kproof_sha256, l.kproof_size_bytes
                 FROM page JOIN job_leases l USING (lease_id)
                 JOIN jobs j USING (job_id) JOIN canaries c USING (job_id)
                 ORDER BY page.wrapped, page.pos",
            )?;
            let mut rows = stmt.query(params![environments, cursor, limit])?;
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
                    environment_id: r.get(10)?,
                    is_draft_probe: r.get(11)?,
                    submitted_at_ms: uint(r.get(12)?),
                    lease_issued_at_ms: uint(r.get(13)?),
                    is_formal_probe: r.get(14)?,
                    kproof_sha256: r.get(15)?,
                    kproof_size_bytes: r.get::<_, Option<i64>>(16)?.map(uint),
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
            let Some(held) = finish_report(conn, ctx, &canary_id, now, Assessment::Formal)? else {
                return Ok(false);
            };
            let before = WorkerTrust::load(conn, &held.worker_id)?;
            if held.reported_outcome == Some(Outcome::Failed)
                && crate::formal_repo::binding(conn, &held.lease.lease_id)?.is_some()
            {
                // Scoped audits charge only the original lease generation.
                // No positive global trust evidence or account promotion.
                crate::formal_repo::formal_caught(conn, &held)?;
                return Ok(true);
            }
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
}
