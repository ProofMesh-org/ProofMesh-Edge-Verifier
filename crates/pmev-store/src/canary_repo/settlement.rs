//! Withdrawal, report settlement and quarantine reversal.

use super::{end_canary, ReportedCanary, RescindOutcome};
use crate::{
    convert::{check, enum_text, int, parse_enum, small, uint},
    db::{Durability, Store},
    error::{Result, StoreError},
    job_repo::{release_lease, settle, Bar, Held, LeaseState, Reported},
    worker_repo::{check_order, quarantine, QuarantineOrder, WorkerTrust},
};
use pmev_contract::{
    edge_v2::{LeaseRef, TrustState},
    pm_v1::{DraftResult, FailureClass, InternalJobState, Outcome},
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
}
