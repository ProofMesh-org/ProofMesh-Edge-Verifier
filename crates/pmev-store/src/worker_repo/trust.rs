use super::{find_worker, trust_state, QuarantineOrder, QuarantineReport, WorkerTrust};
use crate::{
    convert::{check, enum_text, int, small, uint},
    db::{Durability, Store},
    error::{Result, StoreError},
    job_repo::revoke_worker_leases,
};
use pmev_contract::{edge_v2::TrustState, pm_v1::is_valid_identifier};
use rusqlite::{params, Connection};

impl WorkerTrust {
    pub(crate) fn load(conn: &Connection, worker_id: &str) -> Result<Self> {
        let w = find_worker(conn, worker_id)?.ok_or(StoreError::UnknownWorker)?;
        Ok(Self {
            state: w.trust_state,
            canary_passed: w.canary_passed,
            canary_failed: w.canary_failed,
            custody_passed: w.custody_passed,
            custody_failed: w.custody_failed,
            spot_audit_passed: w.spot_audit_passed,
            spot_audit_failed: w.spot_audit_failed,
            canary_due: w.canary_due,
            quarantined_by: w.quarantined_by,
        })
    }

    pub(crate) fn save(&self, conn: &Connection, worker_id: &str, before: &Self) -> Result<()> {
        let barred = TrustState::Quarantined;
        check(
            (self.state == barred) == (before.state == barred),
            "quarantine needs its own call",
        )?;
        if self == before {
            return Ok(());
        }
        conn.prepare_cached(
            "UPDATE workers SET trust_state = ?2, canary_passed = ?3, canary_failed = ?4,
                    custody_passed = ?5, custody_failed = ?6, spot_audit_passed = ?7,
                    spot_audit_failed = ?8, canary_due = ?9
             WHERE worker_id = ?1",
        )?
        .execute(params![
            worker_id,
            enum_text(&self.state)?,
            self.canary_passed,
            self.canary_failed,
            self.custody_passed,
            self.custody_failed,
            self.spot_audit_passed,
            self.spot_audit_failed,
            self.canary_due,
        ])?;
        Ok(())
    }
}

pub(crate) fn check_order(order: &QuarantineOrder) -> Result<()> {
    check((1..=1_024).contains(&order.reason.len()), "invalid reason")?;
    check(
        [&order.canary_kind, &order.sample_request_id]
            .into_iter()
            .flatten()
            .all(|id| is_valid_identifier(id)),
        "invalid quarantine details",
    )
}

pub(crate) fn quarantine(
    conn: &Connection,
    ctx: &crate::db::WriterCtx,
    order: &QuarantineOrder,
    canary_id: Option<&str>,
    now: i64,
) -> Result<u32> {
    let id = &order.worker_id;
    if trust_state(conn, id)? == TrustState::Quarantined {
        return Ok(0);
    }
    conn.execute(
        "UPDATE workers SET trust_state = 'quarantined', quarantined_by = ?2 WHERE worker_id = ?1",
        params![id, canary_id],
    )?;
    if ctx.uptime {
        crate::uptime::record(conn, id, now, crate::uptime::Observation::Quarantined)?;
    }
    let revoked = revoke_worker_leases(conn, id, now)?;
    conn.execute(
        "INSERT INTO quarantine_outbox (worker_id, member_id, reason, canary_kind,
            sample_request_id, detected_at_ms, next_retry_at_ms)
         SELECT worker_id, member_id, ?2, ?3, ?4, ?5, ?5 FROM workers WHERE worker_id = ?1",
        params![
            id,
            order.reason,
            order.canary_kind,
            order.sample_request_id,
            now
        ],
    )?;
    Ok(revoked)
}

impl Store {
    /// Read and change the reputation of a worker in one step. `change` runs on the
    /// writer thread and must not call the store. It cannot start or end a quarantine.
    /// Nothing is written if it changes nothing.
    pub fn update_trust<T, F>(&self, worker_id: &str, change: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&mut WorkerTrust) -> T + Send + 'static,
    {
        let worker_id = worker_id.to_owned();
        self.write(Durability::Normal, move |conn, _| {
            let before = WorkerTrust::load(conn, &worker_id)?;
            let mut after = before.clone();
            let value = change(&mut after);
            after.save(conn, &worker_id, &before)?;
            Ok(value)
        })
    }

    /// In one synced transaction: bar the worker from claiming, take back its running
    /// leases without cost to the jobs, void its votes on unfinished jobs, and queue a
    /// report for the host. Returns the number of revoked leases. Does nothing if the
    /// worker is quarantined already.
    pub fn quarantine_worker(&self, order: QuarantineOrder, now_ms: u64) -> Result<u32> {
        check_order(&order)?;
        let now = int(now_ms)?;
        self.write(Durability::Full, move |conn, ctx| {
            quarantine(conn, ctx, &order, None, now)
        })
    }

    /// Lift a quarantine. The worker starts over in probation.
    pub fn release_quarantine(&self, worker_id: &str) -> Result<bool> {
        let worker_id = worker_id.to_owned();
        self.write(Durability::Full, move |conn, _| {
            Ok(conn.execute(
                "UPDATE workers SET trust_state = 'probation', quarantined_by = NULL, canary_due = 1
                 WHERE worker_id = ?1 AND trust_state = 'quarantined'",
                [worker_id],
            )? == 1)
        })
    }

    /// Undelivered quarantine reports whose retry time has come.
    pub fn due_quarantine_reports(&self, now_ms: u64, limit: u32) -> Result<Vec<QuarantineReport>> {
        let now = int(now_ms)?;
        self.read(|conn| {
            let mut stmt = conn.prepare_cached(
                "SELECT report_id, worker_id, member_id, reason, canary_kind, sample_request_id,
                        detected_at_ms, attempts
                 FROM quarantine_outbox WHERE done_at_ms IS NULL AND next_retry_at_ms <= ?1
                 ORDER BY next_retry_at_ms LIMIT ?2",
            )?;
            let rows = stmt.query_map(params![now, limit], |r| {
                Ok(QuarantineReport {
                    report_id: r.get(0)?,
                    worker_id: r.get(1)?,
                    member_id: r.get(2)?,
                    reason: r.get(3)?,
                    canary_kind: r.get(4)?,
                    sample_request_id: r.get(5)?,
                    detected_at_ms: uint(r.get(6)?),
                    attempts: small(r.get(7)?),
                })
            })?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
    }

    /// The host accepted the report. Returns false if it was done already.
    pub fn quarantine_report_done(&self, report_id: i64, now_ms: u64) -> Result<bool> {
        let now = int(now_ms)?;
        self.write(Durability::Normal, move |conn, _| {
            Ok(conn.execute(
                "UPDATE quarantine_outbox SET done_at_ms = ?2
                 WHERE report_id = ?1 AND done_at_ms IS NULL",
                [report_id, now],
            )? == 1)
        })
    }

    /// Delivery failed; try again at `next_retry_at_ms`.
    pub fn quarantine_report_failed(&self, report_id: i64, next_retry_at_ms: u64) -> Result<bool> {
        let next = int(next_retry_at_ms)?;
        self.write(Durability::Normal, move |conn, _| {
            Ok(conn.execute(
                "UPDATE quarantine_outbox SET attempts = attempts + 1, next_retry_at_ms = ?2
                 WHERE report_id = ?1 AND done_at_ms IS NULL",
                [report_id, next],
            )? == 1)
        })
    }
}
