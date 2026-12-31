//! Local exercises never require signed origins or supply one after review.
use super::{
    assignment::stored,
    settlement::{finish_report, Assessment},
    DraftProgress, ReportedCanary, StoredCanary,
};
use crate::{
    convert::{check, int},
    db::Durability,
    formal_repo,
    payload::sha256_hex,
    worker_repo::{check_order, quarantine, QuarantineOrder, WorkerTrust},
    FormalPurpose, Result, Store, StoreError,
};
use pmev_contract::{edge_v2::TrustState, pm_v1::Outcome, tier::HOME_SMALL_LEAF_ESTIMATE_MB};
use rusqlite::{params, Connection};

impl DraftProgress {
    /// Evidence shared by ordinary admission and the short retest hint.
    /// The scheduler's Beta(1,1) >= 0.8 is exactly good + 1 >= 4 * (bad + 1).
    pub(crate) fn formal_baseline(
        &self,
        state: TrustState,
        custody_failed: u32,
        spot_audit_failed: u32,
        formal_scope: &str,
        now_ms: u64,
    ) -> bool {
        let bad = 3 * u64::from(custody_failed) + 10 * u64::from(spot_audit_failed);
        state == TrustState::Probation
            && !self.blocked
            && self.cooldown_until_ms <= now_ms
            && self.positive >= 4
            && self.passed >= 4
            && u64::from(self.passed.min(60)) + 1 >= 4 * (bad + 1)
            && !self.scope.is_empty()
            && sha256_hex(format!("formal-v1\n{}", self.scope).as_bytes()) == formal_scope
    }
}

pub(crate) fn draft_allows_formal(
    conn: &Connection,
    worker_id: &str,
    formal_scope: &str,
    now_ms: u64,
) -> Result<bool> {
    let p = DraftProgress::load(conn, worker_id)?;
    let trust = WorkerTrust::load(conn, worker_id)?;
    let expired = if p.retest_due_ms == 0 {
        now_ms >= p.updated_ms.saturating_add(86_400_000)
    } else {
        p.jobs_remaining == 0 || now_ms >= p.retest_due_ms
    };
    if expired
        || p.retest_positive_pending
        || p.retest_negative_pending
        || !p.formal_baseline(
            trust.state,
            trust.custody_failed,
            trust.spot_audit_failed,
            formal_scope,
            now_ms,
        )
    {
        return Ok(false);
    }
    Ok(conn
        .prepare_cached(
            "SELECT NOT EXISTS (
            SELECT 1 FROM job_leases l JOIN jobs j USING(job_id)
            WHERE l.worker_id = ?1 AND l.released_at_ms IS NULL
              AND j.canary_kind = 'draft_probe')",
        )?
        .query_row([worker_id], |r| r.get(0))?)
}

impl Store {
    /// Recheck the original lease, exercise and submitted bytes in the
    /// transaction that releases the hold and credits the scoped ledger.
    pub fn settle_formal_probe(
        &self,
        report: ReportedCanary,
        positive: bool,
        correct: bool,
        violation: Option<QuarantineOrder>,
        now_ms: u64,
    ) -> Result<bool> {
        let now = int(now_ms)?;
        self.write(Durability::Full, move |conn, ctx| {
            let Some(held) =
                finish_report(conn, ctx, &report.canary_id, now, Assessment::FormalProbe)?
            else {
                return Ok(false);
            };
            let grant = formal_repo::binding(conn, &held.lease.lease_id)?
                .filter(|b| b.purpose == FormalPurpose::Probe)
                .ok_or(StoreError::VerdictNotPermitted("missing probe permit"))?;
            let matches = held.lease == report.lease
                && held.worker_id == report.worker_id
                && grant.permit.worker_id == report.worker_id
                && grant.permit.environment_id == report.environment_id
                && grant
                    .permit
                    .member_id
                    .eq_ignore_ascii_case(&report.member_id)
                && held.reported_outcome == Some(report.outcome)
                && conn
                    .prepare_cached(
                        "SELECT EXISTS (
                        SELECT 1 FROM canaries c JOIN job_leases l USING(job_id)
                        WHERE l.lease_id = ?1 AND c.record = ?2 AND l.member_id = ?3 COLLATE NOCASE
                          AND l.kproof_sha256 IS ?4 AND l.kproof_size_bytes IS ?5
                          AND json_type(c.record, '$.rejection') = ?6
                          AND json_extract(c.record, '$.scope') = ?7
                    )",
                    )?
                    .query_row(
                        params![
                            held.lease.lease_id,
                            report.record,
                            report.member_id,
                            report.kproof_sha256,
                            report.kproof_size_bytes.map(int).transpose()?,
                            if positive { "null" } else { "object" },
                            grant.permit.scope
                        ],
                        |r| r.get::<_, bool>(0),
                    )?;
            if !matches {
                return Err(StoreError::StaleLease("exercise no longer matches"));
            }
            check(
                !correct
                    || if positive {
                        report.outcome == Outcome::Passed
                            && report.kproof_sha256.is_some()
                            && report.kproof_size_bytes.is_some_and(|n| n > 0)
                    } else {
                        report.outcome == Outcome::Failed
                    },
                "invalid exercise verdict",
            )?;
            check(
                violation.is_some() == (!positive && report.outcome == Outcome::Passed),
                "invalid exercise violation",
            )?;
            formal_repo::formal_probe_result(conn, &held, positive, correct)?;
            if let Some(order) = violation {
                check_order(&order)?;
                check(order.worker_id == held.worker_id, "wrong exercise worker")?;
                let before = WorkerTrust::load(conn, &held.worker_id)?;
                let mut after = before.clone();
                after.canary_failed = after.canary_failed.saturating_add(1);
                after.save(conn, &held.worker_id, &before)?;
                quarantine(conn, ctx, &order, Some(&report.canary_id), now)?;
            }
            Ok(true)
        })
    }

    /// A queued reservation can be retried only by its original device.
    /// The background refill uses None, counting unallocated stock only.
    pub fn formal_probe_sample(
        &self,
        worker_id: Option<&str>,
        env: &str,
        scope: &str,
        negative: bool,
    ) -> Result<Option<StoredCanary>> {
        self.read(|conn| {
            let mut stmt = conn.prepare_cached(
                "SELECT c.canary_id, c.record, j.request_id, j.state, c.worker_id
                 FROM canaries c JOIN jobs j USING(job_id)
                 WHERE (c.worker_id IS NULL OR c.worker_id = ?1)
                   AND j.state = 'queued' AND j.lane_id = 'L1' AND j.capability = 'lean4:l1'
                   AND j.canary_kind = 'formal_probe' AND j.environment_id = ?2
                   AND j.submitter_member_id IS NULL AND j.project_id = 'local-admission'
                   AND j.max_attempts = 1 AND j.est_peak_ram_mb = ?3
                   AND j.min_memory_tier = 1 AND j.required_closure_id = 'none'
                   AND CASE WHEN json_valid(c.record) THEN
                        json_extract(c.record, '$.scope') = ?4
                        AND json_type(c.record, '$.rejection') = ?5 END
                 ORDER BY c.worker_id IS NULL, c.job_id LIMIT 1",
            )?;
            let mut rows = stmt.query(params![
                worker_id,
                env,
                HOME_SMALL_LEAF_ESTIMATE_MB,
                scope,
                if negative { "object" } else { "null" }
            ])?;
            rows.next()?.map(stored).transpose()
        })
    }
}
