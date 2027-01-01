//! Pending certificates and central verification attempts.

use super::queries::optional_enum;
use super::transitions::conclude;
use super::validation::check_detail;
use super::{
    check_lease, lease_from_row, CentralAttempt, Held, PendingVerification, Reported,
    SubmitOutcome, LEASE_COLUMNS,
};
use crate::convert::{check, int, parse_enum, small, uint};
use crate::db::{Durability, Store};
use crate::error::Result;
use pmev_contract::edge_v2::LeaseRef;
use pmev_contract::pm_v1::{is_valid_sha256_hex, FailureClass, Outcome};
use rusqlite::params;

pub(super) fn pending_verifications_sql() -> String {
    format!(
        "SELECT {LEASE_COLUMNS}, j.lane_id, l.reported_outcome,
                l.reported_failure_class, l.reported_detail, l.kproof_sha256,
                j.verification_mode,
                EXISTS (SELECT 1 FROM quorums q WHERE q.lease_id = l.lease_id),
                l.kproof_size_bytes
         FROM job_leases l JOIN jobs j USING (job_id)
         WHERE l.released_at_ms IS NULL AND l.lease_state = 'submitted'
           AND l.reported_outcome IS NOT NULL
           AND j.canary_kind IS NULL AND l.lease_id > ?1
         ORDER BY l.lease_id LIMIT ?2"
    )
}

impl Store {
    /// At most one unresolved decision per callback. Advance the cursor even
    /// on transport failure so a broken order cannot starve the next one.
    pub fn next_formal_decision(
        &self,
        after: Option<&str>,
    ) -> Result<Option<(String, super::JobLease, Option<String>)>> {
        self.read(|conn| {
            if !crate::formal_repo::enabled(conn)? {
                return Ok(None);
            }
            let mut stmt = conn.prepare_cached(&format!(
                "SELECT {LEASE_COLUMNS}, j.lane_id, d.digest
                 FROM formal_decisions d JOIN job_leases l USING(lease_id)
                 JOIN jobs j USING(job_id)
                 WHERE d.decision_id IS NULL AND NOT d.denied
                   AND d.lease_id > ?1 AND l.released_at_ms IS NULL
                   AND l.lease_state = 'submitted' AND j.state = 'verifying_central'
                 ORDER BY d.lease_id LIMIT 1"
            ))?;
            let mut rows = stmt.query([after.unwrap_or("")])?;
            rows.next()?
                .map(|r| Ok((r.get(7)?, lease_from_row(r)?, r.get(8)?)))
                .transpose()
        })
    }

    /// Call right before each check of a submitted certificate, when the kernel is ready
    /// to take it. Counted before the work, so a certificate that brings the center down
    /// is counted too. After `max_central_attempts` the answer is `GaveUp` and nothing
    /// changes: hand the job to another member with `dispute_evidence`.
    pub fn begin_verification(
        &self,
        lease: &LeaseRef,
        worker_id: &str,
        now_ms: u64,
    ) -> Result<CentralAttempt> {
        check_lease(lease, worker_id)?;
        int(now_ms)?;
        let (lease, worker_id) = (lease.clone(), worker_id.to_owned());
        self.write(Durability::Full, move |conn, ctx| {
            let held = Held::with_certificate(conn, &lease, &worker_id)?;
            // Recovery of an uncertain Host decision is not a fresh attempt.
            // Re-run proof checks before completing the identical decision.
            if crate::formal_repo::frozen(conn, &held)? {
                return Ok(CentralAttempt::Begun {
                    number: held.central_attempts.max(1),
                });
            }
            if held.central_attempts >= ctx.max_central_attempts {
                return Ok(CentralAttempt::GaveUp);
            }
            let number = held.central_attempts + 1;
            held.set_central_attempts(conn, number)?;
            Ok(CentralAttempt::Begun { number })
        })
    }

    /// The center could not check a certificate for reasons of its own. Takes back the
    /// count of the last `begin_verification`. The certificate stays where it is, for
    /// another try, and the answer is `None`. Past the limit for the whole job, the job
    /// ends as `infra_fault/environment` instead and needs a receipt. Neither is held
    /// against the member.
    pub fn postpone_verification(
        &self,
        lease: &LeaseRef,
        worker_id: &str,
        detail: &str,
        now_ms: u64,
    ) -> Result<Option<SubmitOutcome>> {
        check_lease(lease, worker_id)?;
        check_detail(Some(detail))?;
        let now = int(now_ms)?;
        let (lease, worker_id, detail) = (lease.clone(), worker_id.to_owned(), detail.to_owned());
        self.write(Durability::Full, move |conn, ctx| {
            let held = Held::with_certificate(conn, &lease, &worker_id)?;
            if crate::formal_repo::frozen(conn, &held)? {
                return Ok(None);
            }
            held.set_central_attempts(conn, held.central_attempts.saturating_sub(1))?;
            if held.give_up_at_ms.is_none_or(|at| now < at) {
                return Ok(None);
            }
            let reported = Reported {
                outcome: Some(Outcome::InfraFault),
                failure_class: Some(FailureClass::Environment),
                detail: Some(&detail),
            };
            conclude(conn, ctx, &held, &reported, now).map(Some)
        })
    }

    /// How many certificates of this member the center found worthless since the given
    /// time, that is, calls of `reject_evidence`. For limits and alarms.
    pub fn invalid_certificates(&self, member_id: &str, since_ms: u64) -> Result<u32> {
        let since = int(since_ms)?;
        self.read_single(|conn| {
            let count = conn
                .prepare_cached(
                    "SELECT COUNT(*) FROM job_leases
                     WHERE member_id = ?1 COLLATE NOCASE AND evidence_rejected_at_ms >= ?2",
                )?
                .query_row(params![member_id, since], |r| r.get(0))?;
            Ok(small(count))
        })
    }

    /// How many unverified `.kproof` certificates submitted by this member are currently
    /// waiting for central review. Backed by partial index
    /// `idx_leases_member_pending_certs` (zero table scan, zero `TEMP B-TREE`).
    pub fn pending_certificates(&self, member_id: &str) -> Result<u32> {
        self.read(|conn| {
            let count = conn
                .prepare_cached(
                    "SELECT COUNT(*) FROM job_leases
                     WHERE released_at_ms IS NULL
                       AND lease_state = 'submitted'
                       AND kproof_sha256 IS NOT NULL
                       AND member_id = ?1 COLLATE NOCASE",
                )?
                .query_row([member_id], |r| r.get(0))?;
            Ok(small(count))
        })
    }

    /// Whether this member has at least `min_accepted` centrally-verified, settled formal
    /// `.kproof` certificates accepted since `since_ms` (excluding drafts, canaries,
    /// pending/unverified certs, faults, disputes, and rejected evidence).
    ///
    /// Uses `EXISTS (... ORDER BY l.started_at_ms DESC LIMIT 1 OFFSET min_accepted - 1)`
    /// walking existing index `idx_leases_member_runs (member_id COLLATE NOCASE, started_at_ms)`
    /// backwards: zero new SQL migrations, zero table `SCAN`, zero `TEMP B-TREE`, and
    /// `O(min_accepted)` work (`~5–11 us` on 50k rows even for mega-donors).
    pub fn has_verified_accepted_certificates(
        &self,
        member_id: &str,
        since_ms: u64,
        min_accepted: u32,
    ) -> Result<bool> {
        if min_accepted == 0 {
            return Ok(true);
        }
        let since = int(since_ms)?;
        let offset = i64::from(min_accepted - 1);
        self.read_single(|conn| {
            let ok: bool = conn
                .prepare_cached(
                    "SELECT EXISTS (
                         SELECT 1
                         FROM job_leases l
                         JOIN jobs j USING (job_id)
                         WHERE l.member_id = ?1 COLLATE NOCASE
                           AND l.started_at_ms >= ?2
                           AND l.lease_state = 'submitted'
                           AND l.reported_outcome = 'passed'
                           AND l.kproof_sha256 IS NOT NULL
                           AND l.released_at_ms IS NOT NULL
                           AND l.evidence_rejected_at_ms IS NULL
                           AND l.fault = 0
                           AND l.disputed = 0
                           AND j.state = 'completed'
                           AND j.outcome = 'passed'
                           AND j.winner_lease_id = l.lease_id
                           AND j.canary_kind IS NULL
                           AND j.capability <> 'lean4:l1-draft'
                         ORDER BY l.started_at_ms DESC
                         LIMIT 1 OFFSET ?3
                     )",
                )?
                .query_row(params![member_id, since, offset], |r| r.get(0))?;
            Ok(ok)
        })
    }

    /// Real jobs in `verifying_central` by ascending lease ID, after the one given. Go
    /// through all pages, or certificates still being checked hide verdicts that only
    /// lack a signature. These jobs wait as long as it takes; nothing needs extending.
    /// A formal admission exam requires the same immutable certificate until
    /// judgement. It never enters the business signing queue.
    pub fn certificate_is_needed(&self, sha256: &str) -> Result<bool> {
        check(is_valid_sha256_hex(sha256), "invalid kproof digest")?;
        let sha256 = sha256.to_owned();
        self.read_single(move |conn| {
            let needed: bool = conn
                .prepare_cached(
                    "SELECT EXISTS (
                         SELECT 1 FROM job_leases l JOIN jobs j USING (job_id)
                         WHERE l.released_at_ms IS NULL AND l.lease_state = 'submitted'
                           AND l.reported_outcome IS NOT NULL
                           AND (j.canary_kind IS NULL OR j.canary_kind = 'formal_probe')
                           AND l.kproof_sha256 = ?1
                     )",
                )?
                .query_row([&sha256], |r| r.get(0))?;
            Ok(needed)
        })
    }

    pub fn pending_verifications(
        &self,
        after: Option<&str>,
        limit: u32,
    ) -> Result<Vec<PendingVerification>> {
        self.read(|conn| {
            let mut stmt = conn.prepare_cached(&pending_verifications_sql())?;
            let mut rows = stmt.query(params![after.unwrap_or(""), limit])?;
            let mut out = Vec::new();
            while let Some(r) = rows.next()? {
                out.push(PendingVerification {
                    lease: lease_from_row(r)?,
                    lane_id: r.get(7)?,
                    reported_outcome: parse_enum(r.get(8)?)?,
                    reported_failure_class: optional_enum(r.get(9)?)?,
                    reported_detail: r.get(10)?,
                    kproof_sha256: r.get(11)?,
                    kproof_size_bytes: r.get::<_, Option<i64>>(14)?.map(uint),
                    mode: parse_enum(r.get(12)?)?,
                    has_quorum: r.get(13)?,
                });
            }
            Ok(out)
        })
    }
}
