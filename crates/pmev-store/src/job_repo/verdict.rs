//! Signed receipts, central completion and disputed evidence.

use super::queries::parse_envelope;
use super::submit::apply_report;
use super::transitions::{conclude, requeue, Charge, RequeueOrder};
use super::validation::check_detail;
use super::{
    check_lease, release_lease, settle, Bar, CompletionStatus, Held, LeaseState, Reported,
    SubmitOutcome, Verdict, WorkerReport, MAX_RECEIPT_BYTES, NEVER,
};
use crate::convert::{check, int};
use crate::dag_repo::{DAG_CAPABILITY, DAG_MODULE_CAPABILITY};
use crate::db::{Durability, Store, WriterCtx};
use crate::error::{Result, StoreError};
use crate::quorum_repo::has_quorum;
use pmev_contract::edge_v2::LeaseRef;
use pmev_contract::pm_v1::{
    is_valid_identifier, is_valid_sha256_hex, DraftResult, FailureClass, InternalJobState, Outcome,
    Receipt, SignedReceipt,
};
use rusqlite::{params, Connection};
use std::collections::BTreeMap;

fn check_signed(signed: &SignedReceipt) -> Result<()> {
    check(
        signed.payload.len() <= MAX_RECEIPT_BYTES,
        "receipt too large",
    )?;
    check(is_valid_sha256_hex(&signed.mac), "invalid mac")?;
    check(
        signed.kid.as_deref().is_none_or(is_valid_identifier),
        "invalid kid",
    )
}

/// Parse the signed payload and check that it is the receipt for this lease.
pub(crate) fn check_receipt(held: &Held, signed: &SignedReceipt) -> Result<Receipt> {
    let receipt: Receipt = serde_json::from_str(&signed.payload)
        .map_err(|_| StoreError::Invalid("signed payload is not a receipt"))?;
    // A `Value` would lose the key order if some crate enabled `preserve_order`.
    let canonical = serde_json::from_str::<BTreeMap<String, serde_json::Value>>(&signed.payload)
        .and_then(|fields| serde_json::to_string(&fields));
    check(
        canonical.is_ok_and(|text| text == signed.payload),
        "signed payload is not canonical",
    )?;
    check(receipt.validate().is_ok(), "invalid receipt")?;
    check(
        receipt.matches_request(&parse_envelope(&held.envelope)?)
            && receipt.lease_id == held.lease.lease_id
            && receipt.epoch == held.lease.epoch
            && receipt.attempt == held.lease.attempt
            && receipt.attempt == held.attempts,
        "receipt does not match the lease",
    )?;
    Ok(receipt)
}

/// Settle an active central lease after checking the receipt against its job.
fn record_verdict(
    conn: &Connection,
    ctx: &mut WriterCtx,
    held: &Held,
    signed: &SignedReceipt,
    decision_id: Option<&str>,
    now: i64,
) -> Result<CompletionStatus> {
    let receipt = check_receipt(held, signed)?;
    if let Some(id) = decision_id {
        let diagnostic: Option<String> = conn
            .prepare_cached("SELECT reported_detail FROM job_leases WHERE lease_id = ?1")?
            .query_row([&held.lease.lease_id], |row| row.get(0))?;
        let expected = pmev_contract::pm_v1::decision_detail(id, diagnostic.as_deref());
        if expected.is_none()
            || receipt.detail != expected
            || Some(receipt.outcome) != held.reported_outcome
        {
            return Err(StoreError::VerdictNotPermitted("wrong formal decision"));
        }
    }
    let result = DraftResult {
        outcome: receipt.outcome,
        failure_class: receipt.failure_class,
        detail: receipt.detail,
        worker_id: held.worker_id.clone(),
    };
    match result.outcome {
        Outcome::NotRun => return Err(StoreError::VerdictNotPermitted("not_run settles nothing")),
        Outcome::Passed if held.capability == DAG_CAPABILITY => {
            return Err(StoreError::VerdictNotPermitted(
                "use complete_dag_passed with a closure certificate",
            ))
        }
        Outcome::Passed if held.reported_outcome != Some(Outcome::Passed) => {
            return Err(StoreError::VerdictNotPermitted(
                "no certificate was submitted",
            ))
        }
        Outcome::Passed | Outcome::Failed if has_quorum(conn, &held.lease.lease_id)? => {
            return Err(StoreError::VerdictNotPermitted("a quorum proves nothing"))
        }
        _ => {}
    }
    conn.prepare_cached("UPDATE job_leases SET released_at_ms = ?2 WHERE lease_id = ?1")?
        .execute(params![held.lease.lease_id, now])?;
    settle(
        conn,
        ctx,
        held,
        InternalJobState::Completed,
        &result,
        Some(signed),
        now,
    )?;
    Ok(CompletionStatus::Completed)
}

impl Store {
    /// Record the final verdict of a job in `verifying_central`, together with its
    /// signed receipt, in one synced transaction. A completed job never changes; the
    /// same receipt again answers `Replayed`, another one `AlreadySettled`.
    ///
    /// `worker_id` is the worker holding the lease. The receipt may name another one,
    /// because specialized lanes report a canonical worker. Once a quorum was opened on
    /// the lease, only `infra_fault` is accepted. Nothing is accepted for `lean4:dag-module`
    /// until the DAG lanes are enabled.
    pub fn complete(
        &self,
        lease: &LeaseRef,
        worker_id: &str,
        verdict: Verdict,
        now_ms: u64,
    ) -> Result<CompletionStatus> {
        self.complete_with_sidecar(lease, worker_id, verdict, now_ms, |_| Ok(()))
    }

    /// Same as `complete`, with a small, synchronous receipt sidecar write
    /// before commit. Never invoke the writer on a stale or settled lease.
    /// The callback may not reenter this store or perform network I/O.
    pub fn complete_with_sidecar(
        &self,
        lease: &LeaseRef,
        worker_id: &str,
        verdict: Verdict,
        now_ms: u64,
        persist: impl FnOnce(&SignedReceipt) -> Result<()> + Send + 'static,
    ) -> Result<CompletionStatus> {
        check_lease(lease, worker_id)?;
        let Verdict::Signed(signed) = verdict;
        check_signed(&signed)?;
        let now = int(now_ms)?;
        let (lease, worker_id) = (lease.clone(), worker_id.to_owned());
        self.write(Durability::Full, move |conn, ctx| {
            let held = Held::fenced(conn, &lease, &worker_id)?;
            if held.capability == DAG_MODULE_CAPABILITY {
                return Err(StoreError::VerdictNotPermitted(
                    "modules of a dag are not signed yet",
                ));
            }
            if held.state == InternalJobState::Completed {
                return replay_completion(conn, &held, &signed);
            }
            held.check_awaiting_verdict()?;
            let decision = if crate::formal_repo::is_pilot(conn, held.job_id)? {
                // No generic completion of a pilot pass. A rejection must be
                // from a new center run with its own Host-approved lease.
                match held.reported_outcome {
                    Some(Outcome::Failed) if held.trusted => {
                        let id = crate::formal_repo::approve_certificate(conn, &held, None)?;
                        Some(id.ok_or(StoreError::VerdictNotPermitted("missing formal decision"))?)
                    }
                    Some(Outcome::InfraFault)
                        if !crate::formal_repo::frozen(conn, &held)?
                            && check_receipt(&held, &signed)?.outcome == Outcome::InfraFault =>
                    {
                        None
                    }
                    _ => {
                        return Err(StoreError::VerdictNotPermitted(
                            "pilot verdict needs review",
                        ))
                    }
                }
            } else {
                None
            };
            let status = record_verdict(conn, ctx, &held, &signed, decision.as_deref(), now)?;
            persist(&signed)?;
            Ok(status)
        })
    }

    /// Issue a receipt for a centrally reviewed certificate only while this exact
    /// lease and digest still await review. A late review cannot replace a newer
    /// receipt sidecar. Settled jobs return `AlreadySettled` without calling `issue`.
    ///
    /// `issue` runs inside the writer transaction. Limit it to signing and local
    /// sidecar persistence, and never call back into the store. A failed commit can
    /// leave a sidecar, so a retry must be able to replace it.
    pub fn complete_certificate(
        &self,
        lease: &LeaseRef,
        worker_id: &str,
        kproof_sha256: &str,
        now_ms: u64,
        issue: impl FnOnce() -> Result<SignedReceipt> + Send + 'static,
    ) -> Result<CompletionStatus> {
        check_lease(lease, worker_id)?;
        check(is_valid_sha256_hex(kproof_sha256), "invalid kproof sha256")?;
        let now = int(now_ms)?;
        let (lease, worker_id) = (lease.clone(), worker_id.to_owned());
        let digest = kproof_sha256.to_owned();
        self.write(Durability::Full, move |conn, ctx| {
            let held = Held::fenced(conn, &lease, &worker_id)?;
            if held.state == InternalJobState::Completed {
                return Err(StoreError::AlreadySettled);
            }
            held.check_certificate()?;
            if !held.is_formal()
                || held.capability == DAG_CAPABILITY
                || held.capability == DAG_MODULE_CAPABILITY
                || has_quorum(conn, &lease.lease_id)?
            {
                return Err(StoreError::VerdictNotPermitted("not a central certificate"));
            }
            let matches: bool = conn
                .prepare_cached("SELECT kproof_sha256 IS ?2 FROM job_leases WHERE lease_id = ?1")?
                .query_row(params![lease.lease_id, digest], |r| r.get(0))?;
            if !matches {
                return Err(StoreError::StaleLease("certificate does not match"));
            }
            let decision = if crate::formal_repo::is_pilot(conn, held.job_id)? {
                let id = crate::formal_repo::approve_certificate(conn, &held, Some(&digest))?;
                Some(id.ok_or(StoreError::VerdictNotPermitted("missing formal decision"))?)
            } else {
                None
            };
            let signed = issue()?;
            check_signed(&signed)?;
            record_verdict(conn, ctx, &held, &signed, decision.as_deref(), now)
        })
    }

    /// Members must not refute this job on their own, see decision D41. Call before
    /// `submit` of a failure if a machine of the center is there that can run the job.
    /// Once enough members agree, only such a machine (`ClaimFilter::trusted`) can claim
    /// it, and its result decides. Not undone when that machine goes away: the job then
    /// waits until its limit and ends as `infra_fault/environment`.
    pub fn let_center_confirm_failure(&self, lane_id: &str, request_id: &str) -> Result<()> {
        let (lane_id, request_id) = (lane_id.to_owned(), request_id.to_owned());
        self.write(Durability::Normal, move |conn, _| {
            let found = conn
                .prepare_cached(
                    "UPDATE jobs SET center_confirms = 1 WHERE lane_id = ?1 AND request_id = ?2",
                )?
                .execute(params![lane_id, request_id])?;
            if found == 0 {
                return Err(StoreError::UnknownJob);
            }
            Ok(())
        })
    }

    /// The center cannot decide about a certificate, or its kernels disagree, see
    /// decisions D34 and D40. Counts as a fault of the node, so its member has to wait and
    /// pays one attempt at most, but is not barred for good. The job goes on with others.
    /// It ends, and the answer is `NeedsReceipt`, only if that happened to a certificate of
    /// another member as well, or on the last try of a machine of the center.
    pub fn dispute_evidence(
        &self,
        lease: &LeaseRef,
        worker_id: &str,
        detail: &str,
        now_ms: u64,
    ) -> Result<SubmitOutcome> {
        check_lease(lease, worker_id)?;
        check_detail(Some(detail))?;
        let now = int(now_ms)?;
        let (lease, worker_id, detail) = (lease.clone(), worker_id.to_owned(), detail.to_owned());
        self.write(Durability::Full, move |conn, ctx| {
            let held = Held::with_certificate(conn, &lease, &worker_id)?;
            if crate::formal_repo::is_pilot(conn, held.job_id)? {
                if crate::formal_repo::frozen(conn, &held)? {
                    return Err(StoreError::VerdictNotPermitted("formal decision pending"));
                }
                if !held.trusted {
                    return super::submit::retry_at_center(conn, &held, Some(&detail), now);
                }
                conn.prepare_cached("UPDATE jobs SET center_only = 1 WHERE job_id = ?1")?
                    .execute([held.job_id])?;
            }
            conn.prepare_cached("UPDATE job_leases SET disputed = 1 WHERE lease_id = ?1")?
                .execute([&held.lease.lease_id])?;
            let others: bool = conn
                .prepare_cached(
                    "SELECT EXISTS (SELECT 1 FROM job_leases WHERE job_id = ?1 AND disputed
                        AND member_id <> ?2 COLLATE NOCASE)",
                )?
                .query_row(params![held.job_id, held.member_id], |r| r.get(0))?;
            if others {
                held.blame(conn)?;
                let reported = Reported {
                    outcome: Some(Outcome::InfraFault),
                    failure_class: Some(FailureClass::Environment),
                    detail: Some(&detail),
                };
                return conclude(conn, ctx, &held, &reported, now);
            }
            let report = WorkerReport::InfraFault {
                failure_class: FailureClass::Environment,
                detail: Some(detail),
            };
            apply_report(conn, ctx, &held, &report, now)
        })
    }

    /// The certificate of a job in `verifying_central` proves nothing: it is damaged or
    /// forged. That does not refute the statement, so the job goes back to the queue at
    /// no cost, and this member never gets it again. Not for trouble of the center
    /// itself: then try again later with `begin_verification`.
    pub fn reject_evidence(
        &self,
        lease: &LeaseRef,
        worker_id: &str,
        detail: &str,
        now_ms: u64,
    ) -> Result<()> {
        self.reject_certificate(lease, worker_id, detail, false, now_ms)
    }

    /// Like `reject_evidence`, and from now on only a machine of the center
    /// (`ClaimFilter::trusted`) can claim the job, whose result decides. For the second
    /// member with a worthless certificate, if such a machine is there, see decision D41.
    pub fn reject_evidence_for_center(
        &self,
        lease: &LeaseRef,
        worker_id: &str,
        detail: &str,
        now_ms: u64,
    ) -> Result<()> {
        self.reject_certificate(lease, worker_id, detail, true, now_ms)
    }

    fn reject_certificate(
        &self,
        lease: &LeaseRef,
        worker_id: &str,
        detail: &str,
        for_center: bool,
        now_ms: u64,
    ) -> Result<()> {
        check_lease(lease, worker_id)?;
        check_detail(Some(detail))?;
        let now = int(now_ms)?;
        let (lease, worker_id, detail) = (lease.clone(), worker_id.to_owned(), detail.to_owned());
        self.write(Durability::Full, move |conn, _| {
            let held = Held::awaiting_verdict(conn, &lease, &worker_id)?;
            let pilot = crate::formal_repo::is_pilot(conn, held.job_id)?;
            if pilot && crate::formal_repo::frozen(conn, &held)? {
                return Err(StoreError::VerdictNotPermitted("formal decision pending"));
            }
            let reported = Reported {
                outcome: Some(Outcome::InfraFault),
                failure_class: Some(FailureClass::Environment),
                detail: Some(&detail),
            };
            release_lease(
                conn,
                &held,
                LeaseState::Faulted,
                Bar::Member(NEVER),
                &reported,
                now,
            )?;
            // Unified anti-forgery blame: mark `fault = 1` on confirmed invalid/forged
            // certificate rejections so hybrid Byzantine attackers cannot split sabotage
            // across `faults < 5` and `invalid_certificates < 3` buckets. The job itself
            // keeps `Charge::GiveBack` below and loses zero attempts; center infra errors
            // take `postpone_verification` instead of `reject_evidence`.
            let _ = held.blame(conn)?;
            conn.prepare_cached(
                "UPDATE job_leases SET evidence_rejected_at_ms = ?2 WHERE lease_id = ?1",
            )?
            .execute(params![held.lease.lease_id, now])?;
            if for_center || pilot {
                conn.prepare_cached("UPDATE jobs SET center_only = 1 WHERE job_id = ?1")?
                    .execute([held.job_id])?;
            }
            requeue(conn, &held, Charge::GiveBack, RequeueOrder::Preserve, now).map(drop)
        })
    }
}

pub(crate) fn replay_completion(
    conn: &Connection,
    held: &Held,
    signed: &SignedReceipt,
) -> Result<CompletionStatus> {
    let (lease_id, payload): (Option<String>, Option<String>) = conn
        .prepare_cached("SELECT winner_lease_id, signed_payload FROM jobs WHERE job_id = ?1")?
        .query_row([held.job_id], |r| Ok((r.get(0)?, r.get(1)?)))?;
    // The MAC may differ after a key rotation; the recorded one stays.
    if lease_id.as_deref() == Some(&held.lease.lease_id)
        && payload.as_deref() == Some(&signed.payload)
    {
        Ok(CompletionStatus::Replayed)
    } else {
        Err(StoreError::AlreadySettled)
    }
}
