//! Central leases and verified completion of the parent DAG.

use super::{find_dag, unsettled, DAG_CAPABILITY};
use crate::{
    convert::{check, int},
    db::{Durability, Store},
    error::{Result, StoreError},
    job_repo::{
        center_lease, check_lease, check_receipt, replay_completion, settle, take_back,
        CompletionStatus, Held, JobLease, MAX_RECEIPT_BYTES,
    },
    quorum_repo::has_quorum,
};
use pmev_contract::{
    edge_v2::LeaseRef,
    pm_v1::{
        is_valid_identifier, is_valid_sha256_hex, is_valid_worker_id, DraftResult,
        InternalJobState, Outcome, SignedReceipt,
    },
};
use rusqlite::params;

impl Store {
    /// Take the lease the final receipt of a DAG is signed for; then call `complete`
    /// (for `failed` or `infra_fault`) or [`Store::complete_dag_passed`] (for `passed`
    /// with a verified full-closure certificate digest). Ordinary `complete` refuses
    /// `passed` on a DAG. The lease does not expire. Calling again, for example after a
    /// crash, revokes the previous one and raises the epoch but not the attempt.
    pub fn settle_dag(
        &self,
        lane_id: &str,
        request_id: &str,
        worker_id: &str,
        now_ms: u64,
    ) -> Result<JobLease> {
        check(is_valid_worker_id(worker_id), "invalid worker_id")?;
        let now = int(now_ms)?;
        let (lane_id, request_id, worker_id) = (
            lane_id.to_owned(),
            request_id.to_owned(),
            worker_id.to_owned(),
        );
        self.write(Durability::Full, move |conn, ctx| {
            let (job_id, state) = find_dag(conn, &lane_id, &request_id)?;
            unsettled(state)?;
            take_back(conn, job_id, now)?;
            Ok(center_lease(conn, ctx, job_id, &worker_id, "center", now)?.job_lease())
        })
    }

    /// Record a `passed` verdict for a `lean4:dag-l2` job in `verifying_central`,
    /// gated by a verified full-closure certificate digest (`closure_sha256`, 64
    /// lowercase hex). Ordinary [`Store::complete`] refuses `passed` on `lean4:dag-l2`.
    ///
    /// Replaying the same receipt and `closure_sha256` on the winning lease returns
    /// `CompletionStatus::Replayed`; any other verdict or digest returns
    /// `StoreError::AlreadySettled`.
    pub fn complete_dag_passed(
        &self,
        lease: &LeaseRef,
        worker_id: &str,
        signed: SignedReceipt,
        closure_sha256: &str,
        now_ms: u64,
    ) -> Result<CompletionStatus> {
        check_lease(lease, worker_id)?;
        check(
            is_valid_sha256_hex(closure_sha256),
            "invalid closure_sha256",
        )?;
        check(
            signed.payload.len() <= MAX_RECEIPT_BYTES,
            "receipt too large",
        )?;
        check(is_valid_sha256_hex(&signed.mac), "invalid mac")?;
        check(
            signed.kid.as_deref().is_none_or(is_valid_identifier),
            "invalid kid",
        )?;
        let now = int(now_ms)?;
        let (lease, worker_id, closure_sha256) = (
            lease.clone(),
            worker_id.to_owned(),
            closure_sha256.to_owned(),
        );
        self.write(Durability::Full, move |conn, ctx| {
            let held = Held::fenced(conn, &lease, &worker_id)?;
            let is_dag: bool = held.capability == DAG_CAPABILITY
                && !held.canary
                && conn
                    .prepare_cached("SELECT EXISTS (SELECT 1 FROM dags WHERE job_id = ?1)")?
                    .query_row([held.job_id], |r| r.get(0))?;
            if !is_dag {
                return Err(StoreError::VerdictNotPermitted("job is not a dag"));
            }
            if held.state == InternalJobState::Completed {
                let status = replay_completion(conn, &held, &signed)?;
                let recorded: Option<String> = conn
                    .prepare_cached("SELECT kproof_sha256 FROM job_leases WHERE lease_id = ?1")?
                    .query_row([&held.lease.lease_id], |r| r.get(0))?;
                if recorded.as_deref() == Some(closure_sha256.as_str()) {
                    return Ok(status);
                }
                return Err(StoreError::AlreadySettled);
            }
            if held.state != InternalJobState::VerifyingCentral || held.released {
                return Err(StoreError::StaleLease("job is not awaiting a verdict"));
            }
            let receipt = check_receipt(&held, &signed)?;
            if receipt.capability != DAG_CAPABILITY || receipt.outcome != Outcome::Passed {
                return Err(StoreError::VerdictNotPermitted(
                    "complete_dag_passed requires a passed dag receipt",
                ));
            }
            if has_quorum(conn, &held.lease.lease_id)? {
                return Err(StoreError::VerdictNotPermitted("a quorum proves nothing"));
            }
            let result = DraftResult {
                outcome: Outcome::Passed,
                failure_class: None,
                detail: receipt.detail,
                worker_id: held.worker_id.clone(),
            };
            conn.prepare_cached(
                "UPDATE job_leases
                 SET released_at_ms = ?2, reported_outcome = 'passed', kproof_sha256 = ?3
                 WHERE lease_id = ?1",
            )?
            .execute(params![held.lease.lease_id, now, closure_sha256])?;
            settle(
                conn,
                ctx,
                &held,
                InternalJobState::Completed,
                &result,
                Some(&signed),
                now,
            )?;
            Ok(CompletionStatus::Completed)
        })
    }
}
