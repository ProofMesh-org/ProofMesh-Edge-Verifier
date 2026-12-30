//! Postponement, isolation and termination of unserviceable jobs.

use super::transitions::{charge_start, conclude, requeue, Charge, RequeueOrder};
use super::validation::{check_detail, is_infra};
use super::{
    check_lease, release_lease, Bar, Held, LeaseState, Postponed, Reported, SubmitOutcome,
    MIN_JOB_LIMIT_MS, NEVER,
};
use crate::canary_repo::end_canary;
use crate::convert::{after, check, int, uint};
use crate::db::{Durability, Store};
use crate::error::{Result, StoreError};
use pmev_contract::edge_v2::LeaseRef;
use pmev_contract::pm_v1::{FailureClass, Outcome};
use rusqlite::params;

impl Store {
    /// Give an unstarted lease back because the center had trouble that may pass, such as
    /// a read error. Costs no attempt and is not held against the worker. Nobody gets the
    /// job for the given time. If this happens `max_transient_failures` times without a
    /// start in between, the job is isolated: not dispatched and not ended either, until
    /// `release_isolated`. An isolated canary simply ends.
    pub fn postpone(
        &self,
        lease: &LeaseRef,
        worker_id: &str,
        retry_after_ms: u64,
        now_ms: u64,
    ) -> Result<Postponed> {
        check_lease(lease, worker_id)?;
        let (now, hold_until) = (int(now_ms)?, after(now_ms, retry_after_ms)?);
        let (lease, worker_id) = (lease.clone(), worker_id.to_owned());
        self.write(Durability::Normal, move |conn, ctx| {
            let held = Held::fenced(conn, &lease, &worker_id)?;
            let answer = |count| {
                if count >= ctx.max_transient_failures {
                    Postponed::Isolated
                } else {
                    Postponed::Again { count }
                }
            };
            if held.lease_state == LeaseState::Declined {
                return Ok(answer(held.transient_failures));
            }
            held.running(now)?;
            if held.lease_state != LeaseState::Claimed {
                return Err(StoreError::AlreadyStarted);
            }
            let none = Reported::default();
            held.mark_given_back(conn)?;
            release_lease(conn, &held, LeaseState::Declined, Bar::Nobody, &none, now)?;
            let count = held.transient_failures.saturating_add(1);
            let isolated = answer(count) == Postponed::Isolated;
            if isolated && held.canary {
                end_canary(conn, held.job_id, now)?;
            } else {
                requeue(conn, &held, Charge::Keep, RequeueOrder::Preserve, now)?;
            }
            conn.prepare_cached(
                "UPDATE jobs SET transient_failures = ?2, hold_until_ms = ?3, isolated = ?4
                 WHERE job_id = ?1",
            )?
            .execute(params![
                held.job_id,
                count,
                hold_until,
                isolated && !held.canary
            ])?;
            Ok(answer(count))
        })
    }

    /// Lane and request ID of isolated jobs, oldest first. They look queued to the host.
    pub fn isolated_jobs(&self, limit: u32) -> Result<Vec<(String, String)>> {
        self.read(|conn| {
            let mut stmt = conn.prepare_cached(
                "SELECT lane_id, request_id FROM jobs WHERE isolated = 1 ORDER BY job_id LIMIT ?1",
            )?;
            let rows = stmt.query_map([limit], |r| Ok((r.get(0)?, r.get(1)?)))?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
    }

    pub fn isolated_count(&self) -> Result<u64> {
        self.read(|conn| {
            let count = conn
                .prepare_cached("SELECT COUNT(*) FROM jobs WHERE isolated = 1")?
                .query_row([], |r| r.get(0))?;
            Ok(uint(count))
        })
    }

    /// Dispatch an isolated job again, once an operator removed the cause. It gets at least
    /// another hour. Returns whether it was isolated.
    pub fn release_isolated(&self, lane_id: &str, request_id: &str, now_ms: u64) -> Result<bool> {
        let (now, grace) = (int(now_ms)?, after(now_ms, MIN_JOB_LIMIT_MS)?);
        let (lane_id, request_id) = (lane_id.to_owned(), request_id.to_owned());
        self.write(Durability::Normal, move |conn, _| {
            let changed = conn
                .prepare_cached(
                    "UPDATE jobs SET isolated = 0, transient_failures = 0, hold_until_ms = 0,
                            updated_at_ms = ?3, give_up_at_ms = MAX(give_up_at_ms, ?4)
                     WHERE lane_id = ?1 AND request_id = ?2 AND isolated = 1",
                )?
                .execute(params![lane_id, request_id, now, grace])?;
            Ok(changed == 1)
        })
    }

    /// End a job that can never be served, for example because its payload is missing or
    /// damaged. It is not dispatched again. A formal job then needs an `infra_fault`
    /// receipt through `complete`. Also works while a certificate waits for the center.
    /// After an error that may pass, use `postpone` or `postpone_verification` instead.
    pub fn abandon(
        &self,
        lease: &LeaseRef,
        worker_id: &str,
        failure_class: FailureClass,
        detail: &str,
        now_ms: u64,
    ) -> Result<SubmitOutcome> {
        check(is_infra(failure_class), "invalid failure_class")?;
        self.end_unserved(
            lease,
            worker_id,
            Outcome::InfraFault,
            failure_class,
            detail,
            now_ms,
        )
    }

    /// End a job the center refutes itself without running it: `failed/proof_rejected`,
    /// needing no second member. Refused for canaries, whose verdict belongs to the
    /// worker.
    pub fn reject(
        &self,
        lease: &LeaseRef,
        worker_id: &str,
        detail: &str,
        now_ms: u64,
    ) -> Result<SubmitOutcome> {
        self.end_unserved(
            lease,
            worker_id,
            Outcome::Failed,
            FailureClass::ProofRejected,
            detail,
            now_ms,
        )
    }

    fn end_unserved(
        &self,
        lease: &LeaseRef,
        worker_id: &str,
        outcome: Outcome,
        failure_class: FailureClass,
        detail: &str,
        now_ms: u64,
    ) -> Result<SubmitOutcome> {
        check_lease(lease, worker_id)?;
        check_detail(Some(detail))?;
        let now = int(now_ms)?;
        let (lease, worker_id, detail) = (lease.clone(), worker_id.to_owned(), detail.to_owned());
        self.write(Durability::Full, move |conn, ctx| {
            let mut held = Held::fenced(conn, &lease, &worker_id)?;
            if outcome == Outcome::InfraFault && held.lease_state == LeaseState::Submitted {
                Held::with_certificate(conn, &lease, &worker_id)?;
            } else {
                held.running(now)?;
            }
            if held.canary && outcome != Outcome::InfraFault {
                return Err(StoreError::VerdictNotPermitted("job is a canary"));
            }
            if held.lease_state == LeaseState::Claimed {
                // A receipt needs an attempt number of at least one.
                charge_start(conn, ctx, &mut held, NEVER, now)?;
            }
            let reported = Reported {
                outcome: Some(outcome),
                failure_class: Some(failure_class),
                detail: Some(&detail),
            };
            conclude(conn, ctx, &held, &reported, now)
        })
    }
}
