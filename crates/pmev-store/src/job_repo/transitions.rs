//! Transactional updates shared by worker reports, central review and expiry.

use super::{Held, LeaseState, SubmitOutcome, MIN_JOB_LIMIT_MS, NEVER, PRIORITY_TIMEOUT_RETRY};
use crate::convert::{after, enum_text, int, uint};
use crate::dag_repo::{DAG_CAPABILITY, DAG_MODULE_CAPABILITY};
use crate::db::WriterCtx;
use crate::error::Result;
use pmev_contract::pm_v1::{DraftResult, FailureClass, InternalJobState, Outcome, SignedReceipt};
use rusqlite::{named_params, params, Connection};

/// What happens to the attempt this lease used.
#[derive(Clone, Copy)]
pub(super) enum Charge {
    /// It counts if the lease was started.
    Keep,
    GiveBack,
}

#[derive(Default)]
pub(crate) struct Reported<'a> {
    pub(super) outcome: Option<Outcome>,
    pub(super) failure_class: Option<FailureClass>,
    pub(super) detail: Option<&'a str>,
}

/// Who may not have the job back before the given time.
#[derive(Clone, Copy)]
pub(crate) enum Bar {
    Nobody,
    Worker(i64),
    /// All workers of the member, so that a new worker ID is no way around it.
    Member(i64),
    Both {
        worker: i64,
        member: i64,
    },
}

impl Bar {
    /// After a fault or silence, see decision D32: one member must not use up all
    /// attempts of a job quickly. Machines of the center only take a short break.
    pub(super) fn after_fault(held: &Held, ctx: &WriterCtx, now: i64) -> Result<Self> {
        Ok(if held.trusted {
            Self::Worker(after(uint(now), ctx.retry_backoff_ms)?)
        } else {
            Self::Member(after(uint(now), ctx.member_backoff_ms)?)
        })
    }
}

pub(crate) fn release_lease(
    conn: &Connection,
    held: &Held,
    state: LeaseState,
    bar: Bar,
    reported: &Reported<'_>,
    now: i64,
) -> Result<()> {
    crate::formal_repo::ensure_unfrozen(conn, held)?;
    let (mut worker_retry_at, member_retry_at) = match bar {
        Bar::Nobody => (0, 0),
        Bar::Worker(at) => (at, 0),
        Bar::Member(at) => (0, at),
        Bar::Both { worker, member } => (worker, member),
    };
    if held.canary
        && held.is_draft()
        && (state == LeaseState::Declined || reported.outcome == Some(Outcome::InfraFault))
    {
        worker_retry_at = worker_retry_at.max(crate::canary_repo::defer_probe(conn, held, now)?);
    }
    conn.prepare_cached(
        "UPDATE job_leases SET lease_state = ?2, released_at_ms = ?3, retry_at_ms = ?4,
                reported_outcome = ?5, reported_failure_class = ?6, reported_detail = ?7,
                member_retry_at_ms = ?8
         WHERE lease_id = ?1",
    )?
    .execute(params![
        held.lease.lease_id,
        enum_text(&state)?,
        now,
        worker_retry_at,
        reported.outcome.as_ref().map(enum_text).transpose()?,
        reported.failure_class.as_ref().map(enum_text).transpose()?,
        reported.detail,
        member_retry_at,
    ])?;
    Ok(())
}

/// Where a requeued job sits within its priority band.
#[derive(Clone, Copy)]
pub(super) enum RequeueOrder {
    /// Keep the job's existing queue position.
    Preserve,
    /// Move behind jobs that arrived before `now` within the same priority band without
    /// mutating `created_at_ms`.
    BackOfBand,
    /// Demote to at most `PRIORITY_TIMEOUT_RETRY` and move behind jobs in that band.
    /// Used for non-`trusted_only` timeout retries; `trusted_only` escalations stay in
    /// `PRIORITY_TRUSTED_CONFIRM` via `BackOfBand` to avoid R1 priority-inversion.
    DemoteTimeoutRetry,
}

/// Put the job back into the queue. The lease is released already.
pub(super) fn requeue(
    conn: &Connection,
    held: &Held,
    charge: Charge,
    order: RequeueOrder,
    now: i64,
) -> Result<u32> {
    let attempts = match charge {
        Charge::Keep => held.attempts,
        Charge::GiveBack => held.attempts.saturating_sub(u32::from(held.charged)),
    };
    match order {
        RequeueOrder::Preserve => {
            conn.prepare_cached(
                "UPDATE jobs SET state = 'queued', authoritative_attempts = ?2, updated_at_ms = ?3
                 WHERE job_id = ?1",
            )?
            .execute(params![held.job_id, attempts, now])?;
        }
        RequeueOrder::BackOfBand => {
            conn.prepare_cached(
                "UPDATE jobs SET state = 'queued', authoritative_attempts = ?2, updated_at_ms = ?3,
                        queue_at_ms = MAX(queue_at_ms, ?3)
                 WHERE job_id = ?1",
            )?
            .execute(params![held.job_id, attempts, now])?;
        }
        RequeueOrder::DemoteTimeoutRetry => {
            conn.prepare_cached(
                "UPDATE jobs SET state = 'queued', authoritative_attempts = ?2, updated_at_ms = ?3,
                        queue_at_ms = MAX(queue_at_ms, ?3), priority = MIN(priority, ?4)
                 WHERE job_id = ?1",
            )?
            .execute(params![held.job_id, attempts, now, PRIORITY_TIMEOUT_RETRY])?;
        }
    }
    Ok(held.max_attempts.saturating_sub(attempts))
}

pub(crate) fn settle(
    conn: &Connection,
    ctx: &mut WriterCtx,
    held: &Held,
    state: InternalJobState,
    verdict: &DraftResult,
    signed: Option<&SignedReceipt>,
    now: i64,
) -> Result<()> {
    let winner = state == InternalJobState::Completed;
    let definitive = matches!(verdict.outcome, Outcome::Passed | Outcome::Failed);
    // Credit the executing lease, never the canonical signer or a draft/canary.
    if ctx.uptime
        && winner
        && !held.canary
        && signed.is_some()
        && verdict.outcome == Outcome::Passed
        && held.reported_outcome == Some(Outcome::Passed)
    {
        crate::uptime::record(
            conn,
            &held.worker_id,
            now,
            crate::uptime::Observation::Verified(held.min_tier.as_u8()),
        )?;
    }
    conn.prepare_cached(
        "UPDATE jobs SET state = :state, outcome = :outcome, failure_class = :class,
                trusted = :trusted, detail = :detail, winner_worker_id = :worker,
                winner_lease_id = :lease, winner_epoch = :epoch, signed_payload = :payload,
                signed_mac = :mac, signed_kid = :kid, updated_at_ms = :now
         WHERE job_id = :job",
    )?
    .execute(named_params! {
        ":job": held.job_id,
        ":state": enum_text(&state)?,
        ":outcome": enum_text(&verdict.outcome)?,
        ":class": verdict.failure_class.as_ref().map(enum_text).transpose()?,
        ":trusted": signed.is_some() && definitive,
        ":detail": verdict.detail,
        ":worker": winner.then_some(&verdict.worker_id),
        ":lease": winner.then_some(&held.lease.lease_id),
        ":epoch": winner.then_some(int(held.lease.epoch)?),
        ":payload": signed.map(|s| &s.payload),
        ":mac": signed.map(|s| &s.mac),
        ":kid": signed.and_then(|s| s.kid.as_ref()),
        ":now": now,
    })?;
    if winner
        && signed.is_some()
        && held.is_formal()
        && (definitive || verdict.failure_class == Some(FailureClass::ResourceLimit))
        && !matches!(
            held.capability.as_str(),
            DAG_CAPABILITY | DAG_MODULE_CAPABILITY
        )
    {
        super::resource::record(conn, held.job_id, definitive)?;
    }
    if !held.canary {
        ctx.unsettled = ctx.unsettled.saturating_sub(1);
    }
    Ok(())
}

/// Keep the lease, now held by the center, until `complete`. The result is delivered,
/// so from here on no delay of the center may cost it: the lease never expires.
pub(super) fn hand_to_center(
    conn: &Connection,
    held: &Held,
    reported: &Reported<'_>,
    kproof: Option<(&str, i64)>,
    now: i64,
) -> Result<()> {
    crate::formal_repo::ensure_unfrozen(conn, held)?;
    conn.prepare_cached(
        "UPDATE job_leases SET lease_state = 'submitted', expires_at_ms = ?2, reported_outcome = ?3,
                reported_failure_class = ?4, reported_detail = ?5, kproof_sha256 = ?6,
                kproof_size_bytes = ?7
         WHERE lease_id = ?1",
    )?
    .execute(params![
        held.lease.lease_id,
        NEVER,
        reported.outcome.as_ref().map(enum_text).transpose()?,
        reported.failure_class.as_ref().map(enum_text).transpose()?,
        reported.detail,
        kproof.map(|k| k.0),
        kproof.map(|k| k.1),
    ])?;
    conn.prepare_cached(
        "UPDATE jobs SET state = 'verifying_central', updated_at_ms = ?2 WHERE job_id = ?1",
    )?
    .execute(params![held.job_id, now])?;
    Ok(())
}

/// Mark a lease as started and charge its attempt.
pub(super) fn charge_start(
    conn: &Connection,
    ctx: &WriterCtx,
    held: &mut Held,
    expires_at: i64,
    now: i64,
) -> Result<()> {
    if let (None, Some(budget)) = (held.deadline_ms, held.run_budget_ms) {
        held.deadline_ms = Some(after(uint(now), uint(budget))?);
    }
    if held.give_up_at_ms.is_none() && !held.canary {
        // Whoever takes a job that waited all day must not end it with one fault.
        let limit = after(uint(held.created_at_ms), ctx.job_limit_ms)?;
        let grace = after(uint(now), MIN_JOB_LIMIT_MS)?;
        held.give_up_at_ms = Some(limit.max(grace));
    }
    conn.prepare_cached(
        "UPDATE job_leases SET lease_state = 'started', charged = 1, expires_at_ms = ?2,
                started_at_ms = ?3
         WHERE lease_id = ?1",
    )?
    .execute(params![held.lease.lease_id, expires_at, now])?;
    conn.prepare_cached(
        "UPDATE jobs SET authoritative_attempts = ?2, updated_at_ms = ?3, deadline_ms = ?4,
                first_started_at_ms = COALESCE(first_started_at_ms, ?3), give_up_at_ms = ?5,
                transient_failures = 0
         WHERE job_id = ?1",
    )?
    .execute(params![
        held.job_id,
        held.lease.attempt,
        now,
        held.deadline_ms,
        held.give_up_at_ms
    ])?;
    held.attempts = held.lease.attempt;
    held.charged = true;
    held.lease_state = LeaseState::Started;
    held.expires_at_ms = expires_at;
    Ok(())
}

/// End the job with this verdict: drafts settle here, formal jobs wait for a
/// signed receipt, and canaries with a result wait for their judgement.
pub(super) fn conclude(
    conn: &Connection,
    ctx: &mut WriterCtx,
    held: &Held,
    reported: &Reported<'_>,
    now: i64,
) -> Result<SubmitOutcome> {
    let outcome = reported.outcome.unwrap_or(Outcome::InfraFault);
    if held.canary && outcome != Outcome::InfraFault {
        hand_to_center(conn, held, reported, None, now)?;
        return Ok(SubmitOutcome::DraftCompleted);
    }
    if held.is_draft() || held.canary {
        release_lease(
            conn,
            held,
            LeaseState::Submitted,
            Bar::Nobody,
            reported,
            now,
        )?;
        let verdict = DraftResult {
            outcome,
            failure_class: reported.failure_class,
            detail: reported.detail.map(str::to_owned),
            worker_id: held.worker_id.clone(),
        };
        settle(
            conn,
            ctx,
            held,
            InternalJobState::Completed,
            &verdict,
            None,
            now,
        )?;
        return Ok(SubmitOutcome::DraftCompleted);
    }
    hand_to_center(conn, held, reported, None, now)?;
    Ok(SubmitOutcome::NeedsReceipt {
        outcome,
        failure_class: reported.failure_class.unwrap_or(FailureClass::Environment),
    })
}
