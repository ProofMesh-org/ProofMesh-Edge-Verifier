//! Worker report validation, replay and disposition.

use super::transitions::{conclude, hand_to_center, requeue, Charge, RequeueOrder};
use super::validation::{check_detail, is_infra};
use super::{
    check_lease, release_lease, Bar, Held, LeaseState, Reported, ResourceDecision, Submission,
    SubmitOutcome, SubmitReply, WorkerReport, PRIORITY_FAST, PRIORITY_TRUSTED_CONFIRM,
};
use crate::convert::{after, check, int, small, uint};
use crate::db::{Durability, Store, WriterCtx};
use crate::error::{Result, StoreError};
use pmev_contract::edge_v2::{LeaseRef, SubmitDisposition};
use pmev_contract::metrics::StatusMetrics;
use pmev_contract::pm_v1::{is_valid_sha256_hex, FailureClass, Outcome};
use pmev_contract::tier::MemoryTier;
use rusqlite::{params, Connection};

impl SubmitOutcome {
    /// Answer for the worker.
    pub fn disposition(&self) -> SubmitDisposition {
        match self {
            Self::DraftCompleted | Self::NeedsReceipt { .. } | Self::AwaitingConfirmation => {
                SubmitDisposition::Accepted
            }
            Self::Requeued { .. } => SubmitDisposition::Requeued,
            Self::Escalated { .. } => SubmitDisposition::Escalated,
            Self::VerifyingCentral => SubmitDisposition::VerifyingCentral,
        }
    }
}

const MAX_ESCALATION_STATE_BYTES: usize = 16 * 1_024;

fn prior_trusted_timeouts(conn: &Connection, job_id: i64) -> Result<u32> {
    let count: i64 = conn
        .prepare_cached(
            "SELECT COUNT(*) FROM job_leases
             WHERE job_id = ?1 AND trusted = 1 AND lease_state = 'faulted'
               AND reported_failure_class = 'timeout'",
        )?
        .query_row([job_id], |r| r.get(0))?;
    Ok(small(count))
}

fn prior_untrusted_timeout_members(conn: &Connection, job_id: i64, member_id: &str) -> Result<u32> {
    let count: i64 = conn
        .prepare_cached(
            "SELECT COUNT(DISTINCT lower(member_id)) FROM job_leases
             WHERE job_id = ?1 AND trusted = 0 AND lease_state = 'faulted'
               AND reported_failure_class = 'timeout'
               AND member_id <> ?2 COLLATE NOCASE",
        )?
        .query_row(params![job_id, member_id], |r| r.get(0))?;
    Ok(small(count))
}

fn check_report(report: &WorkerReport) -> Result<()> {
    match report {
        WorkerReport::Failed {
            detail,
            confirmations,
        } => {
            check((1..=8).contains(confirmations), "invalid confirmations")?;
            check_detail(Some(detail))
        }
        WorkerReport::OomExceededTier { detail, state, .. } => {
            check(
                (1..=MAX_ESCALATION_STATE_BYTES).contains(&state.len()),
                "invalid escalation state",
            )?;
            check_detail(Some(detail))
        }
        WorkerReport::InfraFault {
            failure_class,
            detail,
        } => {
            check(is_infra(*failure_class), "invalid failure_class")?;
            check_detail(detail.as_deref())
        }
        WorkerReport::DraftPassed { detail } => check_detail(detail.as_deref()),
        WorkerReport::KproofUploaded { sha256, size_bytes } => {
            check(is_valid_sha256_hex(sha256), "invalid kproof sha256")?;
            check(*size_bytes >= 1, "invalid kproof size")?;
            int(*size_bytes).map(drop)
        }
    }
}

impl Held {
    fn recorded_reply(&self, digest: &str) -> Result<SubmitReply> {
        let Some((stored, reply)) = &self.submission else {
            return Err(StoreError::StaleLease("no recorded result"));
        };
        if stored != digest {
            return Err(StoreError::StaleLease("a different result was submitted"));
        }
        let outcome = serde_json::from_str(reply)
            .map_err(|_| StoreError::BadRecord("stored reply is invalid".into()))?;
        Ok(SubmitReply {
            outcome,
            replayed: true,
        })
    }
}

impl Store {
    /// Repeat an already recorded answer. Never accept a new report on the
    /// replay path, even if a renewal or clock adjustment makes a lease live.
    pub fn replay_submission(
        &self,
        lease: &LeaseRef,
        worker_id: &str,
        digest: &str,
    ) -> Result<SubmitReply> {
        check_lease(lease, worker_id)?;
        check(is_valid_sha256_hex(digest), "invalid submission digest")?;
        self.read(|conn| Held::fenced(conn, lease, worker_id)?.recorded_reply(digest))
    }

    /// Record what a worker reports for a started lease and move the job on. The same
    /// report sent again, even after the lease ended, gets the same answer; another
    /// report for the same lease is a `StaleLease`.
    pub fn submit(&self, submission: Submission, now_ms: u64) -> Result<SubmitReply> {
        self.submit_with_center_confirmation(submission, false, now_ms)
    }

    /// Like [`Store::submit`], and when `confirm_failure_at_center` is set on a committed,
    /// non-replayed, non-canary [`WorkerReport::Failed`] submission, marks
    /// `jobs.center_confirms = 1` atomically inside the same write transaction so failed
    /// or unstarted submissions never leave uncommitted DB state behind.
    pub fn submit_with_center_confirmation(
        &self,
        submission: Submission,
        confirm_failure_at_center: bool,
        now_ms: u64,
    ) -> Result<SubmitReply> {
        self.submit_with_metrics(submission, confirm_failure_at_center, now_ms, None)
    }

    /// Store the first accepted report's telemetry in the same transaction.
    /// Replay ignores it, as do older readers of the tagged SubmitOutcome.
    pub fn submit_with_metrics(
        &self,
        submission: Submission,
        confirm_failure_at_center: bool,
        now_ms: u64,
        metrics: Option<StatusMetrics>,
    ) -> Result<SubmitReply> {
        check_lease(&submission.lease, &submission.worker_id)?;
        check(
            is_valid_sha256_hex(&submission.digest),
            "invalid submission digest",
        )?;
        check_report(&submission.report)?;
        let now = int(now_ms)?;
        self.write(Durability::Full, move |conn, ctx| {
            let mut held = Held::fenced(conn, &submission.lease, &submission.worker_id)?;
            if held.submission.is_some() {
                return held.recorded_reply(&submission.digest);
            }
            held.running(now)?;
            if held.lease_state != LeaseState::Started {
                return Err(StoreError::NotStarted);
            }
            crate::formal_repo::check_current(conn, &held, now)?;
            if confirm_failure_at_center
                && !held.canary
                && !held.is_draft()
                && matches!(submission.report, WorkerReport::Failed { .. })
                && !held.center_confirms
            {
                conn.prepare_cached("UPDATE jobs SET center_confirms = 1 WHERE job_id = ?1")?
                    .execute([held.job_id])?;
                held.center_confirms = true;
            }
            let outcome = apply_report(conn, ctx, &held, &submission.report, now)?;
            // Only actual worker reports, after replay detection. The center can
            // also synthesize an environment fault when disputing evidence.
            if ctx.uptime && !held.canary {
                if let WorkerReport::InfraFault { failure_class, .. } = &submission.report {
                    crate::uptime::record(
                        conn,
                        &held.worker_id,
                        now,
                        crate::uptime::Observation::Fault(*failure_class),
                    )?;
                }
            }
            #[derive(serde::Serialize)]
            struct StoredReply<'a> {
                #[serde(flatten)]
                outcome: &'a SubmitOutcome,
                #[serde(skip_serializing_if = "Option::is_none")]
                metrics: Option<StatusMetrics>,
            }
            let reply = serde_json::to_string(&StoredReply {
                outcome: &outcome,
                metrics,
            })
            .map_err(|_| StoreError::Invalid("reply is not serializable"))?;
            conn.prepare_cached(
                "UPDATE job_leases SET submission_sha256 = ?2, submission_reply = ?3
                 WHERE lease_id = ?1",
            )?
            .execute(params![held.lease.lease_id, submission.digest, reply])?;
            Ok(SubmitReply {
                outcome,
                replayed: false,
            })
        })
    }
}

pub(super) fn apply_report(
    conn: &Connection,
    ctx: &mut WriterCtx,
    held: &Held,
    report: &WorkerReport,
    now: i64,
) -> Result<SubmitOutcome> {
    if held.is_formal() && crate::formal_repo::is_pilot(conn, held.job_id)? {
        // A restricted worker never gets a vote, even on a retry or when
        // confirmations == 1. Only its certificate can advance to review.
        // An independent center run needs no additional edge votes.
        match (held.trusted, report) {
            (true, WorkerReport::Failed { detail, .. }) => {
                let reported = Reported {
                    outcome: Some(Outcome::Failed),
                    failure_class: Some(FailureClass::ProofRejected),
                    detail: Some(detail),
                };
                return conclude(conn, ctx, held, &reported, now);
            }
            (false, WorkerReport::Failed { detail, .. })
            | (false, WorkerReport::OomExceededTier { detail, .. }) => {
                return retry_at_center(conn, held, Some(detail), now);
            }
            (false, WorkerReport::InfraFault { detail, .. }) => {
                return retry_at_center(conn, held, detail.as_deref(), now);
            }
            _ => {}
        }
    }
    match report {
        WorkerReport::Failed {
            detail,
            confirmations,
        } => {
            let reported = Reported {
                outcome: Some(Outcome::Failed),
                failure_class: Some(FailureClass::ProofRejected),
                detail: Some(detail),
            };
            if held.canary && *confirmations > 1 {
                let result = conclude(conn, ctx, held, &reported, now)?;
                // Internal judging is pending in both cases. Match the response
                // of a regular job in the same capability.
                return Ok(if held.is_draft() {
                    result
                } else {
                    SubmitOutcome::AwaitingConfirmation
                });
            }
            let others: i64 = conn
                .prepare_cached(
                    "SELECT COUNT(DISTINCT member_id COLLATE NOCASE) FROM job_leases
                     WHERE job_id = ?1 AND reported_outcome = 'failed'
                       AND member_id <> ?2 COLLATE NOCASE",
                )?
                .query_row(params![held.job_id, held.member_id], |r| r.get(0))?;
            let confirmed = held.is_draft()
                || small(others) + 1 >= *confirmations
                || held.trusted && held.center_only;
            if confirmed && !held.failure_needs_center(conn)? {
                return conclude(conn, ctx, held, &reported, now);
            }
            if confirmed {
                // Fast-lane 3.9 s center confirmation for already-agreed rejections.
                conn.prepare_cached(
                    "UPDATE jobs SET center_only = 1, priority = MAX(priority, ?2)
                     WHERE job_id = ?1",
                )?
                .execute(params![held.job_id, PRIORITY_FAST])?;
            }
            release_lease(
                conn,
                held,
                LeaseState::Submitted,
                Bar::Nobody,
                &reported,
                now,
            )?;
            requeue(conn, held, Charge::GiveBack, RequeueOrder::Preserve, now)?;
            Ok(SubmitOutcome::AwaitingConfirmation)
        }
        WorkerReport::OomExceededTier {
            detail,
            next,
            exclude_member,
            state,
        } => {
            let reported = Reported {
                outcome: Some(Outcome::InfraFault),
                failure_class: Some(FailureClass::ResourceLimit),
                detail: Some(detail),
            };
            let ResourceDecision::Retry {
                min_tier,
                min_offer_mb,
                preferred_tier,
                trusted_only,
            } = *next
            else {
                return conclude(conn, ctx, held, &reported, now);
            };
            let escalated = preferred_tier > held.preferred_tier;
            let may_become = |new: MemoryTier, old| {
                let highest = held.worker_tier.next();
                new == old
                    || new > old && held.escalation_allowed && highest.is_some_and(|t| new <= t)
            };
            check(
                may_become(min_tier, held.min_tier)
                    && may_become(preferred_tier, held.preferred_tier)
                    && min_tier <= preferred_tier
                    && (trusted_only || !held.trusted_only)
                    && held.confirms_memory_change(conn, min_tier, min_offer_mb)?,
                "escalation not permitted",
            )?;
            // Always honor a real increase in tier or required sandbox memory.
            if (held.is_draft() && held.is_final(now))
                || (!escalated
                    && min_tier <= held.worker_tier
                    && min_offer_mb <= held.memory_cap_mb
                    && held.final_resource_limit(conn)?)
            {
                return conclude(conn, ctx, held, &reported, now);
            }
            let outcome = SubmitOutcome::Escalated {
                tier: preferred_tier,
            };
            if held.canary {
                // Its only worker is too small or excluded now.
                conclude(conn, ctx, held, &reported, now)?;
                return Ok(outcome);
            }
            // Too small from now on, or it has to wait for its next try.
            let bar = if min_tier > held.worker_tier {
                Bar::Nobody
            } else {
                Bar::Worker(after(uint(now), ctx.retry_backoff_ms)?)
            };
            release_lease(conn, held, LeaseState::OomEscalated, bar, &reported, now)?;
            conn.prepare_cached("UPDATE job_leases SET member_excluded = ?2 WHERE lease_id = ?1")?
                .execute(params![held.lease.lease_id, exclude_member])?;
            conn.prepare_cached(
                "UPDATE jobs SET trusted_only = ?2, escalation_state = ?3, min_memory_tier = ?4,
                        preferred_tier = ?5, infra_oom_escalations = infra_oom_escalations + ?6,
                        est_peak_ram_mb = MAX(est_peak_ram_mb, ?7)
                 WHERE job_id = ?1",
            )?
            .execute(params![
                held.job_id,
                trusted_only,
                state,
                min_tier.as_u8(),
                preferred_tier.as_u8(),
                escalated,
                min_offer_mb
            ])?;
            requeue(conn, held, Charge::GiveBack, RequeueOrder::Preserve, now)?;
            Ok(outcome)
        }
        WorkerReport::InfraFault {
            failure_class,
            detail,
        } => {
            let reported = Reported {
                outcome: Some(Outcome::InfraFault),
                failure_class: Some(*failure_class),
                detail: detail.as_deref(),
            };
            let charge = held.blame_with_class(conn, Some(*failure_class))?;
            let mut escalate_to_trusted = false;
            let timeout_final = if *failure_class == FailureClass::Timeout && !held.canary {
                if held.trusted {
                    let limit = ctx.max_trusted_timeout_attempts.min(held.max_attempts);
                    prior_trusted_timeouts(conn, held.job_id)?.saturating_add(1) >= limit
                } else {
                    let distinct =
                        prior_untrusted_timeout_members(conn, held.job_id, &held.member_id)?
                            .saturating_add(1);
                    if held.is_formal() {
                        let limit = ctx.max_untrusted_timeout_attempts.min(held.max_attempts);
                        if distinct >= limit {
                            // Decision D33: untrusted workers never finalize a formal job;
                            // route directly to a trusted center confirmation run instead.
                            escalate_to_trusted = true;
                        }
                        false
                    } else {
                        // A single untrusted member must never unilaterally kill a draft job.
                        let limit = ctx
                            .max_untrusted_timeout_attempts
                            .max(2)
                            .min(held.max_attempts);
                        distinct >= limit
                    }
                }
            } else {
                false
            };
            if held.is_final(now)
                || timeout_final
                || (*failure_class == FailureClass::ResourceLimit
                    && held.final_resource_limit(conn)?)
            {
                return conclude(conn, ctx, held, &reported, now);
            }
            if escalate_to_trusted {
                // Priority-inherited adjudication (PRIORITY_TRUSTED_CONFIRM = 30): prevents
                // trusted center workers from starving unconfirmed timeout adjudications behind
                // fresh priority=20 jobs while an honest untrusted member's R1 quota is held.
                conn.prepare_cached(
                    "UPDATE jobs SET trusted_only = 1, priority = MAX(priority, ?2)
                     WHERE job_id = ?1",
                )?
                .execute(params![held.job_id, PRIORITY_TRUSTED_CONFIRM])?;
            }
            release_lease(
                conn,
                held,
                LeaseState::Faulted,
                Bar::after_fault(held, ctx, now)?,
                &reported,
                now,
            )?;
            let order = if *failure_class == FailureClass::Timeout {
                if escalate_to_trusted {
                    RequeueOrder::BackOfBand
                } else {
                    RequeueOrder::DemoteTimeoutRetry
                }
            } else {
                RequeueOrder::Preserve
            };
            let remaining_attempts = requeue(conn, held, charge, order, now)?;
            Ok(SubmitOutcome::Requeued { remaining_attempts })
        }
        WorkerReport::DraftPassed { detail } => {
            if !held.is_draft() {
                return Err(StoreError::VerdictNotPermitted("job is not a draft"));
            }
            let reported = Reported {
                outcome: Some(Outcome::Passed),
                failure_class: None,
                detail: detail.as_deref(),
            };
            conclude(conn, ctx, held, &reported, now)
        }
        WorkerReport::KproofUploaded { sha256, size_bytes } => {
            if held.is_draft() {
                return Err(StoreError::VerdictNotPermitted("job is a draft"));
            }
            let reported = Reported {
                outcome: Some(Outcome::Passed),
                ..Reported::default()
            };
            let kproof = Some((sha256.as_str(), int(*size_bytes)?));
            hand_to_center(conn, held, &reported, kproof, now)?;
            Ok(SubmitOutcome::VerifyingCentral)
        }
    }
}

/// Keep a diagnostic without recording a failed vote, blaming the reporter,
/// or letting its resource estimates alter the center's execution budget.
pub(super) fn retry_at_center(
    conn: &Connection,
    held: &Held,
    detail: Option<&str>,
    now: i64,
) -> Result<SubmitOutcome> {
    let reason = Reported {
        detail,
        ..Reported::default()
    };
    release_lease(
        conn,
        held,
        LeaseState::Submitted,
        Bar::Member(super::NEVER),
        &reason,
        now,
    )?;
    conn.prepare_cached(
        "UPDATE jobs SET center_only = 1, priority = MAX(priority, ?2) WHERE job_id = ?1",
    )?
    .execute(params![held.job_id, PRIORITY_TRUSTED_CONFIRM])?;
    requeue(conn, held, Charge::GiveBack, RequeueOrder::Preserve, now)?;
    Ok(SubmitOutcome::AwaitingConfirmation)
}
