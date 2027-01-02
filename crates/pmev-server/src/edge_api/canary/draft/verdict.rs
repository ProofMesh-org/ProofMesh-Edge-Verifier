use super::super::eligibility::{basic_checks_complete, draft_ready, retest_due, Retest};
use super::super::judge::Disposition;
use super::{now_ms, CanaryDesk, DraftProgress, OsRandom, Sample, StoreError};
use pmev_contract::pm_v1::Outcome;
use pmev_scheduler::stealth_canary::{CanaryJudgement, DispatchedCanary};
use pmev_store::ReportedCanary;
use std::sync::{Arc, OnceLock};

#[cfg(test)]
mod tests;

enum Verdict {
    Caught,
    FalsePass,
    Positive,
    Missed,
    Unavailable,
}

enum Admission {
    Promoted,
    Blocked,
}

impl CanaryDesk {
    pub(in crate::edge_api::canary) fn judge_probe(
        &self,
        report: ReportedCanary,
        fingerprint: &str,
    ) -> Result<Disposition, StoreError> {
        let now = now_ms();
        let id = &report.canary_id;
        let withdraw = || {
            self.store.conclude_canary(id, now)?;
            Ok(Disposition::Finished)
        };
        // Disabling generation must not erase a submitted exam, particularly
        // a false pass. Its own job and attached checker identify the scope.
        if report.lane_id != "L1" {
            return withdraw();
        }
        // Age limits when a lease can be issued. The worker may still be
        // running when stock expires, or the checker unavailable for days.
        let Some(sample) = Sample::read_issued(
            &report.record,
            id,
            &report.lease.request_id,
            report.lease_issued_at_ms,
        ) else {
            return withdraw();
        };
        let current = super::scope(&report.environment_id, fingerprint);
        if let Some(record) = &sample.rejection {
            if record.task.request.environment_id != report.environment_id {
                return withdraw();
            }
        } else {
            // Positive controls carry no embedded request. Verify the job's
            // original payload both when deferring and when resuming it.
            match self
                .store
                .load_payload(&report.lane_id, &report.lease.request_id)
            {
                Ok(payload) if sample.matches_basic(&payload, &report.environment_id) => {}
                Ok(_) | Err(StoreError::Corrupt(_)) => return withdraw(),
                Err(error) => return Err(error),
            }
        }
        if sample.scope != current {
            return Ok(Disposition::Deferred);
        }
        let verdict = if let Some(record) = sample.rejection {
            let Some(canary) = DispatchedCanary::resume(record, report.worker_id, report.member_id)
            else {
                return withdraw();
            };
            match canary.judge(report.outcome, fingerprint, report.submitted_at_ms) {
                CanaryJudgement::Caught => Verdict::Caught,
                CanaryJudgement::FalsePass(_) => Verdict::FalsePass,
                CanaryJudgement::Inconclusive => Verdict::Unavailable,
                CanaryJudgement::Void => return withdraw(),
            }
        } else {
            match report.outcome {
                Outcome::Passed => Verdict::Positive,
                Outcome::Failed => Verdict::Missed,
                _ => Verdict::Unavailable,
            }
        };
        // A slow or offline judge must not grant an extra day of eligibility
        // to a worker whose last evidence was already old on arrival.
        let next = Retest::draw(report.submitted_at_ms.min(now), &mut OsRandom::default());
        // Publish only transitions from the committed transaction. A renewal
        // is not a new admission, and a second read could see a later verdict.
        let event = Arc::new(OnceLock::new());
        let result = event.clone();
        let settled = self
            .store
            .settle_draft_probe_status(id, now, move |p, formal| {
                if !p.blocked {
                    if p.scope != current {
                        p.scope = current;
                        restart_exam(p);
                    }
                    let renewal = retest_due(p, now);
                    let was_ready = p.ready;
                    assess(
                        p,
                        formal.custody_failed,
                        formal.spot_audit_failed,
                        verdict,
                        now,
                        next,
                    );
                    if p.blocked {
                        let _ = result.set(Admission::Blocked);
                    } else if !was_ready && p.ready && !renewal {
                        let _ = result.set(Admission::Promoted);
                    }
                }
            })?;
        if let Some(saved) = settled {
            match event.get() {
                Some(Admission::Promoted) if saved.ready => {
                    self.metrics.draft_probes_promoted.add(1)
                }
                Some(Admission::Blocked) => self.metrics.draft_probes_blocked.add(1),
                _ => {}
            }
        }
        Ok(Disposition::Finished)
    }
}

fn restart_exam(p: &mut DraftProgress) {
    p.ready = false;
    p.positive = 0;
    p.passed = 0;
    p.retest_due_ms = 0;
    p.retest_positive_pending = false;
    p.retest_negative_pending = false;
    p.jobs_remaining = 0;
}

fn assess(
    p: &mut DraftProgress,
    custody_failed: u32,
    spot_audit_failed: u32,
    verdict: Verdict,
    now: u64,
    next: Retest,
) {
    let renewal = retest_due(p, now);
    if renewal && !p.retest_negative_pending && !p.retest_positive_pending {
        p.retest_negative_pending = true;
        p.retest_positive_pending = true;
    }
    if matches!(verdict, Verdict::Unavailable | Verdict::Missed) {
        p.defer(now);
    } else {
        p.clear_cooldown();
    }
    match verdict {
        Verdict::Unavailable => {
            p.ready = false;
            return;
        }
        Verdict::Caught => {
            p.passed = p.passed.saturating_add(1);
            p.retest_negative_pending = false;
        }
        Verdict::Positive => {
            p.positive = p.positive.saturating_add(1);
            p.retest_positive_pending = false;
        }
        Verdict::FalsePass => {
            p.failed = p.failed.saturating_add(1);
            p.blocked = true;
            p.ready = false;
            return;
        }
        Verdict::Missed => {
            p.missed = p.missed.saturating_add(1);
            restart_exam(p);
            return;
        }
    }
    if (renewal || p.retest_due_ms == 0)
        && !p.retest_negative_pending
        && !p.retest_positive_pending
        && basic_checks_complete(p)
    {
        next.schedule(p);
    }
    p.ready = draft_ready(p, custody_failed, spot_audit_failed, Some(&p.scope), now);
}
