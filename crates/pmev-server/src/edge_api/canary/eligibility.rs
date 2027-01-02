//! Current draft qualification, shared by claims, delivery and capacity.
//! Formal permissions and quarantine remain independent checks at each caller.
use super::{RandomSource, TrustRecord, WorkerRecord};
use pmev_store::DraftProgress;

const HOUR_MS: u64 = 60 * 60 * 1_000;
const MAX_JOBS: u32 = 10;

fn score_suffices(passed: u32, custody_failed: u32, spot_audit_failed: u32) -> bool {
    // Draft negative controls are the only positive evidence for this score.
    TrustRecord {
        canary_passed: passed,
        custody_failed,
        spot_audit_failed,
        ..Default::default()
    }
    .qualifies_for_active()
}

pub(crate) fn can_requalify(worker: &WorkerRecord) -> bool {
    score_suffices(u32::MAX, worker.custody_failed, worker.spot_audit_failed)
}

pub(super) fn basic_checks_complete(p: &DraftProgress) -> bool {
    p.positive >= 4 && score_suffices(p.passed, 0, 0)
}

pub(super) fn retest_due(p: &DraftProgress, now: u64) -> bool {
    if p.retest_positive_pending || p.retest_negative_pending {
        return true;
    }
    if p.retest_due_ms == 0 {
        // Bound complete but unscheduled evidence by the last assessment.
        // Incomplete first exams never turn into renewals.
        return basic_checks_complete(p) && now >= p.updated_ms.saturating_add(24 * HOUR_MS);
    }
    // Reaching zero stays due even if the wall clock later moves back.
    p.jobs_remaining == 0 || now >= p.retest_due_ms
}

/// `ready` records the last verdict, not subsequent penalties or their
/// correction. Recompute with the current counters on every decision.
pub(crate) fn draft_ready(
    p: &DraftProgress,
    custody_failed: u32,
    spot_audit_failed: u32,
    scope: Option<&str>,
    now: u64,
) -> bool {
    !p.blocked
        && !p.scope.is_empty()
        && scope == Some(&p.scope)
        && p.cooldown_until_ms <= now
        && !retest_due(p, now)
        && p.positive >= 4
        && score_suffices(p.passed, custody_failed, spot_audit_failed)
}

/// Draw once outside the SQLite writer. A persisted countdown gives the
/// same probation probability per completed business draft, capped at ten.
/// Neither a retry nor a restart can redraw a more favorable interval.
pub(super) struct Retest {
    due_ms: u64,
    jobs: u32,
}

impl Retest {
    pub(super) fn draw(now: u64, rng: &mut dyn RandomSource) -> Self {
        let mut draw = TrustRecord {
            canary_due: false,
            ..Default::default()
        };
        let jobs = (1..MAX_JOBS)
            .find(|_| draw.wants_canary(rng))
            .unwrap_or(MAX_JOBS);
        let delay = 22 * HOUR_MS + rng.next_u64() % (2 * HOUR_MS + 1);
        Self {
            due_ms: now.saturating_add(delay).min(i64::MAX as u64),
            jobs,
        }
    }

    pub(super) fn schedule(self, p: &mut DraftProgress) {
        p.retest_due_ms = self.due_ms;
        p.jobs_remaining = self.jobs;
    }
}
