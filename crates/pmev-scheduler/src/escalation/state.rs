use super::{
    Decision, EscalationPolicy, MemoryTier, ReportBudget, ResourceReport, Terminal, TerminalCause,
    MIB,
};
use serde::{Deserialize, Serialize};

/// Unbelieved reports on one job before only trusted nodes may run it.
const MAX_UNCONFIRMED: u8 = 3;
// A full T1 sandbox can use half the RAM at the 16 GiB admission threshold.
const FULL_T1_BYTES: u64 = (MemoryTier::T1_FULL_RAM_MB / 2) as u64 * MIB;

/// The one report an untrusted member may file on a job.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Reporter {
    worker_id: String,
    member_id: String,
    tier: MemoryTier,
    limit_bytes: u64,
    runaway: bool,
    believed: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EscalationState {
    policy: EscalationPolicy,
    min_tier: MemoryTier,
    /// Never below `min_tier`.
    preferred_tier: MemoryTier,
    escalations: u8,
    trusted_only: bool,
    unconfirmed: u8,
    reporters: Vec<Reporter>,
}

impl EscalationState {
    /// `min_tier` and `escalations` are zero-history values for a new job, or the stored
    /// `min_memory_tier` and `infra_oom_escalations` after a restart.
    pub fn new(policy: EscalationPolicy, min_tier: MemoryTier, escalations: u8) -> Self {
        Self {
            policy,
            min_tier,
            preferred_tier: min_tier,
            escalations,
            trusted_only: false,
            unconfirmed: 0,
            reporters: Vec::new(),
        }
    }

    pub fn restrict_to_trusted(&mut self) {
        self.trusted_only = true;
    }

    /// For the store, which returns it unchanged after a restart. It stays small: only a
    /// few members can report before trusted nodes take over.
    pub fn to_json(&self) -> String {
        // A plain struct with string keys always serializes.
        serde_json::to_string(self).unwrap_or_default()
    }

    /// `None` for anything [`EscalationState::to_json`] did not write.
    pub fn from_json(text: &str) -> Option<Self> {
        serde_json::from_str(text).ok()
    }

    pub fn min_tier(&self) -> MemoryTier {
        self.min_tier
    }

    pub fn preferred_tier(&self) -> MemoryTier {
        self.preferred_tier
    }

    pub fn escalations(&self) -> u8 {
        self.escalations
    }

    pub fn trusted_only(&self) -> bool {
        self.trusted_only
    }

    /// Members that may not run this job again. Trusted nodes are never excluded.
    pub fn excluded_members(&self) -> Vec<String> {
        self.reporters.iter().map(|r| r.member_id.clone()).collect()
    }

    /// A hard change must be supported by this lease and, outside the center,
    /// one independent report. A small lease on any tier can confirm only an
    /// offer floor. Above the full T1 threshold, compare tiers as before.
    fn confirmed_memory(&self, report: &ResourceReport<'_>) -> (Option<MemoryTier>, u32) {
        let mut tier = report.worker_tier;
        let mut limit = report.limit_bytes;
        if !report.trusted {
            let Some(other) = self
                .reporters
                .iter()
                .filter(|r| {
                    r.believed && !r.runaway && !r.member_id.eq_ignore_ascii_case(report.member_id)
                })
                .max_by_key(|r| (r.limit_bytes.min(FULL_T1_BYTES), r.tier))
            else {
                return (None, 0);
            };
            tier = tier.min(other.tier);
            limit = limit.min(other.limit_bytes);
        }
        if limit >= FULL_T1_BYTES {
            (Some(tier), 0)
        } else {
            (None, (limit / MIB) as u32 + 1)
        }
    }

    /// Whether too little time is left for another run.
    fn out_of_time(&self, now_ms: u64) -> bool {
        now_ms.saturating_add(self.policy.min_run_ms) > self.policy.deadline_ms
    }

    /// `central` says whether a machine of the center can take the job. Then its result
    /// decides. Otherwise two members have to agree before the job ends; one alone only
    /// sends it back to the queue, see decision D33.
    pub fn observe(
        &mut self,
        budget: &mut ReportBudget,
        report: &ResourceReport<'_>,
        central: bool,
        now_ms: u64,
    ) -> Decision {
        self.observe_inner(report, central, now_ms, |member, now| {
            budget.spend(member, now)
        })
    }

    /// Evaluate `report` against `budget` without mutating `budget`. Returns the resulting
    /// [`Decision`] and whether a non-trusted report would consume one budget slot upon commit.
    pub fn preview(
        &mut self,
        budget: &ReportBudget,
        report: &ResourceReport<'_>,
        central: bool,
        now_ms: u64,
    ) -> (Decision, bool) {
        let mut spent = false;
        let decision = self.observe_inner(report, central, now_ms, |member, now| {
            let ok = budget.can_spend(member, now);
            if ok {
                spent = true;
            }
            ok
        });
        (decision, spent)
    }

    fn observe_inner(
        &mut self,
        report: &ResourceReport<'_>,
        central: bool,
        now_ms: u64,
        mut allow_budget: impl FnMut(&str, u64) -> bool,
    ) -> Decision {
        if report.worker_tier < self.min_tier {
            return Decision::Stale;
        }
        // An untrusted member speaks once per job, whichever of its machines reports.
        let repeated = !report.trusted
            && self
                .reporters
                .iter()
                .any(|r| r.member_id.eq_ignore_ascii_case(report.member_id));
        let believed = report.consistent()
            && !repeated
            && (report.trusted || allow_budget(report.member_id, now_ms));
        let runaway = report.runaway();
        if !repeated && !report.trusted {
            self.reporters.push(Reporter {
                worker_id: report.worker_id.to_owned(),
                member_id: report.member_id.to_owned(),
                tier: report.worker_tier,
                limit_bytes: report.limit_bytes,
                runaway,
                believed,
            });
        }

        let mut escalated = false;
        let mut min_offer_mb = 0;
        let cause = if !believed {
            if report.trusted
                && (self.trusted_only
                    || (report.low_peak_memory() && report.worker_tier.next().is_none()))
            {
                Some(TerminalCause::Unverifiable)
            } else {
                self.unconfirmed = self.unconfirmed.saturating_add(1);
                self.trusted_only |= central && self.unconfirmed >= MAX_UNCONFIRMED;
                None
            }
        } else if runaway || self.policy.max_escalations == 0 {
            // Runaway limits and glue jobs are independent of the tier.
            let confirmed = report.trusted
                || (!central
                    && self
                        .reporters
                        .iter()
                        .filter(|r| r.believed && r.runaway == runaway)
                        .nth(1)
                        .is_some());
            self.trusted_only |= central;
            confirmed.then_some(if runaway {
                TerminalCause::Runaway
            } else if report.worker_tier.next().is_none() {
                TerminalCause::TopTier
            } else {
                TerminalCause::EscalationNotAllowed
            })
        } else {
            let (confirmed, floor) = self.confirmed_memory(report);
            min_offer_mb = floor;
            if let Some(next) = report.worker_tier.next() {
                if next > self.preferred_tier {
                    self.preferred_tier = next;
                    self.escalations = self.escalations.saturating_add(1);
                    escalated = true;
                }
                if let Some(tier) = confirmed.and_then(MemoryTier::next) {
                    self.min_tier = self.min_tier.max(tier);
                }
                None
            } else {
                // D33: a partial offer cannot confirm exhaustion of T4.
                self.trusted_only |= central && report.limit_bytes >= FULL_T1_BYTES;
                (confirmed == Some(MemoryTier::T4_128G) && (report.trusted || !central))
                    .then_some(TerminalCause::TopTier)
            }
        };
        if let Some(cause) = cause {
            return Decision::Finish(self.terminal(cause, report.attempt));
        }
        // Without the center the job goes on until its total time limit, see decision D33.
        if report.trusted && self.out_of_time(now_ms) {
            let cause = TerminalCause::DeadlineExceeded;
            return Decision::Finish(self.terminal(cause, report.attempt));
        }
        Decision::Retry {
            attempt: report.attempt,
            min_tier: self.min_tier,
            min_offer_mb,
            preferred_tier: self.preferred_tier,
            trusted_only: self.trusted_only,
            escalated,
        }
    }

    /// Names untrusted workers whose memory reports a later run contradicts. Only a trusted
    /// run that peaked at no more than half the reporter's limit counts, because peak
    /// memory varies between machines. Feed the result to reputation, not to quarantine.
    pub fn contradicted_by(&self, trusted_run: bool, peak_bytes: u64) -> Vec<&str> {
        if !trusted_run || peak_bytes == 0 {
            return Vec::new();
        }
        self.reporters
            .iter()
            .filter(|r| !r.runaway && peak_bytes <= r.limit_bytes / 2)
            .map(|r| r.worker_id.as_str())
            .collect()
    }

    fn terminal(&self, cause: TerminalCause, attempt: u32) -> Terminal {
        Terminal {
            cause,
            attempt,
            detail: format!(
                "{cause} (tier T{}, {} escalations)",
                self.min_tier.as_u8(),
                self.escalations
            ),
        }
    }
}
