//! Lossless escalation of resource failures through the memory tiers T1 to T4.
//!
//! A resource report never proves anything about the proof: it either sends the job to
//! another node under the same attempt number or ends it as `infra_fault/resource_limit`.
//! It never becomes `proof_rejected`, which the Host treats as final.
//!
//! Reports come from untrusted machines. One untrusted report only excludes its member and
//! names the next tier as preferred: the scheduler looks there first, but other members may
//! still run the job on the old tier. The smallest permitted tier rises, and a job ends
//! early, only when a trusted node or a second member agrees; see decision D35. Each
//! member has a budget of believed reports.

use std::collections::{HashMap, VecDeque};
use std::fmt;

use pmev_contract::pm_v1::{FailureClass, Outcome};
use pmev_contract::tier::MemoryTier;
use serde::{Deserialize, Serialize};

/// Believed untrusted reports per member and window.
pub const REPORT_QUOTA: usize = 6;
pub const REPORT_WINDOW_MS: u64 = 60 * 60 * 1_000;
const MAX_TRACKED_MEMBERS: usize = 16_384;
/// Unbelieved reports on one job before only trusted nodes may run it.
const MAX_UNCONFIRMED: u8 = 3;
const MIB: u64 = 1 << 20;
// A full T1 sandbox can use half the RAM at the 16 GiB admission threshold.
const FULL_T1_BYTES: u64 = (MemoryTier::T1_FULL_RAM_MB / 2) as u64 * MIB;
/// Pressure stall limits of the sandbox: more than 20% for 60 s.
const PSI_PERCENT: u8 = 20;
const PSI_DURATION_MS: u64 = 60_000;
/// 2 GiB written, or 2 GiB/s of resident-set growth from a worker that turned that rule on. It
/// is off by default (docs/DECISIONS.md D43).
const RUNAWAY_BYTES: u64 = 2 << 30;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResourceEvidence {
    /// The sandbox hit its hard memory limit.
    MemoryCap,
    /// The worker stopped a job that was thrashing.
    PressureStall {
        stalled_percent: u8,
        duration_ms: u64,
    },
    /// Resident memory grew faster than 2 GiB/s.
    RssSlope { bytes_per_second: u64 },
    /// The job wrote more than the file-size limit.
    FileSizeCap { written_bytes: u64 },
}

#[derive(Clone, Copy, Debug)]
pub struct ResourceReport<'a> {
    pub worker_id: &'a str,
    /// Both from the authenticated session, as is `worker_tier`.
    pub member_id: &'a str,
    pub worker_tier: MemoryTier,
    pub trusted: bool,
    pub evidence: ResourceEvidence,
    pub peak_bytes: u64,
    /// The memory limit written into the lease, not a value from the report.
    pub limit_bytes: u64,
    /// `authoritative_attempts` of the lease; returned unchanged.
    pub attempt: u32,
}

impl ResourceReport<'_> {
    /// Checks the numbers against each other. It rejects careless lies only.
    fn consistent(&self) -> bool {
        let peak_at_least = |percent: u128| {
            self.limit_bytes > 0
                && u128::from(self.peak_bytes) * 100 >= u128::from(self.limit_bytes) * percent
        };
        match self.evidence {
            ResourceEvidence::MemoryCap => peak_at_least(90),
            ResourceEvidence::PressureStall {
                stalled_percent,
                duration_ms,
            } => {
                (PSI_PERCENT..=100).contains(&stalled_percent)
                    && duration_ms >= PSI_DURATION_MS
                    && peak_at_least(50)
            }
            ResourceEvidence::RssSlope { bytes_per_second } => bytes_per_second >= RUNAWAY_BYTES,
            ResourceEvidence::FileSizeCap { written_bytes } => written_bytes >= RUNAWAY_BYTES,
        }
    }

    /// Legacy Lean allocation failures warrant a center check, but do
    /// not establish sandbox exhaustion or a permanent trust restriction.
    pub fn low_peak_memory(&self) -> bool {
        self.evidence == ResourceEvidence::MemoryCap
            && self.limit_bytes > 0
            && self.peak_bytes > 0
            && !self.consistent()
    }

    fn runaway(&self) -> bool {
        matches!(
            self.evidence,
            ResourceEvidence::RssSlope { .. } | ResourceEvidence::FileSizeCap { .. }
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TerminalCause {
    /// Confirmed out of memory on T4.
    TopTier,
    /// This kind of job may not move to a larger tier.
    EscalationNotAllowed,
    /// Confirmed runaway memory growth or disk writes.
    Runaway,
    /// No time left for another run.
    DeadlineExceeded,
    /// Even a trusted node sent a report that contradicts itself.
    Unverifiable,
}

impl fmt::Display for TerminalCause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TopTier => "memory limit exceeded on the largest tier",
            Self::EscalationNotAllowed => {
                "memory limit exceeded and this job is not eligible for a larger tier"
            }
            Self::Runaway => "runaway memory growth or disk writes",
            Self::DeadlineExceeded => "time budget exhausted before a run could finish",
            Self::Unverifiable => "resource failure could not be verified",
        })
    }
}

/// Final state of a job that ran out of resources: `completed` with a signed
/// `infra_fault/resource_limit` receipt. The Host may retry it under a new request ID.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Terminal {
    pub cause: TerminalCause,
    pub attempt: u32,
    pub detail: String,
}

impl Terminal {
    pub const OUTCOME: Outcome = Outcome::InfraFault;
    pub const FAILURE_CLASS: FailureClass = FailureClass::ResourceLimit;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decision {
    /// Queue again under the same `attempt`. `min_tier` and `trusted_only` are the new
    /// routing constraints and `preferred_tier` is advice. `escalated` means that the
    /// latter rose, which counts as one of `infra_oom_escalations`.
    Retry {
        attempt: u32,
        min_tier: MemoryTier,
        /// Tighten the existing estimate to at least this many MiB, or zero for no change.
        min_offer_mb: u32,
        preferred_tier: MemoryTier,
        trusted_only: bool,
        escalated: bool,
    },
    Finish(Terminal),
    /// The job has already moved past the reporter's tier. Drop the report.
    Stale,
}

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

/// Limits fixed when the job first ran. Waiting for that first run costs nothing, see
/// decision D29.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EscalationPolicy {
    /// Zero for glue checks, which must answer within the Host's 20 s wait.
    pub max_escalations: u8,
    /// Absolute end of the total budget, counted from the first start.
    pub deadline_ms: u64,
    /// Shortest run worth starting. With less time left the job ends when the center
    /// reports it.
    pub min_run_ms: u64,
}

/// Run budgets, counted from the first start. Jobs should be queued with the same value,
/// so that one nobody can take any more ends as well.
pub const LEAF_BUDGET_MS: u64 = 1_500_000;
pub const GLUE_BUDGET_MS: u64 = 18_000;

impl EscalationPolicy {
    pub fn leaf(first_start_ms: u64) -> Self {
        Self {
            max_escalations: 3,
            deadline_ms: first_start_ms.saturating_add(LEAF_BUDGET_MS),
            min_run_ms: 60_000,
        }
    }

    pub fn glue(first_start_ms: u64) -> Self {
        Self {
            max_escalations: 0,
            deadline_ms: first_start_ms.saturating_add(GLUE_BUDGET_MS),
            min_run_ms: 2_000,
        }
    }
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

/// Sliding-window budget of believed reports per member, shared by all jobs.
#[derive(Debug, Default)]
pub struct ReportBudget {
    spent: HashMap<String, VecDeque<u64>>,
}

impl ReportBudget {
    pub fn new() -> Self {
        Self::default()
    }

    fn expire(times: &mut VecDeque<u64>, now_ms: u64) {
        while times
            .front()
            .is_some_and(|&t| now_ms.saturating_sub(t) >= REPORT_WINDOW_MS)
        {
            times.pop_front();
        }
    }

    /// Whether `member_id` has an available report slot at `now_ms` without mutating state.
    pub fn can_spend(&self, member_id: &str, now_ms: u64) -> bool {
        if let Some(times) = self.spent.get(member_id) {
            let active = times
                .iter()
                .filter(|&&t| now_ms.saturating_sub(t) < REPORT_WINDOW_MS)
                .count();
            return active < REPORT_QUOTA;
        }
        if self.spent.len() < MAX_TRACKED_MEMBERS {
            return true;
        }
        let active_members = self
            .spent
            .values()
            .filter(|times| {
                times
                    .iter()
                    .any(|&t| now_ms.saturating_sub(t) < REPORT_WINDOW_MS)
            })
            .count();
        active_members < MAX_TRACKED_MEMBERS
    }

    /// Record one spent report slot for `member_id` at `now_ms`.
    pub fn record_spend(&mut self, member_id: &str, now_ms: u64) -> bool {
        self.spend(member_id, now_ms)
    }

    fn spend(&mut self, member_id: &str, now_ms: u64) -> bool {
        if !self.spent.contains_key(member_id) && self.spent.len() >= MAX_TRACKED_MEMBERS {
            self.spent.retain(|_, times| {
                Self::expire(times, now_ms);
                !times.is_empty()
            });
            if self.spent.len() >= MAX_TRACKED_MEMBERS {
                return false;
            }
        }
        let times = self.spent.entry(member_id.to_owned()).or_default();
        Self::expire(times, now_ms);
        if times.len() >= REPORT_QUOTA {
            return false;
        }
        times.push_back(now_ms);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::MemoryTier::{T1_16G as T1, T2_32G as T2, T3_64G as T3, T4_128G as T4};
    use super::*;

    const GIB: u64 = 1 << 30;

    fn oom<'a>(member: &'a str, tier: MemoryTier, trusted: bool) -> ResourceReport<'a> {
        ResourceReport {
            worker_id: member,
            member_id: member,
            worker_tier: tier,
            trusted,
            evidence: ResourceEvidence::MemoryCap,
            peak_bytes: 8 * GIB,
            limit_bytes: 8 * GIB,
            attempt: 2,
        }
    }

    fn leaf(tier: MemoryTier) -> EscalationState {
        EscalationState::new(EscalationPolicy::leaf(0), tier, 0)
    }

    fn t1_oom(member: &str, cap_mb: u32) -> ResourceReport<'_> {
        ResourceReport {
            limit_bytes: u64::from(cap_mb) * MIB,
            peak_bytes: u64::from(cap_mb) * MIB,
            ..oom(member, T1, false)
        }
    }

    fn retry(
        min_tier: MemoryTier,
        preferred_tier: MemoryTier,
        trusted_only: bool,
        escalated: bool,
    ) -> Decision {
        Decision::Retry {
            attempt: 2,
            min_tier,
            min_offer_mb: 0,
            preferred_tier,
            trusted_only,
            escalated,
        }
    }

    fn cause(decision: Decision) -> Option<TerminalCause> {
        match decision {
            Decision::Finish(t) => {
                assert_eq!(t.attempt, 2);
                assert!(!t.detail.is_empty() && t.detail.len() < 200);
                Some(t.cause)
            }
            _ => None,
        }
    }

    #[test]
    fn climbs_every_tier_without_spending_attempts_then_ends() {
        let (mut s, mut b) = (leaf(T1), ReportBudget::new());
        assert_eq!(
            s.observe(&mut b, &oom("a", T1, false), true, 0),
            retry(T1, T2, false, true)
        );
        assert_eq!(
            s.observe(&mut b, &oom("b", T2, false), true, 0),
            retry(T2, T3, false, true)
        );
        assert_eq!(
            s.observe(&mut b, &oom("c", T3, false), true, 0),
            retry(T3, T4, false, true)
        );
        assert_eq!(s.escalations(), 3);
        assert_eq!(s.excluded_members(), ["a", "b", "c"]);
        // One untrusted T4 report is not enough; a trusted one is.
        assert_eq!(
            s.observe(&mut b, &oom("d", T4, false), true, 0),
            retry(T3, T4, true, false)
        );
        let end = s.observe(&mut b, &oom("center", T4, true), true, 0);
        assert_eq!(cause(end), Some(TerminalCause::TopTier));
        assert_eq!(Terminal::OUTCOME, Outcome::InfraFault);
        assert_eq!(Terminal::FAILURE_CLASS, FailureClass::ResourceLimit);
    }

    #[test]
    fn saved_state_goes_on_exactly_where_it_stopped() {
        let (mut s, mut b) = (leaf(T3), ReportBudget::new());
        s.observe(&mut b, &oom("a", T3, false), true, 0);
        s.observe(&mut b, &oom("b", T4, false), true, 0);
        let text = s.to_json();
        let mut restored = EscalationState::from_json(&text).unwrap();
        assert_eq!(restored, s);
        assert_eq!(restored.excluded_members(), ["a", "b"]);
        assert!(restored.trusted_only());
        // The first T4 report still counts, so the second member settles it.
        let end = restored.observe(&mut b, &oom("c", T4, false), false, 0);
        assert_eq!(cause(end), Some(TerminalCause::TopTier));
        for bad in [
            String::new(),
            "{}".into(),
            text.replacen('{', "{\"x\":1,", 1),
            text.replace("\"preferred_tier\":4", "\"preferred_tier\":9"),
        ] {
            assert_ne!(bad, text);
            assert_eq!(EscalationState::from_json(&bad), None, "{bad}");
        }
    }

    #[test]
    fn second_independent_member_confirms_the_top_tier() {
        let (mut s, mut b) = (leaf(T4), ReportBudget::new());
        s.observe(&mut b, &oom("a", T4, false), false, 0);
        // The same member on another machine confirms nothing.
        let mut again = oom("a", T4, false);
        again.worker_id = "a2";
        assert_eq!(cause(s.observe(&mut b, &again, false, 0)), None);
        assert_eq!(
            cause(s.observe(&mut b, &oom("b", T4, false), false, 0)),
            Some(TerminalCause::TopTier)
        );
        // While the center can take the job, its result decides.
        let mut s = leaf(T4);
        for member in ["a", "b", "c"] {
            let decision = s.observe(&mut b, &oom(member, T4, false), true, 0);
            assert_eq!(decision, retry(T4, T4, true, false));
        }
        let end = s.observe(&mut b, &oom("center", T4, true), true, 0);
        assert_eq!(cause(end), Some(TerminalCause::TopTier));
    }

    #[test]
    fn escalates_past_the_tier_that_actually_failed() {
        let (mut s, mut b) = (leaf(T1), ReportBudget::new());
        assert_eq!(
            s.observe(&mut b, &oom("a", T3, false), true, 0),
            retry(T1, T4, false, true)
        );
        // T1 is confirmed as too small by a report from T1 and one from above.
        assert_eq!(
            s.observe(&mut b, &oom("b", T1, false), true, 0),
            retry(T2, T4, false, false)
        );
        assert_eq!(
            s.observe(&mut b, &oom("c", T1, false), true, 0),
            Decision::Stale
        );
        assert_eq!((s.min_tier(), s.preferred_tier()), (T2, T4));
        assert_eq!(s.escalations(), 1);
    }

    /// Decision D35: otherwise one false report would keep a job from every smaller node.
    #[test]
    fn only_a_second_member_or_the_center_raises_the_smallest_tier() {
        let mut b = ReportBudget::new();
        for central in [true, false] {
            let mut s = leaf(T2);
            let first = s.observe(&mut b, &oom("a", T2, false), central, 0);
            assert_eq!(first, retry(T2, T3, false, true));
            let again = s.observe(&mut b, &oom("A", T2, false), central, 0);
            assert_eq!(again, retry(T2, T3, false, false));
            let second = s.observe(&mut b, &oom("b", T2, false), central, 0);
            assert_eq!(second, retry(T3, T3, false, false));
            assert_eq!(s.escalations(), 1);
        }
        let center = leaf(T2).observe(&mut b, &oom("center", T2, true), true, 0);
        assert_eq!(center, retry(T3, T3, false, true));
        // A report that does not add up confirms nothing.
        let mut s = leaf(T2);
        s.observe(&mut b, &oom("c", T2, false), false, 0);
        let bad = ResourceReport {
            peak_bytes: 0,
            ..oom("d", T2, false)
        };
        let decision = s.observe(&mut b, &bad, false, 0);
        assert_eq!(decision, retry(T2, T3, false, false));
    }

    #[test]
    fn t1_needs_two_full_leases_to_rule_out_the_whole_tier() {
        for (first, second) in [
            (3_072, 4_096),
            (4_096, 3_072),
            (4_096, 4_096),
            (7_167, 8_188),
        ] {
            let (mut s, mut b) = (leaf(T1), ReportBudget::new());
            let mut a = t1_oom("a", first);
            a.peak_bytes = u64::MAX; // The reported peak never sets the floor.
            assert_eq!(s.observe(&mut b, &a, true, 0), retry(T1, T2, false, true));
            let decision = s.observe(&mut b, &t1_oom("b", second), true, 0);
            assert_eq!(
                decision,
                Decision::Retry {
                    attempt: 2,
                    min_tier: T1,
                    min_offer_mb: first.min(second) + 1,
                    preferred_tier: T2,
                    trusted_only: false,
                    escalated: false,
                }
            );
        }

        let (mut s, mut b) = (leaf(T1), ReportBudget::new());
        s.observe(&mut b, &t1_oom("a", 4_096), false, 0);
        s.observe(&mut b, &t1_oom("b", 7_168), false, 0);
        assert_eq!(s.min_tier(), T1);
        let full = s.observe(&mut b, &t1_oom("c", 8_188), false, 0);
        assert_eq!(full, retry(T2, T2, false, false));
        assert_eq!(s.escalations(), 1);
        assert_eq!(
            s.observe(&mut b, &t1_oom("d", 4_096), false, 0),
            Decision::Stale
        );
    }

    #[test]
    fn small_leases_on_any_tier_only_confirm_an_offer_floor() {
        for small in MemoryTier::ALL {
            for other in MemoryTier::ALL {
                for reverse in [false, true] {
                    let (mut s, mut b) = (leaf(T1), ReportBudget::new());
                    let mut reports = [
                        ResourceReport {
                            worker_tier: small,
                            ..t1_oom("small", 4_096)
                        },
                        oom("other", other, false),
                    ];
                    if reverse {
                        reports.reverse();
                    }
                    let first = s.observe(&mut b, &reports[0], false, 0);
                    assert!(matches!(
                        first,
                        Decision::Retry {
                            min_offer_mb: 0,
                            ..
                        }
                    ));
                    let mut restored = EscalationState::from_json(&s.to_json()).unwrap();
                    let second = restored.observe(&mut b, &reports[1], false, 1);
                    assert!(
                        matches!(
                            second,
                            Decision::Retry {
                                min_tier: T1,
                                min_offer_mb: 4_097,
                                attempt: 2,
                                ..
                            }
                        ),
                        "{reports:?}: {second:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn a_later_lease_must_itself_support_the_change() {
        for tier in [T1, T2, T3] {
            let (mut s, mut b) = (leaf(T1), ReportBudget::new());
            s.observe(&mut b, &oom("a", tier, false), false, 0);
            s.observe(&mut b, &oom("b", T4, false), false, 1);
            // The store cannot apply the old pair's tier jump to a smaller lease.
            let small = s.observe(&mut b, &t1_oom("c", 4_096), false, 2);
            assert!(matches!(
                small,
                Decision::Retry {
                    min_tier: T1,
                    min_offer_mb: 4_097,
                    ..
                }
            ));
            let full = s.observe(&mut b, &oom("d", T1, false), false, 3);
            assert_eq!(full, retry(T2, tier.next().unwrap(), false, false));
        }
    }

    #[test]
    fn a_small_top_tier_report_does_not_end_a_job() {
        let small = |member, trusted| ResourceReport {
            worker_tier: T4,
            trusted,
            ..t1_oom(member, 4_096)
        };
        let (mut s, mut b) = (leaf(T4), ReportBudget::new());
        for r in [small("a", false), small("b", false), small("center", true)] {
            let d = s.observe(&mut b, &r, false, 0);
            assert!(matches!(d, Decision::Retry { min_tier: T4, .. }));
        }
        let first = s.observe(&mut b, &oom("c", T4, false), false, 1);
        assert!(matches!(first, Decision::Retry { .. }));
        let second = s.observe(&mut b, &oom("d", T4, false), false, 2);
        assert_eq!(cause(second), Some(TerminalCause::TopTier));
    }

    #[test]
    fn a_small_t1_center_lease_raises_only_the_floor() {
        let (mut s, mut b) = (leaf(T1), ReportBudget::new());
        s.restrict_to_trusted();
        let center = |mb| ResourceReport {
            trusted: true,
            ..t1_oom("center", mb)
        };
        assert_eq!(
            s.observe(&mut b, &center(4_096), true, 0),
            Decision::Retry {
                attempt: 2,
                min_tier: T1,
                min_offer_mb: 4_097,
                preferred_tier: T2,
                trusted_only: true,
                escalated: true,
            }
        );
        assert_eq!(
            s.observe(&mut b, &center(7_168), true, 0),
            retry(T2, T2, true, false)
        );
        assert!(s.excluded_members().is_empty());
    }

    #[test]
    fn only_independent_believed_memory_reports_can_raise_the_t1_floor() {
        let (mut s, mut b) = (leaf(T1), ReportBudget::new());
        for _ in 0..REPORT_QUOTA {
            assert!(b.spend("spent", 0));
        }
        let mut bad = t1_oom("bad", 4_096);
        bad.peak_bytes = 0;
        let mut runaway = t1_oom("runaway", 4_096);
        runaway.evidence = ResourceEvidence::FileSizeCap {
            written_bytes: 2 * GIB,
        };
        for r in [bad, runaway, t1_oom("spent", 4_096)] {
            assert_eq!(s.observe(&mut b, &r, false, 0), retry(T1, T1, false, false));
        }
        let a = t1_oom("a", 4_096);
        assert_eq!(s.observe(&mut b, &a, false, 0), retry(T1, T2, false, true));
        let twin = ResourceReport {
            worker_id: "twin",
            member_id: "A",
            ..a
        };
        assert_eq!(
            s.observe(&mut b, &twin, false, 0),
            retry(T1, T2, false, false)
        );
    }

    #[test]
    fn one_member_moves_a_job_at_most_one_tier() {
        let (mut s, mut b) = (leaf(T1), ReportBudget::new());
        s.observe(&mut b, &oom("evil", T1, false), true, 0);
        for _ in 0..5 {
            s.observe(&mut b, &oom("evil", T2, false), true, 0);
        }
        assert_eq!((s.min_tier(), s.preferred_tier()), (T1, T2));
        assert_eq!(s.escalations(), 1);
        assert!(s.trusted_only());
    }

    #[test]
    fn member_quota_limits_false_reports_across_jobs() {
        let mut b = ReportBudget::new();
        let mut raised = |now| {
            let mut s = EscalationState::new(EscalationPolicy::leaf(now), T1, 0);
            s.observe(&mut b, &oom("evil", T1, false), true, now) == retry(T1, T2, false, true)
        };
        assert_eq!((0..50).filter(|_| raised(0)).count(), REPORT_QUOTA);
        assert!(!raised(REPORT_WINDOW_MS - 1));
        assert!(raised(REPORT_WINDOW_MS));
        // Another member and a trusted node are unaffected.
        for (r, min_tier) in [(oom("good", T1, false), T1), (oom("evil", T1, true), T2)] {
            assert_eq!(
                leaf(T1).observe(&mut b, &r, true, 0),
                retry(min_tier, T2, false, true)
            );
        }
    }

    #[test]
    fn inconsistent_reports_do_not_escalate() {
        let stall = |stalled_percent, duration_ms| ResourceEvidence::PressureStall {
            stalled_percent,
            duration_ms,
        };
        let cases = [
            (ResourceEvidence::MemoryCap, 0, 8 * GIB),
            (ResourceEvidence::MemoryCap, u64::MAX, 0),
            (stall(19, 60_000), 8 * GIB, 8 * GIB),
            (stall(101, 60_000), 8 * GIB, 8 * GIB),
            (stall(50, 59_999), 8 * GIB, 8 * GIB),
            (stall(50, 60_000), GIB, 8 * GIB),
        ];
        for (evidence, peak_bytes, limit_bytes) in cases {
            let report = ResourceReport {
                evidence,
                peak_bytes,
                limit_bytes,
                ..oom("a", T1, false)
            };
            let decision = leaf(T1).observe(&mut ReportBudget::new(), &report, true, 0);
            assert_eq!(decision, retry(T1, T1, false, false), "{evidence:?}");
        }
        let report = ResourceReport {
            evidence: stall(20, 60_000),
            peak_bytes: 4 * GIB,
            ..oom("a", T1, false)
        };
        let decision = leaf(T1).observe(&mut ReportBudget::new(), &report, true, 0);
        assert_eq!(decision, retry(T1, T2, false, true));
    }

    #[test]
    fn low_peak_memory_max_requests_one_center_check_without_proving_oom() {
        let mut budget = ReportBudget::new();
        let edge = ResourceReport {
            peak_bytes: 9791 * MIB,
            limit_bytes: 12288 * MIB,
            ..oom("edge", T4, false)
        };
        let center = ResourceReport {
            trusted: true,
            member_id: "center",
            worker_id: "center",
            ..edge
        };
        assert!(edge.low_peak_memory());
        let mut s = leaf(T4);
        assert_eq!(
            s.preview(&budget, &edge, true, 0),
            (retry(T4, T4, false, false), false)
        );
        assert_eq!(s.excluded_members(), ["edge"]);
        let mut restored = EscalationState::from_json(&s.to_json()).unwrap();
        assert_eq!(
            cause(restored.observe(&mut budget, &center, true, 1)),
            Some(TerminalCause::Unverifiable)
        );
        assert_eq!(restored.escalations(), 0);

        // The first center verdict also decides at T4 even without a live
        // center in the scheduler snapshot. An edge alone never does.
        let mut offline = leaf(T4);
        assert_eq!(
            offline.observe(&mut budget, &edge, false, 0),
            retry(T4, T4, false, false)
        );
        assert_eq!(
            cause(leaf(T4).observe(&mut budget, &center, false, 0)),
            Some(TerminalCause::Unverifiable)
        );

        // Actual center OOM still promotes, even after a suspect edge report.
        let suspect = ResourceReport {
            worker_tier: T1,
            ..edge
        };
        for restricted in [false, true] {
            let mut lower = leaf(T1);
            if restricted {
                lower.restrict_to_trusted();
            }
            assert_eq!(
                lower.observe(&mut budget, &suspect, true, 0),
                retry(T1, T1, restricted, false)
            );
            assert_eq!(
                lower.observe(&mut budget, &oom("center", T1, true), true, 1),
                retry(T2, T2, restricted, true)
            );
        }
    }

    #[test]
    fn unbelieved_reports_lead_to_trusted_nodes_and_an_end() {
        let (mut s, mut b) = (leaf(T1), ReportBudget::new());
        let bad = |member, trusted| ResourceReport {
            peak_bytes: 0,
            ..oom(member, T1, trusted)
        };
        assert_eq!(
            s.observe(&mut b, &bad("a", false), true, 0),
            retry(T1, T1, false, false)
        );
        assert_eq!(
            s.observe(&mut b, &bad("b", false), true, 0),
            retry(T1, T1, false, false)
        );
        assert_eq!(
            s.observe(&mut b, &bad("c", false), true, 0),
            retry(T1, T1, true, false)
        );
        assert_eq!(
            cause(s.observe(&mut b, &bad("center", true), true, 0)),
            Some(TerminalCause::Unverifiable)
        );
    }

    #[test]
    fn runaway_is_a_resource_limit_after_confirmation() {
        for evidence in [
            ResourceEvidence::RssSlope {
                bytes_per_second: 3 * GIB,
            },
            ResourceEvidence::FileSizeCap {
                written_bytes: 2 * GIB,
            },
        ] {
            let (mut s, mut b) = (leaf(T1), ReportBudget::new());
            let report = |member, trusted| ResourceReport {
                evidence,
                ..oom(member, T1, trusted)
            };
            assert_eq!(
                s.observe(&mut b, &report("a", false), true, 0),
                retry(T1, T1, true, false)
            );
            assert_eq!(
                cause(s.observe(&mut b, &report("center", true), true, 0)),
                Some(TerminalCause::Runaway)
            );
        }
    }

    #[test]
    fn glue_never_climbs_and_one_untrusted_report_cannot_end_it() {
        let mut s = EscalationState::new(EscalationPolicy::glue(0), T1, 0);
        let mut b = ReportBudget::new();
        assert_eq!(
            s.observe(&mut b, &oom("a", T1, false), true, 1_000),
            retry(T1, T1, true, false)
        );
        assert_eq!(
            cause(s.observe(&mut b, &oom("center", T1, true), true, 2_000)),
            Some(TerminalCause::EscalationNotAllowed)
        );
        assert_eq!(s.escalations(), 0);
    }

    #[test]
    fn without_central_nodes_a_second_member_decides_and_no_job_is_reserved() {
        let mut b = ReportBudget::new();
        let policy = EscalationPolicy::leaf(0);
        let mut s = EscalationState::new(policy, T4, 0);
        let first = s.observe(&mut b, &oom("a", T4, false), false, 0);
        assert_eq!(first, retry(T4, T4, false, false));
        let end = s.observe(&mut b, &oom("b", T4, false), false, 0);
        assert_eq!(cause(end), Some(TerminalCause::TopTier));

        // Runaway growth and glue checks fail alike on every tier.
        let runaway = |member, tier| ResourceReport {
            evidence: ResourceEvidence::RssSlope {
                bytes_per_second: 3 * GIB,
            },
            ..oom(member, tier, false)
        };
        let mut s = EscalationState::new(policy, T1, 0);
        let first = s.observe(&mut b, &runaway("a", T1), false, 0);
        assert_eq!(first, retry(T1, T1, false, false));
        let end = s.observe(&mut b, &runaway("b", T3), false, 0);
        assert_eq!(cause(end), Some(TerminalCause::Runaway));
        let mut s = EscalationState::new(EscalationPolicy::glue(0), T1, 0);
        let first = s.observe(&mut b, &oom("a", T1, false), false, 0);
        assert_eq!(first, retry(T1, T1, false, false));
        let end = s.observe(&mut b, &oom("b", T2, false), false, 0);
        assert_eq!(cause(end), Some(TerminalCause::EscalationNotAllowed));

        // However many members send reports that do not add up, the job stays open.
        let bad = |member| ResourceReport {
            peak_bytes: 0,
            ..oom(member, T1, false)
        };
        let mut s = EscalationState::new(policy, T1, 0);
        for member in ["a", "a", "a", "b", "c", "d"] {
            let decision = s.observe(&mut b, &bad(member), false, 0);
            assert_eq!(decision, retry(T1, T1, false, false));
        }
        // A lower tier's report does not confirm one on the largest.
        let mut s = EscalationState::new(policy, T3, 0);
        s.observe(&mut b, &oom("d", T3, false), false, 0);
        let decision = s.observe(&mut b, &oom("e", T4, false), false, 0);
        assert_eq!(decision, retry(T3, T4, false, false));
    }

    #[test]
    fn the_time_budget_ends_the_chain() {
        let policy = EscalationPolicy::leaf(1_000);
        let last_start = policy.deadline_ms - policy.min_run_ms;
        let mut b = ReportBudget::new();
        let central = oom("center", T1, true);
        let new = || EscalationState::new(policy, T1, 0);
        assert_eq!(
            new().observe(&mut b, &central, true, last_start),
            retry(T2, T2, false, true)
        );
        assert_eq!(
            cause(new().observe(&mut b, &central, true, last_start + 1)),
            Some(TerminalCause::DeadlineExceeded)
        );
        // Members do not end the job this way, however late they report.
        let mut s = new();
        assert_eq!(
            s.observe(&mut b, &oom("a", T1, false), false, u64::MAX),
            retry(T1, T2, false, true)
        );
        assert_eq!(
            s.observe(&mut b, &oom("b", T2, false), false, u64::MAX),
            retry(T2, T3, false, true)
        );
    }

    #[test]
    fn only_a_clear_trusted_run_contradicts_a_report() {
        let (mut s, mut b) = (leaf(T1), ReportBudget::new());
        s.observe(&mut b, &oom("a", T1, false), true, 0);
        assert!(s.contradicted_by(false, GIB).is_empty());
        assert!(s.contradicted_by(true, 4 * GIB + 1).is_empty());
        assert!(s.contradicted_by(true, 0).is_empty());
        assert_eq!(s.contradicted_by(true, 4 * GIB), ["a"]);
    }
}
