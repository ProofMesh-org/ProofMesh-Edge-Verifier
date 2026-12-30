//! Resource reports and deferred effects applied after a submission commits.

use super::{MemoryTier, OomReport, OomTrigger, Scheduler, HOLD_MS, MIB};
use pmev_scheduler::escalation::{
    Decision, EscalationPolicy, EscalationState, ResourceEvidence, ResourceReport,
};
use pmev_store::{LeaseLookup, ResourceDecision, StoreError, WorkerReport};

impl Scheduler {
    /// Applied only after the first successful submission of this edge lease.
    pub(crate) fn prefer_center_once(&self, lease: &LeaseLookup) -> ResourceReportEffect {
        ResourceReportEffect {
            center_check: Some((
                lease.lane_id.clone(),
                lease.lease.request_id.clone(),
                lease.lease.epoch,
            )),
            now_ms: (self.clock)(),
            ..Default::default()
        }
    }

    /// Decide what follows a report of too little memory and immediately apply the
    /// scheduler-side budget and hold-back updates.
    pub fn resource_report(
        &self,
        lease: &LeaseLookup,
        worker_id: &str,
        trusted: bool,
        report: &OomReport,
    ) -> Result<WorkerReport, StoreError> {
        let (worker_report, effect) =
            self.prepare_resource_report(lease, worker_id, trusted, report)?;
        self.commit_resource_report(effect);
        Ok(worker_report)
    }

    /// Compute the [`WorkerReport`] for an OOM report without mutating [`ReportBudget`](pmev_scheduler::escalation::ReportBudget) or
    /// `held_back`. Call [`Scheduler::commit_resource_report`] only after `store.submit`
    /// commits without replay.
    pub fn prepare_resource_report(
        &self,
        lease: &LeaseLookup,
        worker_id: &str,
        trusted: bool,
        report: &OomReport,
    ) -> Result<(WorkerReport, ResourceReportEffect), StoreError> {
        let now_ms = (self.clock)();
        let request_id = &lease.lease.request_id;
        let record = self
            .store
            .worker(worker_id)?
            .ok_or(StoreError::UnknownWorker)?;
        let member_id = record.profile.member_id;
        let before = self.store.escalation(&lease.lane_id, request_id)?;
        let (min_tier, preferred_tier, escalations, allowed, trusted_only) = match &before {
            Some(b) => (
                b.min_tier,
                b.preferred_tier,
                b.escalations,
                b.escalation_allowed,
                b.trusted_only,
            ),
            // The answer must not tell a canary from a job.
            None => (MemoryTier::T1_16G, MemoryTier::T1_16G, 0, true, false),
        };
        let saved = before.as_ref().and_then(|b| b.state.as_deref());
        let mut state = saved
            .and_then(EscalationState::from_json)
            .unwrap_or_else(|| {
                // Waiting in the queue is free, see decision D29.
                let first_start_ms = before
                    .as_ref()
                    .and_then(|b| b.first_started_at_ms)
                    .unwrap_or(lease.lease.acquired_at_ms);
                let policy = if allowed {
                    EscalationPolicy::leaf(first_start_ms)
                } else {
                    EscalationPolicy::glue(first_start_ms)
                };
                let escalations = u8::try_from(escalations).unwrap_or(u8::MAX);
                EscalationState::new(policy, min_tier, escalations)
            });
        if trusted_only {
            state.restrict_to_trusted();
        }
        let numbers = ResourceReport {
            worker_id,
            member_id: &member_id,
            worker_tier: lease.worker_tier,
            trusted,
            evidence: match report.trigger {
                OomTrigger::MemoryMax => ResourceEvidence::MemoryCap,
                // The message has no figures; the trigger stands for these.
                OomTrigger::PsiThrash => ResourceEvidence::PressureStall {
                    stalled_percent: 20,
                    duration_ms: 60_000,
                },
            },
            peak_bytes: (u64::from(report.peak_rss_mb) + u64::from(report.peak_zram_mb)) * MIB,
            limit_bytes: u64::from(lease.memory_cap_mb) * MIB,
            attempt: lease.lease.attempt,
        };
        let environment = self
            .store
            .job(&lease.lane_id, request_id)?
            .map(|job| job.request.environment_id);
        let (decision, spent_budget) = {
            let shared = self.state();
            let central = environment
                .is_some_and(|id| shared.central_can_run(&id, lease.worker_tier.max(min_tier)));
            state.preview(&shared.budget, &numbers, central, now_ms)
        };
        let hold_back = matches!(decision, Decision::Retry { escalated, .. } if escalated)
            .then(|| (lease.lane_id.clone(), request_id.clone()));
        let effect = if !trusted && numbers.low_peak_memory() {
            self.prefer_center_once(lease)
        } else {
            ResourceReportEffect {
                budget_member: spent_budget.then(|| member_id.clone()),
                hold_back,
                now_ms,
                center_check: None,
            }
        };
        let mut detail = format!(
            "{} peak_rss_mb={} peak_zram_mb={} limit_mb={}",
            match report.trigger {
                OomTrigger::MemoryMax => "memory_max",
                OomTrigger::PsiThrash => "psi_thrash",
            },
            report.peak_rss_mb,
            report.peak_zram_mb,
            lease.memory_cap_mb,
        );
        let next = match decision {
            Decision::Retry {
                min_tier,
                min_offer_mb,
                preferred_tier,
                trusted_only,
                ..
            } => ResourceDecision::Retry {
                min_tier,
                min_offer_mb,
                preferred_tier,
                trusted_only,
            },
            Decision::Finish(terminal) => {
                detail = format!("{}; {detail}", terminal.detail);
                ResourceDecision::Finish
            }
            // The job has moved up while this node was running it.
            Decision::Stale => ResourceDecision::Retry {
                min_tier,
                min_offer_mb: 0,
                preferred_tier,
                trusted_only,
            },
        };
        let exclude_member = !trusted
            && state
                .excluded_members()
                .iter()
                .any(|m| m.eq_ignore_ascii_case(&member_id));
        Ok((
            WorkerReport::OomExceededTier {
                detail,
                next,
                exclude_member,
                state: state.to_json(),
            },
            effect,
        ))
    }

    /// Apply the deferred scheduler state mutations from [`Scheduler::prepare_resource_report`]
    /// once the corresponding submission has committed in the store.
    pub fn commit_resource_report(&self, effect: ResourceReportEffect) {
        if effect.budget_member.is_none()
            && effect.hold_back.is_none()
            && effect.center_check.is_none()
        {
            return;
        }
        let mut shared = self.state();
        if let Some((lane, request, epoch)) = effect.center_check {
            shared.center_checks.insert(
                (lane, request),
                (epoch, effect.now_ms.saturating_add(HOLD_MS)),
            );
        }
        if let Some(member_id) = effect.budget_member {
            let _ = shared.budget.record_spend(&member_id, effect.now_ms);
        }
        if let Some(key) = effect.hold_back {
            shared
                .held_back
                .insert(key, effect.now_ms.saturating_add(HOLD_MS));
        }
    }
}

/// Deferred scheduler-side mutations produced by [`Scheduler::prepare_resource_report`].
#[derive(Debug, Clone, Default)]
pub struct ResourceReportEffect {
    center_check: Option<(String, String, u64)>,
    budget_member: Option<String>,
    hold_back: Option<(String, String)>,
    now_ms: u64,
}
