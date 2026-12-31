//! A recent draft renewal can briefly remove the last public L1 offer.
//! Only the ordinary admission transaction can reserve a slot or decide.

use super::{stats, store_error, AdmissionPool, CapacityReports, Lane};
use crate::{edge_api::canary::formal_scope, http_util::stopped, now_ms};
use pmev_contract::{edge_v2::TrustState, lane::LeanLane, pm_v1::DRAFT_CAPABILITY};
use pmev_scheduler::stealth_canary::TrustRecord;
use pmev_store::{FormalPermit, HostCapacityWorker};
use tokio::time::{sleep, sleep_until, Duration, Instant};

/// Runs on the writer before the first question may even have been issued.
/// The store checks the permit, exam version, leases and reservations.
pub(super) fn candidate(
    reports: &CapacityReports,
    worker: &HostCapacityWorker,
    now: u64,
    required_mb: u32,
) -> bool {
    let p = &worker.draft_progress;
    let due = p.retest_due_ms;
    // A submitted probe still awaits grading but has released its CPU slot.
    // The store checks every outstanding lease belongs to this renewal.
    let probing = worker.active_lease_count <= 1 && worker.pending_draft_probe;
    let trust = TrustRecord {
        canary_passed: p.passed,
        custody_failed: worker.custody_failed,
        spot_audit_failed: worker.spot_audit_failed,
        ..Default::default()
    };
    if due == 0
        || now
            .checked_sub(due)
            .is_none_or(|age| age > pmev_store::admission::RETEST_GRACE_MS)
        || worker.trust_state != TrustState::Probation
        || p.blocked
        || p.cooldown_until_ms > now
        || p.positive < 4
        || !trust.qualifies_for_active()
        || worker.active_jobs != 0
        || (worker.active_lease_count != 0 && !probing)
        || p.scope.is_empty()
        || reports.draft_scope().as_ref() != Some(&p.scope)
        || reports.audit_unavailable()
    {
        return false;
    }
    let (Some(cap), false) = reports.for_claim(&worker.worker_id, now) else {
        return false;
    };
    let report = &cap.report;
    if cap.central
        || cap.trusted
        || !cap.probation_member
        || !cap.l1_draft
        || !cap
            .effective_kinds
            .iter()
            .any(|k| k == LeanLane::L1Draft.name())
        || !report.capabilities.contains(DRAFT_CAPABILITY)
        || !report.capabilities.contains("lean4:l1")
        || stats::draft_memory_ceiling_mb(worker, &cap).is_none_or(|mb| mb < required_mb)
    {
        return false;
    }
    match report.capacity_reason.as_str() {
        "ok" => report.available_slots > 0,
        // Only the probe itself, or a heartbeat still counting the draft
        // whose completion exhausted the countdown, can explain a full slot.
        "slots_busy" if report.effective_slots == 1 && report.active_slots == 1 => {
            let heartbeat = cap.expires_at_ms.saturating_sub(CapacityReports::LEASE_MS);
            probing || (p.jobs_remaining == 0 && heartbeat <= due)
        }
        _ => false,
    }
}

/// A poll published before the wait must not trigger the one final decision.
pub(super) async fn wait(
    lane: &Lane,
    permit: &FormalPermit,
    required_mb: u32,
    until: Instant,
) -> bool {
    let reports = lane.metrics.capacity_reports();
    let start = now_ms();
    let old_until = reports
        .polled_permit(&permit.worker_id, start, required_mb)
        .map_or(
            start.saturating_add(CapacityReports::LEASE_MS),
            |(_, end)| end,
        );
    let renewed = || {
        let now = now_ms();
        let id = &permit.worker_id;
        let (offer, poll_until) = reports.polled_permit(id, now, required_mb)?;
        if poll_until <= old_until || !permit.same_grant(&offer) {
            return None;
        }
        let reviewer = lane.pool.as_ref()?.reviewer_worker.as_deref()?;
        let (Some(cap), false) = reports.for_claim(id, now) else {
            return None;
        };
        (cap.report.capacity_reason == "ok"
            && cap.report.available_slots > 0
            // The new poll bounds the profile. A later heartbeat can still
            // narrow the free-RAM part of the budget independently.
            && stats::heartbeat_budget_mb(&cap, u32::MAX).is_some_and(|mb| mb >= required_mb)
            && formal_scope(&reports.draft_scope()?) == offer.scope
            && reports.reviewer_ready(reviewer, now, required_mb))
        .then_some(offer)
    };
    let recovered = async {
        loop {
            sleep(Duration::from_millis(150)).await;
            let Some(offer) = renewed() else { continue };
            let reader = lane.clone();
            let eligible = lane
                .gates
                .reads
                .try_run(move || {
                    // The review registry lock can outlive the deadline.
                    if !reader
                        .pool
                        .as_ref()
                        .is_some_and(AdmissionPool::review_ready)
                        || Instant::now() >= until
                        || reader.shutdown.has_changed().is_err()
                        || *reader.shutdown.borrow()
                    {
                        return Ok(false);
                    }
                    reader
                        .store
                        .formal_eligible(&offer, now_ms())
                        .map_err(store_error)
                })
                .await;
            if matches!(eligible, Ok(true)) && renewed().is_some() {
                break;
            }
        }
    };
    let mut shutdown = lane.shutdown.clone();
    tokio::select! {
        biased;
        () = stopped(&mut shutdown) => false,
        () = sleep_until(until) => true,
        () = recovered => true,
    }
}

#[cfg(test)]
mod tests;
