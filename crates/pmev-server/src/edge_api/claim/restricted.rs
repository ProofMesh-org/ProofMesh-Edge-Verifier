//! An optional host grant is separate from both the verifier role and the
//! central machine list. Failure here never adds a lane to the ordinary poll.
use super::{
    blocking, now_ms, Admission, Caller, ClaimFilter, ClaimRequest, Demand, Edge, EdgeError,
    Shared, CLAIM_TTL_MS,
};
use crate::edge_api::{canary::formal_ready, dispatch::Poll};
use crate::internal_api::heartbeat_budget_mb;
use pmev_contract::tier::HOME_SMALL_LEAF_ESTIMATE_MB;
use pmev_store::{ClaimedJob, FormalPermit, FormalPurpose, WorkerProfile};
use tokio::time::Instant;

pub(super) enum Outcome {
    Granted(Grant),
    Waiting(Wait),
}

/// Only a hint to end the old poll. Never usable as a filter or an offer.
pub(super) struct Wait(FormalPermit);

pub(super) struct Grant {
    pub permit: FormalPermit,
    pub ready: bool,
}

impl Edge {
    /// A full or disconnected center must still finish previous work.
    /// Block only new business, leaving the local exam path available.
    pub(in crate::edge_api) fn ready_for_work(&self, required_mb: u32) -> bool {
        !self.metrics.capacity_reports().audit_unavailable()
            && self.review.as_ref().is_some_and(|r| r.decisions_healthy())
            && self
                .scheduler
                .reviewer_ready(self.config.formal_reviewer_worker.as_deref(), required_mb)
    }
}

impl Grant {
    pub fn filter(&self, caller: &Caller, memory_cap_mb: u32) -> ClaimFilter {
        ClaimFilter {
            lane_id: "L1".into(),
            worker_id: caller.identity.worker_id.clone(),
            capabilities: vec!["lean4:l1".into()],
            ip_prefix_16: caller.ip_prefix_16.clone(),
            environment_ids: vec![self.permit.environment_id.clone()],
            start_ttl_ms: CLAIM_TTL_MS,
            trusted: false,
            memory_cap_mb,
            request_id: None,
        }
    }
}

pub(super) async fn admit(
    edge: &Edge,
    caller: &Caller,
    request: &ClaimRequest,
    admission: &Admission,
) -> Option<Outcome> {
    let lane = admission.candidate(edge, request)?;
    let scope = edge.formal_scope(&lane.environment)?;
    let permit = edge
        .formal_permit(caller, &lane.environment, &scope)
        .await
        .ok()??;
    if permit.worker_id != caller.identity.worker_id
        || !permit
            .member_id
            .eq_ignore_ascii_case(&caller.identity.member_id)
        || permit.environment_id != lane.environment
        || permit.scope != scope
        || permit.expires_at_ms <= now_ms()
    {
        return None;
    }
    let store = edge.store.clone();
    let outcome = blocking(&edge.reads, move || {
        let ready = formal_ready(&store.formal_progress(&permit)?);
        if ready && !store.formal_eligible(&permit, now_ms())? {
            return Ok(Outcome::Waiting(Wait(permit)));
        }
        Ok(Outcome::Granted(Grant { permit, ready }))
    })
    .await
    .ok()?;
    let Outcome::Granted(grant) = outcome else {
        return Some(outcome);
    };
    // A slow host request may outlive a report or a checker replacement.
    if edge.formal_scope(&lane.environment).as_ref() != Some(&scope)
        || admission.candidate(edge, request).is_none()
        || grant.permit.expires_at_ms <= now_ms()
    {
        return None;
    }
    // The previous hold may already have cleared while the reviewer is
    // still busy. This is only a re-poll hint, never a formal offer.
    if grant.ready && !edge.ready_for_work(HOME_SMALL_LEAF_ESTIMATE_MB) {
        return Some(Outcome::Waiting(Wait(grant.permit)));
    }
    Some(Outcome::Granted(grant))
}

/// A healthy heartbeat may have renewed since admission. Use its current
/// headroom, without requiring that it match the original report timestamp.
fn can_repoll(edge: &Edge, permit: &FormalPermit, profile: &WorkerProfile) -> bool {
    let now = now_ms();
    let (Some(cap), false) = edge
        .metrics
        .capacity_reports()
        .for_claim(&permit.worker_id, now)
    else {
        return false;
    };
    permit.expires_at_ms > now
        && !cap.trusted
        && !cap.central
        && cap.probation_member
        && cap.l1_draft
        && cap.report.capabilities.contains("lean4:l1")
        && cap.available(
            u64::from(cap.report.active_slots),
            profile.cpu_logical_cores,
        ) > 0
        && heartbeat_budget_mb(&cap, profile.total_ram_mb)
            .is_some_and(|mb| mb >= HOME_SMALL_LEAF_ESTIMATE_MB)
        && edge.ready_for_work(HOME_SMALL_LEAF_ESTIMATE_MB)
}

pub(super) async fn released(
    edge: &Shared,
    poll: &Poll,
    waiting: Option<&Wait>,
    profile: &WorkerProfile,
    started: Instant,
    until: Instant,
) {
    let Some(Wait(permit)) = waiting else {
        return std::future::pending().await;
    };
    for at in super::recheck_times(&permit.worker_id, started, until) {
        tokio::time::sleep_until(at).await;
        if !poll.current() {
            return;
        }
        if permit.expires_at_ms <= now_ms() {
            break;
        }
        let (reader, original, token) = (edge.clone(), permit.clone(), poll.clone());
        let eligible = edge
            .reads
            .try_run(move || {
                // The review registry may block. Keep it off the async poll
                // thread and check cancellation again before reading the store.
                Ok(token.current()
                    && Instant::now() < until
                    && reader.formal_scope(&original.environment_id).as_ref()
                        == Some(&original.scope)
                    && token.current()
                    && Instant::now() < until
                    && reader
                        .store
                        .formal_eligible(&original, now_ms())
                        .unwrap_or(false))
            })
            .await;
        if !poll.current() || (matches!(eligible, Ok(true)) && can_repoll(edge, permit, profile)) {
            return;
        }
    }
    std::future::pending().await
}

pub(super) async fn live(
    edge: &Edge,
    caller: &Caller,
    demand: &Demand,
    claimed: &ClaimedJob,
) -> Result<bool, EdgeError> {
    let Some(old) = &demand.restricted else {
        return Ok(false);
    };
    if old.expires_at_ms <= now_ms()
        || edge.formal_scope(&old.environment_id).as_ref() != Some(&old.scope)
    {
        return Ok(false);
    }
    let Some(current) = edge
        .formal_permit(caller, &old.environment_id, &old.scope)
        .await?
    else {
        return Ok(false);
    };
    if !old.same_grant(&current) {
        return Ok(false);
    }
    let store = edge.store.clone();
    let lease = claimed.lease.lease_ref();
    let purpose = match claimed.job.schedule.canary_kind.as_deref() {
        None => FormalPurpose::Work,
        Some("formal_probe") => FormalPurpose::Probe,
        Some(_) => FormalPurpose::Audit,
    };
    blocking(&edge.reads, move || {
        if !store
            .formal_lease(&lease.lease_id)?
            .is_some_and(|b| b.purpose == purpose && b.permit.same_grant(&current))
            || (purpose == FormalPurpose::Work
                && !store.public_l1_request("L1", &lease.request_id)?)
            || (purpose != FormalPurpose::Probe && !formal_ready(&store.formal_progress(&current)?))
        {
            return Ok(false);
        }
        Ok(store.formal_live(&lease, &current, now_ms())?)
    })
    .await
}
