//! An optional host grant is separate from both the verifier role and the
//! central machine list. Failure here never adds a lane to the ordinary poll.
use super::{
    blocking, now_ms, Admission, Caller, ClaimFilter, ClaimRequest, Demand, Edge, EdgeError,
    CLAIM_TTL_MS,
};
use crate::edge_api::canary::formal_ready;
use pmev_contract::tier::HOME_SMALL_LEAF_ESTIMATE_MB;
use pmev_store::{ClaimedJob, FormalPermit, FormalPurpose};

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
) -> Option<Grant> {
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
    let grant = blocking(&edge.reads, move || {
        let ready = formal_ready(&store.formal_progress(&permit)?);
        if ready && !store.formal_eligible(&permit, now_ms())? {
            return Ok(None);
        }
        Ok(Some(Grant { permit, ready }))
    })
    .await
    .ok()??;
    // A slow host request may outlive a report or a checker replacement.
    if edge.formal_scope(&lane.environment).as_ref() != Some(&scope)
        || admission.candidate(edge, request).is_none()
        || grant.permit.expires_at_ms <= now_ms()
        || (grant.ready && !edge.ready_for_work(HOME_SMALL_LEAF_ESTIMATE_MB))
    {
        return None;
    }
    Some(grant)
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
