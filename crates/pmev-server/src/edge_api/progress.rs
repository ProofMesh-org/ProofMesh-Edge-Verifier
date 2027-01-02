//! Coarse, read-only qualification for the caller. This endpoint never creates
//! a grant or discloses an assignment, a sample, its type or the expected answer.
use super::{blocking, canary, protocol::answer, EdgeError, Shared, BODY_WAIT};
use crate::http_util::read_body;
use crate::internal_api::ONLINE_WINDOW_MS;
use crate::now_ms;
use axum::body::Body;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use pmev_contract::edge_v2::TrustState;
use pmev_contract::tier::{home_sandbox_cap_mb, HOME_SMALL_LEAF_ESTIMATE_MB};
use serde::Serialize;
use std::{net::SocketAddr, time::Duration};

pub(super) const PATH_ME: &str = "/edge/v2/me";

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum Stage {
    Disabled,
    Waiting,
    Testing,
    Pending,
    Ready,
    Blocked,
}

pub(super) async fn me(
    State(edge): State<Shared>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Body,
) -> Result<Response, EdgeError> {
    let caller = edge.admit(peer, &headers, Duration::ZERO).await?;
    let bytes = read_body(body, 256, BODY_WAIT).await?;
    if !matches!(serde_json::from_slice::<serde_json::Value>(&bytes),
        Ok(serde_json::Value::Object(fields)) if fields.is_empty())
    {
        return Err(EdgeError::INVALID);
    }
    let id = caller.identity;
    let authenticated_member = id.member_id.clone();
    let enrolled = !edge.is_central(&id) && edge.config.draft_probation_for(&id.member_id);
    let pilot = enrolled && !id.trusted && edge.config.formal_compute;
    let listener = edge.clone();
    let reports = edge.metrics.capacity_reports();
    let scope = reports.draft_scope();
    let formal = edge
        .lanes
        .iter()
        .find(|lane| lane.id == "L1")
        .and_then(|lane| edge.formal_scope(&lane.environment));
    let worker = id.worker_id.clone();
    let store = edge.store.clone();
    let (draft_state, formal_state) = blocking(&edge.reads, move || {
        use Stage::*;
        let now = now_ms();
        let record = store.worker(&worker)?;
        if record
            .as_ref()
            .is_some_and(|w| w.trust_state == TrustState::Quarantined)
        {
            return Ok((Blocked, Blocked));
        }
        // Read the pending lease first. A verdict committed in between must
        // already be reflected in the subsequent progress read.
        let pending = store.has_pending_draft_probe(&worker)?;
        let draft = store.draft_progress(&worker)?;
        let (capacity, drained) = reports.for_claim(&worker, now);
        let capacity = capacity.filter(|cap| {
            !drained
                && !cap.center_draining
                && cap.l1_draft
                && cap.probation_member
                && cap.report.capacity_reason == "ok"
                && cap.report.available_slots > 0
                && record.as_ref().is_some_and(|r| {
                    now.saturating_sub(r.last_seen_at_ms) <= ONLINE_WINDOW_MS
                        && cap.free_ram_mb.is_some_and(|free| {
                            let steady = (u64::from(free) * 85 / 100) as u32;
                            home_sandbox_cap_mb(r.profile.total_ram_mb, steady)
                                .min(r.profile.sandbox_cap_ram_mb)
                                .min(r.profile.memory_tier.sandbox_ram_mb())
                                >= HOME_SMALL_LEAF_ESTIMATE_MB
                        })
                })
        });
        let draft_state = if draft.blocked
            || draft.cooldown_until_ms > now
            || (record.is_none() && store.draft_member_blocked(&authenticated_member)?)
        {
            Blocked
        } else if pending {
            Pending
        } else if !enrolled
            || record
                .as_ref()
                .is_some_and(|w| w.trust_state != TrustState::Probation)
        {
            Disabled
        } else if record.as_ref().is_some_and(|w| !canary::can_requalify(w)) {
            Blocked
        } else if scope.is_none() || capacity.is_none() {
            Waiting
        } else if record.as_ref().is_some_and(|w| {
            canary::draft_ready(
                &draft,
                w.custody_failed,
                w.spot_audit_failed,
                scope.as_deref(),
                now,
            )
        }) {
            Ready
        } else {
            Testing
        };
        let formal_state = if !pilot || matches!(draft_state, Disabled) {
            Disabled
        } else if matches!(draft_state, Blocked) {
            Blocked
        } else if !matches!(draft_state, Ready)
            || formal.is_none()
            || !capacity.is_some_and(|cap| {
                !cap.trusted && !cap.central && cap.report.capabilities.contains("lean4:l1")
            })
        {
            Waiting
        } else if let Some(permit) = store
            .formal_permit(&worker, now)?
            .filter(|p| Some(&p.scope) == formal.as_ref())
        {
            if !canary::formal_ready(&store.formal_progress(&permit)?) {
                Testing
            } else if reports
                .permit(&worker, now, HOME_SMALL_LEAF_ESTIMATE_MB)
                .is_some_and(|live| permit.same_grant(&live))
                && listener.ready_for_work(HOME_SMALL_LEAF_ESTIMATE_MB)
                && store.formal_eligible(&permit, now)?
            {
                Ready
            } else {
                Waiting
            }
        } else {
            Waiting
        };
        Ok((draft_state, formal_state))
    })
    .await?;
    let status = serde_json::json!({
        "worker_id": id.worker_id, "member_id": id.member_id, "trusted": id.trusted,
        "draft_state": draft_state, "formal_state": formal_state,
    });
    Ok(answer(
        StatusCode::OK,
        serde_json::to_vec(&status).map_err(|_| EdgeError::INTERNAL)?,
    ))
}
