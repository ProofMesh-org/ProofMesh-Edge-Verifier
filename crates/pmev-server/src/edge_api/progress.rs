//! Coarse, read-only qualification for the caller. This endpoint never creates
//! a grant or discloses an assignment, a sample, its type or the expected answer.
use super::{blocking, canary, protocol::answer, EdgeError, Shared, BODY_WAIT};
use crate::http_util::read_body;
use crate::internal_api::{heartbeat_budget_mb, ONLINE_WINDOW_MS};
use crate::now_ms;
use axum::body::Body;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use pmev_contract::edge_v2::TrustState;
use pmev_contract::tier::HOME_SMALL_LEAF_ESTIMATE_MB;
use pmev_store::QualificationSnapshot;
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
    let enrolled = !edge.is_central(&id) && edge.config.draft_probation_for(&id.member_id);
    let pilot = enrolled && !id.trusted && edge.config.formal_compute;
    let listener = edge.clone();
    let reports = edge.metrics.capacity_reports();
    let worker = id.worker_id.clone();
    let member = id.member_id.clone();
    let store = edge.store.clone();
    let progress = blocking(&edge.reads, move || {
        use Stage::*;
        // Check the reviewer before opening the read transaction. Its registry
        // may be busy while a permit is replaced or the worker re-registers.
        let live_scope = listener
            .lanes
            .iter()
            .find(|lane| pilot && lane.id == "L1")
            .and_then(|lane| listener.formal_scope(&lane.environment));
        let reviewer_ready =
            live_scope.is_some() && listener.ready_for_work(HOME_SMALL_LEAF_ESTIMATE_MB);
        let scope = reports.draft_scope();
        let read_at = now_ms();
        let QualificationSnapshot {
            record,
            pending,
            active_leases,
            reserved_slots,
            member_formal_reserved,
            formal_eligible,
            draft,
            formal,
        } = store.qualification_snapshot(&worker, read_at)?;
        let now = read_at.max(now_ms());
        if record
            .as_ref()
            .is_some_and(|w| w.trust_state == TrustState::Quarantined)
        {
            return Ok((Blocked, Blocked, None, false));
        }
        let draft_ready = |at| {
            record.as_ref().is_some_and(|w| {
                canary::draft_ready(
                    &draft,
                    w.custody_failed,
                    w.spot_audit_failed,
                    scope.as_deref(),
                    at,
                )
            })
        };
        let (capacity, drained) = reports.for_claim(&worker, now);
        let capacity = capacity.filter(|cap| {
            !drained
                && !cap.center_draining
                && cap.l1_draft
                && cap.probation_member
                && record.as_ref().is_some_and(|r| {
                    now.saturating_sub(r.last_seen_at_ms) <= ONLINE_WINDOW_MS
                        && cap.available(u64::from(active_leases), r.profile.cpu_logical_cores)
                            > reserved_slots
                        && heartbeat_budget_mb(cap, r.profile.total_ram_mb).is_some_and(|mb| {
                            mb.min(r.profile.sandbox_cap_ram_mb)
                                .min(r.profile.memory_tier.sandbox_ram_mb())
                                >= HOME_SMALL_LEAF_ESTIMATE_MB
                        })
                })
        });
        let draft_state = if draft.blocked || draft.cooldown_until_ms > now {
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
        } else if draft_ready(now) {
            Ready
        } else {
            Testing
        };
        let formal_state = if !pilot || matches!(draft_state, Disabled) {
            Disabled
        } else if matches!(draft_state, Blocked) {
            Blocked
        } else if !matches!(draft_state, Ready)
            || live_scope.is_none()
            || !capacity.is_some_and(|cap| {
                !cap.trusted && !cap.central && cap.report.capabilities.contains("lean4:l1")
            })
        {
            Waiting
        } else if let Some((permit, exam)) = formal
            .as_ref()
            .filter(|(p, _)| Some(&p.scope) == live_scope.as_ref())
        {
            if !canary::formal_ready(exam) {
                Testing
            } else if reports
                .permit(&worker, now, HOME_SMALL_LEAF_ESTIMATE_MB)
                .is_some_and(|live| permit.same_grant(&live))
                && reviewer_ready
                && permit.expires_at_ms > now
                && formal_eligible
                && !member_formal_reserved
            {
                Ready
            } else {
                Waiting
            }
        } else {
            Waiting
        };
        // Exam evidence survives a temporary lack of slots, offers or reviewers.
        // The snapshot binds the formal results to the registered client version.
        // The read pool and reviewer may have waited across an expiry.
        let checked_at = now.max(now_ms());
        let still_passed = draft_ready(checked_at);
        let draft_state = if matches!(draft_state, Ready) && !still_passed {
            Testing
        } else {
            draft_state
        };
        let draft_passed = still_passed
            && matches!(draft_state, Ready | Waiting)
            && !id.trusted
            && record
                .as_ref()
                .is_some_and(|w| w.profile.member_id.eq_ignore_ascii_case(&member));
        let formal_passed = draft_passed
            && pilot
            && listener.config.formal_reviewer_worker.as_ref() != Some(&worker)
            && record
                .as_ref()
                .and_then(|w| w.client_version.as_deref())
                .is_some_and(|v| !v.trim().is_empty())
            && formal.as_ref().is_some_and(|(permit, exam)| {
                permit.expires_at_ms > checked_at
                    && permit.worker_id == worker
                    && permit.member_id.eq_ignore_ascii_case(&member)
                    && permit.scope == canary::formal_scope(&draft.scope)
                    && canary::formal_ready(exam)
                    && listener.lanes.iter().any(|lane| {
                        lane.id == "L1"
                            && lane.capability == "lean4:l1"
                            && !lane.private_packs
                            && lane.environment == permit.environment_id
                    })
            });
        // Do not keep a ready state if the grant expired during the read.
        let formal_state = if matches!(formal_state, Ready) && !formal_passed {
            Waiting
        } else {
            formal_state
        };
        Ok((
            draft_state,
            formal_state,
            draft_passed.then_some(draft.scope),
            formal_passed,
        ))
    })
    .await?;
    let (mut draft_state, mut formal_state, passed_scope, formal_passed) = progress;
    // A replacement checker invalidates both the earlier pass and any
    // ready status derived from it while this read was in flight.
    let current =
        passed_scope.is_some() && passed_scope == edge.metrics.capacity_reports().draft_scope();
    if passed_scope.is_some() && !current {
        if matches!(draft_state, Stage::Ready) {
            draft_state = Stage::Waiting;
        }
        if matches!(formal_state, Stage::Ready) {
            formal_state = Stage::Waiting;
        }
    }
    let mut status = serde_json::json!({
        "worker_id": id.worker_id, "member_id": id.member_id, "trusted": id.trusted,
        "draft_state": draft_state, "formal_state": formal_state,
    });
    if current {
        status["draft_exam_passed"] = true.into();
        if formal_passed {
            status["formal_exam_passed"] = true.into();
        }
    }
    Ok(answer(
        StatusCode::OK,
        serde_json::to_vec(&status).map_err(|_| EdgeError::INTERNAL)?,
    ))
}
