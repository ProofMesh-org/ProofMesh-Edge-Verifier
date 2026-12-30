//! Host queue and worker statistics with bounded response size.

use super::{store_error, Lane, LaneState, ReportedCapacity, ONLINE_WINDOW_MS};
use crate::http_util::{raw_json, ApiError};
use crate::now_ms;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::Response;
use pmev_contract::edge_v2::TrustState;
use pmev_contract::lane::LeanLane;
use pmev_contract::pm_v1::MAX_RESPONSE_BYTES;
use pmev_store::{HostStats, WorkerRecord};
use serde::Serialize;
use std::collections::HashMap;

const LISTED_WINDOW_MS: u64 = 86_400_000;
const MAX_LISTED_WORKERS: u32 = 2_000;

#[derive(Serialize)]
struct WorkerRow {
    worker_id: String,
    member_id: String,
    display_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    worker_version: Option<String>,
    status: &'static str,
    health_status: &'static str,
    ready: bool,
    probe_pending: bool,
    trusted: bool,
    mathlib: bool,
    participant_shared_drafts: bool,
    capability: String,
    environment_id: String,
    active_jobs: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    configured_slots: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_concurrency: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    available_slots: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    available_trusted_slots: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    available_draft_slots: Option<u64>,
    effective_kinds: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    capacity_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    capacity_expires_at: Option<u64>,
    jobs_reported: bool,
    /// Completion history is not persisted by this API. Keep this explicit so
    /// consumers do not interpret the zero canary counters as collected data.
    historical_counters: &'static str,
    canary_passed: u64,
    canary_failed: u64,
    quarantined: bool,
    /// Unix seconds.
    last_seen: u64,
}

#[derive(Serialize)]
struct StatsAnswer {
    online_workers: u64,
    total_workers: u64,
    trusted_workers: u64,
    draft_workers: u64,
    quarantined_workers: u64,
    busy_slots: u64,
    total_slots: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_concurrency: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    available_slots: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    available_trusted_slots: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    available_draft_slots: Option<u64>,
    capacity_partial: bool,
    queued_jobs: u64,
    queued_trusted_jobs: u64,
    queued_draft_jobs: u64,
    leased_jobs: u64,
    jobs_reported: bool,
    historical_counters: &'static str,
    workers_truncated: bool,
    worker_details_total: u64,
    worker_details_returned: u64,
    worker_details_truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    worker_details_truncation_reason: Option<&'static str>,
    lanes: Vec<LaneSummary>,
    workers: Vec<WorkerRow>,
}

#[derive(Serialize)]
struct LaneSummary {
    lane_id: String,
    formal_queued: u64,
    formal_leased: u64,
    draft_queued: u64,
    draft_leased: u64,
    active_jobs: u64,
}

pub(super) async fn stats(State(lane): State<Lane>) -> Result<Response, ApiError> {
    let reader = lane.clone();
    let bytes = lane
        .gates
        .reads
        .run(move || {
            let now = now_ms();
            let stats = reader
                .store
                .host_stats(
                    &reader.id,
                    &reader.idle_lane,
                    now,
                    now.saturating_sub(LISTED_WINDOW_MS),
                    now.saturating_sub(ONLINE_WINDOW_MS),
                    MAX_LISTED_WORKERS,
                )
                .map_err(store_error)?;
            let capacities = reader.metrics.capacity_reports().snapshot(now);
            let mut lanes = Vec::with_capacity(reader.lane_ids.len());
            for lane_id in &reader.lane_ids {
                let lane_stats = reader.store.lane_stats(lane_id, now).map_err(store_error)?;
                lanes.push(LaneSummary {
                    lane_id: lane_id.clone(),
                    formal_queued: lane_stats.formal.queued,
                    formal_leased: lane_stats.formal.leased,
                    draft_queued: lane_stats.draft.queued,
                    draft_leased: lane_stats.draft.leased,
                    active_jobs: lane_stats.active_by_worker.values().sum(),
                });
            }
            encode_stats(stats_answer(&reader, stats, now, &capacities, lanes))
        })
        .await?;
    Ok(raw_json(StatusCode::OK, bytes))
}

/// Only the detail list is sampled. Keep full-window counts through both
/// the SQL row limit and the response byte limit.
fn stats_answer(
    lane: &LaneState,
    stats: HostStats,
    now: u64,
    capacities: &HashMap<String, ReportedCapacity>,
    lanes: Vec<LaneSummary>,
) -> StatsAnswer {
    let capacity_partial = stats.capacity_workers.iter().any(|worker| {
        worker.ready
            && capacities
                .get(&worker.worker_id)
                .is_none_or(|capacity| capacity.expired)
    });
    let mut capacity_known = false;
    let mut max_concurrency = 0u64;
    let mut free_slots = 0u64;
    let mut trusted_free = 0u64;
    let mut draft_free = 0u64;
    let mut headroom = 0u64;
    let mut trusted_workers = 0u64;
    let mut draft_workers = 0u64;
    for worker in stats.capacity_workers.iter().filter(|worker| worker.ready) {
        let Some(capacity) = capacities.get(&worker.worker_id) else {
            continue;
        };
        capacity_known = true;
        trusted_workers += u64::from(capacity.trusted);
        let has_draft = capacity
            .effective_kinds
            .iter()
            .any(|kind| kind == LeanLane::L1Draft.name());
        let has_trusted_kind = capacity
            .effective_kinds
            .iter()
            .any(|kind| kind != LeanLane::L1Draft.name());
        draft_workers += u64::from(has_draft);
        let max = capacity
            .report
            .effective_slots
            .min(worker.cpu_logical_cores.clamp(1, 16));
        let max = u64::from(max);
        max_concurrency = max_concurrency.saturating_add(max);
        if capacity.effective_kinds.is_empty() {
            continue;
        }
        let free = reported_free(capacity, worker.active_lease_count, max);
        let formal_limited = lane.metrics.formal_limited(&worker.member_id);
        if (capacity.trusted && has_trusted_kind && !formal_limited) || has_draft {
            free_slots = free_slots.saturating_add(free);
        }
        if capacity.trusted && has_trusted_kind && !formal_limited {
            trusted_free = trusted_free.saturating_add(free);
        }
        if has_draft {
            draft_free = draft_free.saturating_add(free);
        }
        headroom = headroom.saturating_add(max.saturating_sub(worker.active_lease_count));
    }
    let total_slots = stats.busy_slots.saturating_add(headroom);
    let workers_truncated = stats.total_workers > stats.workers.len() as u64;
    let queued_trusted_jobs = lanes.iter().map(|lane| lane.formal_queued).sum();
    let queued_draft_jobs = lanes.iter().map(|lane| lane.draft_queued).sum();
    let leased_jobs = lanes
        .iter()
        .map(|lane| lane.formal_leased + lane.draft_leased)
        .sum();
    let mut rows = Vec::with_capacity(stats.workers.len());
    for worker in stats.workers {
        let capacity = capacities
            .get(&worker.record.profile.worker_id)
            .cloned()
            .filter(|_| {
                now.saturating_sub(worker.record.last_seen_at_ms) <= ONLINE_WINDOW_MS
                    && matches!(
                        worker.record.trust_state,
                        TrustState::Active | TrustState::HighTrust
                    )
            });
        rows.push(worker_row(
            lane,
            worker.record,
            worker.active_lease_count,
            worker.active_jobs,
            capacity,
            now,
        ));
    }
    // Stable: the most recently seen stay first within each group.
    rows.sort_by_key(|row| !row.ready);
    StatsAnswer {
        online_workers: stats.online_workers,
        total_workers: stats.total_workers,
        trusted_workers,
        draft_workers,
        quarantined_workers: stats.quarantined_workers,
        busy_slots: stats.busy_slots,
        total_slots,
        max_concurrency: capacity_known.then_some(max_concurrency),
        available_slots: capacity_known.then_some(free_slots),
        available_trusted_slots: capacity_known.then_some(trusted_free),
        available_draft_slots: capacity_known.then_some(draft_free),
        capacity_partial,
        queued_jobs: queued_trusted_jobs + queued_draft_jobs,
        queued_trusted_jobs,
        queued_draft_jobs,
        leased_jobs,
        jobs_reported: false,
        historical_counters: "uncollected",
        workers_truncated,
        worker_details_total: stats.total_workers,
        worker_details_returned: rows.len() as u64,
        worker_details_truncated: workers_truncated,
        worker_details_truncation_reason: workers_truncated.then_some("row_limit"),
        lanes,
        workers: rows,
    }
}

fn center_capacity(worker: &WorkerRecord, capacity: &ReportedCapacity) -> u16 {
    capacity
        .report
        .effective_slots
        .min(worker.profile.cpu_logical_cores.clamp(1, 16))
}

fn reported_free(capacity: &ReportedCapacity, active_leases: u64, max: u64) -> u64 {
    if capacity.center_draining || capacity.expired || capacity.effective_kinds.is_empty() {
        return 0;
    }
    let newly_active = active_leases.saturating_sub(u64::from(capacity.report.active_slots));
    u64::from(capacity.report.available_slots)
        .saturating_sub(newly_active)
        .min(max.saturating_sub(active_leases))
}

fn worker_row(
    lane: &LaneState,
    worker: WorkerRecord,
    active_leases: u64,
    active: u64,
    capacity: Option<ReportedCapacity>,
    now: u64,
) -> WorkerRow {
    let quarantined = worker.trust_state == TrustState::Quarantined;
    let probing = worker.trust_state == TrustState::Probation;
    let online = now.saturating_sub(worker.last_seen_at_ms) <= ONLINE_WINDOW_MS;
    let (status, health_status) = match (quarantined, online, probing) {
        (true, _, _) => ("QUARANTINED", "QUARANTINED"),
        (_, false, _) => ("OFFLINE", "OFFLINE"),
        (_, _, true) => ("PROBING", "STARTING"),
        _ => ("ONLINE", "HEALTHY"),
    };
    let ready = status == "ONLINE";
    let known_capacity = capacity.as_ref();
    let max_concurrency =
        known_capacity.map(|reported| u64::from(center_capacity(&worker, reported)));
    let reported_available = known_capacity.map(|reported| {
        reported_free(reported, active_leases, max_concurrency.unwrap_or_default())
    });
    let effective_kinds = known_capacity
        .map(|reported| reported.effective_kinds.clone())
        .unwrap_or_default();
    let formal_limited =
        known_capacity.is_some_and(|_| lane.metrics.formal_limited(&worker.profile.member_id));
    let has_trusted_kind = effective_kinds
        .iter()
        .any(|kind| kind != LeanLane::L1Draft.name());
    let has_draft_kind = effective_kinds
        .iter()
        .any(|kind| kind == LeanLane::L1Draft.name());
    let available_trusted_slots = known_capacity.map(|capacity| {
        if capacity.trusted && has_trusted_kind && !formal_limited {
            reported_available.unwrap_or_default()
        } else {
            0
        }
    });
    let available_draft_slots = known_capacity.map(|_| {
        if has_draft_kind {
            reported_available.unwrap_or_default()
        } else {
            0
        }
    });
    let shared_available = known_capacity.map(|capacity| {
        if (capacity.trusted && has_trusted_kind && !formal_limited) || has_draft_kind {
            reported_available.unwrap_or_default()
        } else {
            0
        }
    });
    let capacity_reason = known_capacity.map(|capacity| {
        if capacity.expired {
            "heartbeat_expired".to_owned()
        } else if capacity.center_draining {
            "draining".to_owned()
        } else if formal_limited && has_trusted_kind {
            "formal_limited".to_owned()
        } else if effective_kinds.is_empty() {
            "no_effective_kind".to_owned()
        } else {
            capacity.report.capacity_reason.clone()
        }
    });
    WorkerRow {
        worker_id: worker.profile.worker_id,
        member_id: worker.profile.member_id,
        display_name: worker.profile.display_name,
        worker_version: worker.client_version.map(|v| {
            if v.starts_with("pmev-") {
                v
            } else {
                format!("pmev-{v}")
            }
        }),
        status,
        health_status,
        ready,
        probe_pending: online && probing,
        trusted: known_capacity.is_some_and(|capacity| capacity.trusted),
        // PMEV does not attest that Mathlib is available to a host worker.
        mathlib: false,
        participant_shared_drafts: lane.pool_accepts_drafts && ready,
        capability: lane.capability.clone(),
        environment_id: lane.environment.clone(),
        active_jobs: active,
        configured_slots: known_capacity
            .map(|capacity| u64::from(capacity.report.configured_slots)),
        max_concurrency,
        available_slots: shared_available.map(|slots| if ready { slots } else { 0 }),
        available_trusted_slots,
        available_draft_slots,
        effective_kinds,
        capacity_reason,
        capacity_expires_at: known_capacity.map(|capacity| capacity.expires_at_ms / 1_000),
        // This server does not maintain complete per-worker completion history.
        jobs_reported: false,
        historical_counters: "uncollected",
        canary_passed: worker.canary_passed.into(),
        canary_failed: worker.canary_failed.into(),
        quarantined,
        last_seen: worker.last_seen_at_ms / 1000,
    }
}

/// The Host refuses answers over the limit, so worker rows are dropped from the end
/// until the answer fits. The totals still count them.
fn encode_stats(mut answer: StatsAnswer) -> Result<Vec<u8>, ApiError> {
    loop {
        let bytes = serde_json::to_vec(&answer).map_err(|_| ApiError::INTERNAL)?;
        if bytes.len() < MAX_RESPONSE_BYTES {
            return Ok(bytes);
        }
        if answer.workers.is_empty() {
            return Err(ApiError::INTERNAL);
        }
        answer.workers_truncated = true;
        answer.worker_details_truncated = true;
        answer.worker_details_truncation_reason = Some("byte_limit");
        let keep = answer.workers.len() * (MAX_RESPONSE_BYTES - 1) / bytes.len();
        answer.workers.truncate(keep.min(answer.workers.len() - 1));
        answer.worker_details_returned = answer.workers.len() as u64;
    }
}
