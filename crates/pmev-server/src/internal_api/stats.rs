//! Host queue and worker statistics with bounded response size.

use super::{store_error, Lane, LaneState, ReportedCapacity, ONLINE_WINDOW_MS};
use crate::edge_api::canary::draft_ready;
use crate::http_util::{raw_json, ApiError};
use crate::now_ms;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::Response;
use pmev_contract::edge_v2::TrustState;
use pmev_contract::lane::LeanLane;
use pmev_contract::pm_v1::MAX_RESPONSE_BYTES;
use pmev_contract::tier::{home_sandbox_cap_mb, HOME_SMALL_LEAF_ESTIMATE_MB};
use pmev_store::{HostCapacityWorker, HostStats, WorkerRecord};
use serde::Serialize;
use std::collections::{HashMap, HashSet};

mod pool;
pub(super) use pool::admission_offer;

#[cfg(test)]
mod encoding_tests;
#[cfg(test)]
mod tests;

const LISTED_WINDOW_MS: u64 = 86_400_000;
const MAX_LISTED_WORKERS: u32 = 2_000;

#[derive(Serialize)]
#[cfg_attr(test, derive(Default))]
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
    formal_qualified: bool,
    formal_probation: bool,
    draft_blocked: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    draft_memory_ceiling_mb: Option<u32>,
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
    #[serde(skip_serializing_if = "Option::is_none")]
    available_l1_draft_slots: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    available_probation_slots: Option<u64>,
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
#[cfg_attr(test, derive(Default))]
struct StatsAnswer {
    #[serde(skip_serializing_if = "Option::is_none")]
    pool_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    details_lane_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pool_v2: Option<pool::Summary>,
    online_workers: u64,
    total_workers: u64,
    trusted_workers: u64,
    probation_workers: u64,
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
    #[serde(skip_serializing_if = "Option::is_none")]
    available_l1_draft_slots: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    available_probation_slots: Option<u64>,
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
    // Keep the array last so encode_stats can reuse its encoded prefix.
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
            let pool = reader
                .pool
                .as_ref()
                .map(|pool| pool::Totals::new(pool, &reader.metrics.capacity_reports(), now));
            encode_stats(stats_answer(&reader, stats, now, lanes, pool)?)
        })
        .await?;
    Ok(raw_json(StatusCode::OK, bytes))
}

/// A role, a reputation and a current offer answer different questions.
/// Compute these once per worker, before sampling details. A dual-purpose
/// worker offers the same slots for either class of work.
#[derive(Default)]
struct Offer<'a> {
    capacity: Option<&'a ReportedCapacity>,
    reason: Option<&'a str>,
    trusted: bool,
    formal: bool,
    formal_limited: bool,
    probation: bool,
    draft: bool,
    draft_blocked: bool,
    draft_memory_ceiling_mb: Option<u32>,
    max: u64,
    free: u64,
}

impl<'a> Offer<'a> {
    fn new(
        worker: &HostCapacityWorker,
        capacity: Option<&'a ReportedCapacity>,
        scope: Option<&str>,
        now: u64,
        pool_accepts_drafts: bool,
        member_limited: bool,
    ) -> Self {
        let mut offer = Self {
            capacity,
            draft_blocked: worker.draft_progress.blocked,
            ..Default::default()
        };
        if worker.trust_state == TrustState::Quarantined {
            offer.reason = Some("quarantined");
            return offer;
        }
        let Some(cap) = capacity else {
            offer.reason = Some("unreported");
            return offer;
        };
        if cap.expired {
            offer.reason = Some("heartbeat_expired");
            return offer;
        }
        offer.trusted = cap.trusted;
        // A healthy, fully occupied machine retains its qualification.
        // Its offer is zero until a new heartbeat advertises free slots.
        let busy = cap.report.capacity_reason == "slots_busy";
        if cap.center_draining || (!busy && cap.report.capacity_reason != "ok") {
            offer.reason = Some(if cap.center_draining {
                "draining"
            } else {
                &cap.report.capacity_reason
            });
            return offer;
        }
        let kind = LeanLane::L1Draft.name();
        let p = &worker.draft_progress;
        // A host-wide heartbeat is an upper bound. The per-slot claim
        // may narrow it again, especially while other work is running.
        offer.draft_memory_ceiling_mb = cap.free_ram_mb.map(|free| {
            // Match Runner::offer_for. Even dedicated nodes apply the
            // worker's 15% reserve before constructing the claim.
            let steady = u32::try_from(u64::from(free) * 85 / 100).unwrap_or(0);
            let budget = home_sandbox_cap_mb(worker.total_ram_mb, steady);
            budget
                .min(worker.sandbox_cap_ram_mb)
                .min(worker.memory_tier.sandbox_ram_mb())
        });
        // Even the smallest L1 job needs this much. Advertising another
        // kind (such as DAG_MODULE) cannot lift the shared memory ceiling.
        if !busy
            && offer
                .draft_memory_ceiling_mb
                .is_some_and(|mb| mb < HOME_SMALL_LEAF_ESTIMATE_MB)
        {
            offer.reason = Some("insufficient_memory");
            return offer;
        }
        let formal = cap.trusted && cap.effective_kinds.iter().any(|k| k != kind);
        let limited = formal && !cap.central && member_limited;
        offer.formal_limited = limited;
        offer.formal = formal && !limited && worker.ready;
        offer.probation = formal && !limited && worker.trust_state == TrustState::Probation;
        let draft_kind = pool_accepts_drafts && cap.effective_kinds.iter().any(|k| k == kind);
        let draft_reason = if p.blocked {
            Some("draft_blocked")
        } else if !draft_kind {
            Some("no_effective_kind")
        } else if !cap.central && worker.pending_draft_probe {
            Some("pending_draft_probe")
        } else if !cap.central && p.cooldown_until_ms > now {
            Some("draft_cooldown")
        } else if cap.probation_member && offer.draft_memory_ceiling_mb.is_none() {
            Some("memory_unreported")
        } else if cap.central || worker.ready {
            None
        } else if !cap.probation_member {
            Some("probation")
        } else if !cap.l1_draft {
            Some("environment_mismatch")
        } else if !draft_ready(
            p,
            worker.custody_failed,
            worker.spot_audit_failed,
            scope,
            now,
        ) {
            Some("draft_probation")
        } else {
            None
        };
        offer.draft = draft_reason.is_none();
        offer.reason = if busy {
            Some("slots_busy")
        } else if limited {
            Some("formal_limited")
        } else if offer.formal || offer.probation || offer.draft {
            Some("ok")
        } else {
            draft_reason
        };
        if offer.formal || offer.probation || offer.draft {
            offer.max = cap.ceiling(worker.cpu_logical_cores);
            offer.free = cap.available(worker.active_lease_count, worker.cpu_logical_cores);
        }
        offer
    }

    fn l1_draft(&self) -> bool {
        self.draft && self.capacity.is_some_and(|c| c.l1_draft)
    }
}

/// Only the detail list is sampled. Keep full-window counts through both
/// the SQL row limit and the response byte limit.
fn stats_answer(
    lane: &LaneState,
    stats: HostStats,
    now: u64,
    lanes: Vec<LaneSummary>,
    mut pool: Option<pool::Totals<'_>>,
) -> Result<StatsAnswer, ApiError> {
    let reports = lane.metrics.capacity_reports();
    let capacities = reports.snapshot(now);
    let scope = reports.draft_scope();
    let mut capacity_partial = false;
    let mut capacity_known = false;
    let mut max_concurrency = 0u64;
    let mut free_slots = 0u64;
    let mut trusted_free = 0u64;
    let mut probation_free = 0u64;
    let mut draft_free = 0u64;
    let mut l1_draft_free = 0u64;
    let mut headroom = 0u64;
    let mut trusted_workers = 0u64;
    let mut probation_workers = 0u64;
    let mut draft_workers = 0u64;
    let mut busy_slots = 0u64;
    let mut online_workers = 0u64;
    let listed: HashSet<_> = stats
        .workers
        .iter()
        .map(|w| w.record.profile.worker_id.as_str())
        .collect();
    let mut details = HashMap::with_capacity(listed.len());
    let mut limits = HashMap::new();
    for worker in &stats.capacity_workers {
        let cap = capacities.get(&worker.worker_id);
        // A center restart clears metrics, not pending certificates or
        // penalties. Only members flagged by the indexed snapshot need
        // a full claim-equivalent read. Reuse it across sibling devices.
        let mut limited = false;
        if let Some(c) = cap.filter(|c| c.trusted && !c.central && !c.expired && !c.center_draining)
        {
            limited = lane.metrics.formal_limited(&worker.member_id);
            if !limited
                && worker.check_formal_limits
                && worker.trust_state != TrustState::Quarantined
            {
                let cpu = worker.cpu_logical_cores;
                let active = worker.active_lease_count;
                let slots = active
                    .saturating_add(c.available(active, cpu))
                    .min(c.ceiling(cpu)) as u32;
                let key = (worker.member_id.as_str(), slots);
                limited = if let Some(&cached) = limits.get(&key) {
                    cached
                } else {
                    let result =
                        crate::edge_api::formal_limited(&lane.store, &worker.member_id, slots)
                            .map_err(store_error)?;
                    limits.insert(key, result);
                    result
                };
            }
        }
        let mut offer = Offer::new(
            worker,
            cap,
            scope.as_deref(),
            now,
            lane.pool_accepts_drafts,
            limited,
        );
        let reserved = stats
            .reservations
            .slots
            .get(&worker.worker_id)
            .copied()
            .unwrap_or_default();
        offer.free = offer.free.saturating_sub(reserved);
        if let Some(pool) = &mut pool {
            pool.include(lane, worker, &offer, &stats, scope.as_deref());
        }
        capacity_known |= cap.is_some();
        if worker.trust_state != TrustState::Quarantined {
            capacity_partial |= cap.is_none_or(|c| c.expired);
        }
        online_workers += u64::from(worker.owned && (worker.ready || offer.draft));
        // Older Hosts use busy_slots as a lower bound for leased_jobs.
        // Hidden probes consume physical capacity but are never business
        // jobs. Headroom and free offers still debit every active lease.
        busy_slots = busy_slots.saturating_add(worker.active_jobs);
        trusted_workers += u64::from(offer.formal);
        probation_workers += u64::from(offer.probation);
        draft_workers += u64::from(offer.draft);
        max_concurrency = max_concurrency.saturating_add(offer.max);
        headroom = headroom.saturating_add(
            offer
                .max
                .saturating_sub(worker.active_lease_count)
                .saturating_sub(reserved),
        );
        free_slots = free_slots.saturating_add(offer.free);
        if offer.formal {
            trusted_free = trusted_free.saturating_add(offer.free);
        }
        if offer.probation {
            probation_free = probation_free.saturating_add(offer.free);
        }
        if offer.draft {
            draft_free = draft_free.saturating_add(offer.free);
        }
        if offer.l1_draft() {
            l1_draft_free = l1_draft_free.saturating_add(offer.free);
        }
        if listed.contains(worker.worker_id.as_str()) {
            details.insert(worker.worker_id.as_str(), offer);
        }
    }
    let total_slots = busy_slots.saturating_add(headroom);
    let workers_truncated = stats.total_workers > stats.workers.len() as u64;
    let queued_trusted_jobs = lanes.iter().map(|lane| lane.formal_queued).sum();
    let queued_draft_jobs = lanes.iter().map(|lane| lane.draft_queued).sum();
    let leased_jobs = lanes
        .iter()
        .map(|lane| lane.formal_leased + lane.draft_leased)
        .sum();
    let mut rows = Vec::with_capacity(stats.workers.len());
    for worker in stats.workers {
        let offer = details
            .remove(worker.record.profile.worker_id.as_str())
            .unwrap_or_else(|| Offer {
                draft_blocked: worker.draft_blocked,
                ..Default::default()
            });
        rows.push(worker_row(
            lane,
            worker.record,
            worker.active_jobs,
            offer,
            now,
        ));
    }
    // Stable: the most recently seen stay first within each group.
    rows.sort_by_key(|row| !row.ready);
    Ok(StatsAnswer {
        pool_id: lane.pool.as_ref().map(|pool| pool.id.clone()),
        details_lane_id: lane.pool.as_ref().map(|_| lane.id.clone()),
        pool_v2: pool.map(pool::Totals::summary),
        online_workers,
        total_workers: stats.total_workers,
        trusted_workers,
        probation_workers,
        draft_workers,
        quarantined_workers: stats.quarantined_workers,
        busy_slots,
        total_slots,
        max_concurrency: capacity_known.then_some(max_concurrency),
        available_slots: capacity_known.then_some(free_slots),
        available_trusted_slots: capacity_known.then_some(trusted_free),
        available_draft_slots: capacity_known.then_some(draft_free),
        available_l1_draft_slots: capacity_known.then_some(l1_draft_free),
        available_probation_slots: capacity_known.then_some(probation_free),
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
    })
}

fn worker_row(
    lane: &LaneState,
    worker: WorkerRecord,
    active: u64,
    offer: Offer<'_>,
    now: u64,
) -> WorkerRow {
    let quarantined = worker.trust_state == TrustState::Quarantined;
    let probing = worker.trust_state == TrustState::Probation && !offer.draft;
    let online = now.saturating_sub(worker.last_seen_at_ms) <= ONLINE_WINDOW_MS;
    let (status, health_status) = match (quarantined, online, probing) {
        (true, _, _) => ("QUARANTINED", "QUARANTINED"),
        (_, false, _) => ("OFFLINE", "OFFLINE"),
        (_, _, true) => ("PROBING", "STARTING"),
        _ => ("ONLINE", "HEALTHY"),
    };
    let ready = status == "ONLINE";
    let known_capacity = offer.capacity;
    let effective_kinds = known_capacity
        .map(|reported| {
            reported
                .effective_kinds
                .iter()
                .filter(|kind| {
                    if *kind == LeanLane::L1Draft.name() {
                        offer.draft
                    } else {
                        offer.formal || offer.probation || offer.formal_limited
                    }
                })
                .cloned()
                .collect()
        })
        .unwrap_or_default();
    let available = |allowed| known_capacity.map(|_| if allowed { offer.free } else { 0 });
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
        trusted: offer.trusted,
        formal_qualified: offer.formal,
        formal_probation: offer.probation,
        draft_blocked: offer.draft_blocked,
        draft_memory_ceiling_mb: offer.draft_memory_ceiling_mb,
        // PMEV does not attest that Mathlib is available to a host worker.
        mathlib: false,
        participant_shared_drafts: offer.draft,
        capability: lane.capability.clone(),
        environment_id: lane.environment.clone(),
        active_jobs: active,
        configured_slots: known_capacity
            .map(|capacity| u64::from(capacity.report.configured_slots)),
        max_concurrency: known_capacity.map(|_| offer.max),
        available_slots: available(true),
        available_trusted_slots: available(offer.formal),
        available_draft_slots: available(offer.draft),
        available_l1_draft_slots: available(offer.l1_draft()),
        available_probation_slots: available(offer.probation),
        effective_kinds,
        capacity_reason: offer.reason.map(str::to_owned),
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

/// Encode the empty array with serde so all metadata, including optional
/// fields and escaped identifiers, counts towards the exact wire budget.
fn stats_prefix(answer: &StatsAnswer) -> Result<Vec<u8>, ApiError> {
    let mut bytes = serde_json::to_vec(answer).map_err(|_| ApiError::INTERNAL)?;
    if !bytes.ends_with(br#""workers":[]}"#) {
        return Err(ApiError::INTERNAL);
    }
    bytes.truncate(bytes.len() - 2);
    Ok(bytes)
}

/// Keep a stable prefix of the ordered details. Totals cover the whole pool.
fn encode_stats(mut answer: StatsAnswer) -> Result<Vec<u8>, ApiError> {
    const END: &[u8] = b"]}";
    let workers = std::mem::take(&mut answer.workers);
    let mut bytes = stats_prefix(&answer)?;
    let start = bytes.len();
    let mut ends = vec![start];
    for (i, worker) in workers.iter().enumerate() {
        if i != 0 {
            bytes.push(b',');
        }
        serde_json::to_writer(&mut bytes, worker).map_err(|_| ApiError::INTERNAL)?;
        // Even the first overflowing row may fit once the count shrinks.
        ends.push(bytes.len());
        if bytes.len() + END.len() < MAX_RESPONSE_BYTES {
            continue;
        }
        // Truncation changes the metadata size. Re-encode just the header,
        // never the worker rows, and account for changes in the count width.
        answer.workers_truncated = true;
        answer.worker_details_truncated = true;
        answer.worker_details_truncation_reason = Some("byte_limit");
        for (count, end) in ends.into_iter().enumerate().rev() {
            answer.worker_details_returned = count as u64;
            let mut prefix = stats_prefix(&answer)?;
            if prefix.len() + (end - start) + END.len() < MAX_RESPONSE_BYTES {
                prefix.extend_from_slice(&bytes[start..end]);
                prefix.extend_from_slice(END);
                return Ok(prefix);
            }
        }
        return Err(ApiError::INTERNAL);
    }
    bytes.extend_from_slice(END);
    (bytes.len() < MAX_RESPONSE_BYTES)
        .then_some(bytes)
        .ok_or(ApiError::INTERNAL)
}
