//! Worker profiles, capacity reports and heartbeat responses.

use super::limits::p2p_source_ip;
use super::{blocking, message, Edge, EdgeError, Identity, LeanLane, Shared};
use crate::now_ms;
use crate::scheduling::Advice;
use axum::body::Body;
use axum::extract::{ConnectInfo, State};
use axum::http::{header, HeaderMap, HeaderValue};
use axum::response::Response;
use pmev_contract::edge_v2::{
    CapacityReport, HeartbeatRequest, HeartbeatResponse, PackRef, TrustState,
    ACCEPT_CAPACITY_REPORT_VALUE, ACCEPT_KPROOF_ENCODINGS_VALUE, EDGE_PROTOCOL_VERSION,
    HEADER_ACCEPT_CAPACITY_REPORT, HEADER_ACCEPT_KPROOF_ENCODING, HEADER_CAPACITY_REPORT,
    HEARTBEAT_INTERVAL_SECS, LEGACY_MAX_PREWARM_PACKS, MAX_CAPACITY_REPORT_BYTES,
    MAX_PREWARM_PACKS,
};
use pmev_contract::pm_v1::DRAFT_CAPABILITY;
use pmev_store::{StoreError, WorkerProfile};
use std::collections::BTreeSet;
use std::net::SocketAddr;

/// Extract the worker version from `User-Agent: pmev-worker/<version>` on steady-state
/// heartbeats (`profile: None`) so servers upgrading online learn already-connected
/// workers' versions on the very next heartbeat without waiting for a worker restart.
fn user_agent_client_version(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(header::USER_AGENT)?.to_str().ok()?.trim();
    let rest = raw.strip_prefix("pmev-worker/")?;
    let token = rest.split_whitespace().next()?;
    let valid = (1..=64).contains(&token.len())
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-_+".contains(&b));
    valid.then(|| token.to_owned())
}

/// Workers `>= 0.2.1` raise `MAX_PREWARM_PACKS` from 32 to 64 and consume
/// `prewarm_packs` in the background. Older workers (`0.1.0` / `0.2.0`) reject
/// heartbeats carrying more than `LEGACY_MAX_PREWARM_PACKS` (32) entries.
fn supports_extended_prewarm(version: Option<&str>) -> bool {
    let Some(raw) = version else {
        return false;
    };
    let core = raw.split(['-', '+']).next().unwrap_or("");
    let mut parts = core.split('.');
    let Some(major) = parts.next().and_then(|s| s.parse::<u64>().ok()) else {
        return false;
    };
    let Some(minor) = parts.next().and_then(|s| s.parse::<u64>().ok()) else {
        return false;
    };
    let patch = parts
        .next()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    (major, minor, patch) >= (0, 2, 1)
}

pub(super) fn heartbeat_answer(
    drain: bool,
    need_profile: bool,
    advice: Advice,
    packs: &[PackRef],
    min_trust_root_version: Option<u64>,
    trust_root_base_url: Option<String>,
) -> HeartbeatResponse {
    HeartbeatResponse {
        protocol_version: EDGE_PROTOCOL_VERSION,
        drain,
        next_heartbeat_secs: HEARTBEAT_INTERVAL_SECS,
        need_profile,
        need_baseline: advice.need_baseline,
        custody_challenge: advice.custody_challenge,
        prewarm_packs: packs.to_vec(),
        min_trust_root_version,
        trust_root_base_url,
    }
}

fn capacity_report(headers: &HeaderMap) -> Option<CapacityReport> {
    let raw = headers.get(HEADER_CAPACITY_REPORT)?.as_bytes();
    if raw.len() > MAX_CAPACITY_REPORT_BYTES {
        return None;
    }
    let report: CapacityReport = serde_json::from_slice(raw).ok()?;
    report.validate().ok()?;
    Some(report)
}

// Several lanes may advertise the same draft capability. A matching glue
// toolchain alone cannot run the L1 exam or the drafts it qualifies for.
fn effective_capacity_kinds(
    edge: &Edge,
    report: &CapacityReport,
    trusted: bool,
) -> (Vec<String>, bool) {
    let mut kinds = BTreeSet::new();
    let mut l1_draft = false;
    for lane in &edge.lanes {
        let Some(environment) = edge.config.environments.get(&lane.environment) else {
            continue;
        };
        if !report.toolchains.contains(&environment.toolchain)
            || (lane.private_packs && !report.private_packs)
        {
            continue;
        }
        if lane.drafts && report.capabilities.contains(DRAFT_CAPABILITY) {
            kinds.insert(LeanLane::L1Draft.name());
            l1_draft |= lane.id == "L1";
        }
        if !lane.kind.is_draft() && trusted && report.capabilities.contains(&lane.capability) {
            kinds.insert(lane.kind.name());
        }
    }
    (kinds.into_iter().map(str::to_owned).collect(), l1_draft)
}

impl Edge {
    pub(super) fn minimum_trust_root_version(&self) -> Option<u64> {
        let current = self.packs.as_ref()?.trust_root_version();
        Some(
            self.config
                .min_trust_root_version
                .map_or(current, |floor| current.max(floor)),
        )
    }
}

pub(super) async fn heartbeat(
    State(edge): State<Shared>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Body,
) -> Result<Response, EdgeError> {
    let caller = edge.admit(peer, &headers, edge.config.auth_ttl).await?;
    let request: HeartbeatRequest = edge
        .receive(&caller, body, |m: &HeartbeatRequest| &m.worker_id)
        .await?;
    // A slow request may have been admitted before a later Host denial.
    // Order publication and the registration write after any newer check.
    let _guard = edge.auth.ordered(&caller.token).await?;
    if !edge.auth.still_confirmed(&caller.token, &caller.identity) {
        return Err(EdgeError::UNAUTHORIZED);
    }
    let capacity_report = capacity_report(&headers);
    let (capacity_kinds, l1_draft) = capacity_report
        .as_ref()
        .map(|report| effective_capacity_kinds(&edge, report, caller.identity.trusted))
        .unwrap_or_default();
    let capacity_reports = edge.metrics.capacity_reports();
    let capacity_worker_id = caller.identity.worker_id.clone();
    let observed_drain = capacity_reports.drain_generation(&capacity_worker_id);
    let capacity_trusted = caller.identity.trusted;
    let (store, scheduler) = (edge.store.clone(), edge.scheduler.clone());
    let central = edge.is_central(&caller.identity);
    let reviewer = central
        && capacity_trusted
        && edge.config.formal_reviewer_worker.as_deref() == Some(capacity_worker_id.as_str())
        && capacity_report.as_ref().is_some_and(|report| {
            edge.lanes.iter().any(|lane| {
                lane.id == "L1"
                    && lane.capability == "lean4:l1"
                    && !lane.private_packs
                    && edge
                        .config
                        .environments
                        .get(&lane.environment)
                        .is_some_and(|env| report.toolchains.contains(&env.toolchain))
            })
        });
    let probation_member = !central && edge.config.draft_probation_for(&caller.identity.member_id);
    let reported_trust_root = request.trust_root_version;
    let heartbeat_free_ram_mb = request.free_ram_mb;
    let heartbeat_slots_free = request.sandbox_slots_free;
    let p2p_src_ip = p2p_source_ip(peer.ip(), &headers, &edge.config.trusted_proxies);
    let p2p_status = request.p2p.clone();
    let Identity {
        worker_id,
        member_id,
        trusted,
    } = caller.identity;
    let worker_id_p2p = worker_id.clone();
    if trusted {
        edge.metrics.node_toolchains(&worker_id, None);
    }
    let min_trust_root_version = edge.minimum_trust_root_version();
    let trust_root_base_url =
        min_trust_root_version.and_then(|_| edge.config.trust_root_base_url.clone());
    if let Some(min_ver) = min_trust_root_version {
        let outdated = reported_trust_root.is_none_or(|version| version < min_ver);
        edge.metrics.trust_root_status(&worker_id, outdated);
    }
    let ua_client_version = user_agent_client_version(&headers);
    let prewarm_client_version = ua_client_version
        .clone()
        .or_else(|| request.profile.as_ref().map(|p| p.client_version.clone()));
    let (state, advice, reviewer_mb) = blocking(&edge.writes, move || {
        let result = match request.profile.clone() {
            Some(profile) => {
                let version = profile.client_version;
                store.register_worker_with_version(
                    WorkerProfile {
                        worker_id,
                        member_id,
                        display_name: profile.display_name,
                        memory_tier: profile.memory_tier,
                        total_ram_mb: profile.total_ram_mb,
                        sandbox_cap_ram_mb: profile.sandbox_cap_ram_mb,
                        zram_cap_mb: profile.zram_cap_mb,
                        cpu_logical_cores: profile.cpu_logical_cores,
                        nat_type: request.p2p.nat_type,
                        uplink_kbps: request.p2p.uplink_kbps,
                        isp_region_tag: profile.isp_region_tag,
                        iroh_node_id: request.p2p.iroh_node_id.clone(),
                    },
                    Some(&version),
                    now_ms(),
                )
            }
            None => {
                // Edge heartbeats arrive every 15 s while `ONLINE_WINDOW_MS` is 120 s;
                // throttling `last_seen_at_ms` DB writes to 30 s cuts heartbeat writer ops
                // in half while still reading live `TrustState::Quarantined` and detecting
                // self-upgrade `User-Agent: pmev-worker/<version>` changes immediately.
                const WORKER_TOUCH_THROTTLE_MS: u64 = 30_000;
                store.touch_worker_with_version(
                    &worker_id,
                    ua_client_version.as_deref(),
                    now_ms(),
                    WORKER_TOUCH_THROTTLE_MS,
                )
            }
        };
        match result {
            Ok(TrustState::Quarantined) => {
                store.record_heartbeat(&request.worker_id, now_ms(), false, None)?;
                Ok((Some(TrustState::Quarantined), Advice::default(), None))
            }
            Ok(state) => {
                let limit = if reviewer {
                    let steady = (u64::from(request.free_ram_mb) * 85 / 100) as u32;
                    store.worker(&request.worker_id)?.map(|record| {
                        let limit = super::assign::memory_cap_mb(&record.profile, steady);
                        (record.profile.member_id, limit)
                    })
                } else {
                    None
                };
                Ok((Some(state), scheduler.heartbeat(central, &request)?, limit))
            }
            Err(StoreError::UnknownWorker) => Ok((None, Advice::default(), None)),
            Err(error) => Err(error.into()),
        }
    })
    .await?;
    let now = now_ms();
    let drain = if state == Some(TrustState::Quarantined) {
        capacity_reports.set_center_draining(&capacity_worker_id, true);
        true
    } else if state.is_none() {
        capacity_reports.clear(&capacity_worker_id);
        false
    } else if let Some(mut capacities) =
        capacity_reports.after_trust_check(&capacity_worker_id, observed_drain)
    {
        // Publish the DB-confirmed release and the fresh offer together.
        capacities.lift_center_draining(&capacity_worker_id);
        if let Some(report) = capacity_report {
            let evidence = capacities.report_for_worker(
                &capacity_worker_id,
                report,
                capacity_kinds,
                capacity_trusted,
                central,
                l1_draft,
                probation_member,
                Some(heartbeat_free_ram_mb),
                now,
            );
            evidence.heartbeat_slots_free = Some(heartbeat_slots_free);
            evidence.trust_root_version = reported_trust_root;
            if let Some((member, limit)) = reviewer_mb {
                capacities.reviewer_offer(&capacity_worker_id, member, limit);
            }
        } else {
            capacities.clear(&capacity_worker_id);
        }
        false
    } else {
        // A newer quarantine took precedence over this heartbeat.
        true
    };
    if state.is_none() || drain {
        edge.p2p.remove(&worker_id_p2p);
    } else {
        edge.p2p
            .record_heartbeat(&worker_id_p2p, p2p_src_ip, &p2p_status, &[], now);
    }
    // D37 §4 / Audit HIGH #2: P2P peer lists are handed out ONLY with dispatched
    // ClaimAssignments, never on heartbeat prewarm_packs (prevents IP harvesting
    // and avoids blocking Tokio async threads on Scheduler mutex lookups).
    let prewarm_cap = if supports_extended_prewarm(prewarm_client_version.as_deref()) {
        MAX_PREWARM_PACKS
    } else {
        LEGACY_MAX_PREWARM_PACKS
    };
    let prewarm = &edge.prewarm[..edge.prewarm.len().min(prewarm_cap)];
    let mut response = message(&heartbeat_answer(
        // The only thing a node learns about its standing.
        drain,
        state.is_none(),
        advice,
        prewarm,
        min_trust_root_version,
        trust_root_base_url,
    ))?;
    response.headers_mut().insert(
        header::HeaderName::from_static(HEADER_ACCEPT_KPROOF_ENCODING),
        HeaderValue::from_static(ACCEPT_KPROOF_ENCODINGS_VALUE),
    );
    response.headers_mut().insert(
        header::HeaderName::from_static(HEADER_ACCEPT_CAPACITY_REPORT),
        HeaderValue::from_static(ACCEPT_CAPACITY_REPORT_VALUE),
    );
    Ok(response)
}
