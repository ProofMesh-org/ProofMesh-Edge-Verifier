//! Claim eligibility, member limits and long polling for an offer.

use super::assign::{memory_cap_mb, MIN_MEMORY_CAP_MB};
use super::dispatch::Demand;
use super::prepare::Prepared;
use super::protocol::{answer, no_content};
use super::{blocking, Caller, Edge, EdgeError, Identity, Shared, LOG_TARGET, TROUBLE_PAUSE_MS};
use crate::http_util::stopped;
use crate::metrics::FormalLimit;
use crate::now_ms;
use crate::scheduling::{fault_rate_exceeded, FAULT_WINDOW_MS};
use axum::body::Body;
use axum::extract::{ConnectInfo, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::Response;
use pmev_contract::edge_v2::{
    ClaimRequest, MemoryClass, TrustState, ACCEPT_KPROOF_ENCODINGS_VALUE,
    HEADER_ACCEPT_KPROOF_ENCODING, HEADER_KPROOF_UPLOAD, HEADER_MEMORY_CLASS, HEADER_PRIVATE_PACKS,
    KPROOF_UPLOAD_R2_PUT_V1, PRIVATE_PACKS_R2_GET_V1,
};
use pmev_contract::pm_v1::DRAFT_CAPABILITY;
use pmev_store::{ClaimFilter, StoreError};
use sha2::{Digest, Sha256};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::time::Instant;

/// Time from a claim to `start` or the first renewal.
const CLAIM_TTL_MS: u64 = 120_000;
/// A member with this many invalid certificates within the window gets no formal jobs
/// until the oldest one is over.
const MAX_INVALID_CERTIFICATES: u32 = 3;
const INVALID_CERTIFICATE_WINDOW_MS: u64 = 60 * 60 * 1000;
/// Anti-forged-certificate-flood cap: baseline limit of unverified `.kproof` certificates
/// simultaneously awaiting central review per untrusted member. Trusted central machines
/// are never capped.
pub(super) const BASE_MAX_PENDING_CERTS: u32 = 4;
/// Adaptive ceiling for proven clean multi-slot donor members (e.g., 32–44 core community
/// servers). Prevents Little's Law (`L = lambda * W`) throttling while keeping brand-new,
/// small, suspect, or cooldown members pinned at `BASE_MAX_PENDING_CERTS`.
pub(super) const ADAPTIVE_MAX_PENDING_CERTS: u32 = 16;
/// 24-hour cleanliness and verified-work window for adaptive donor cap expansion.
const ADAPTIVE_DONOR_WINDOW_MS: u64 = 24 * 60 * 60 * 1000;
/// Minimum centrally-verified accepted formal certificates in the last 24h required
/// before an untrusted member may expand past `BASE_MAX_PENDING_CERTS` (blocks Sybils).
const ADAPTIVE_MIN_VERIFIED_ACCEPTED: u32 = 10;
/// Minimum reported worker concurrency slots before adaptive expansion engages.
const ADAPTIVE_MIN_SLOTS: u32 = 4;

/// Dynamic in-flight unverified certificate cap for an untrusted member.
///
/// Defaults to [`BASE_MAX_PENDING_CERTS`] (4) for all members. Expands up to
/// `(slots * 2).clamp(4, 16)` ONLY when ALL four anti-Sybil conditions hold:
///   1. Zero rejected certificates in the last 24h (`invalid_24h == 0`, instant
///      first-offense circuit-breaker drops back to 4 on the very first forged cert);
///   2. At least 10 centrally-verified accepted formal certificates in the last 24h
///      (`has_min_verified_24h == true`, blocks brand-new Sybil accounts);
///   3. Member is NOT in slow-lane or cooldown (`!in_slow_or_cooldown`);
///   4. Reported concurrency slots >= 4 (`slots >= 4`).
pub(super) fn pending_certificates_cap(
    slots: u32,
    invalid_24h: u32,
    has_min_verified_24h: bool,
    in_slow_or_cooldown: bool,
) -> u32 {
    if invalid_24h == 0
        && has_min_verified_24h
        && !in_slow_or_cooldown
        && slots >= ADAPTIVE_MIN_SLOTS
    {
        slots
            .saturating_mul(2)
            .clamp(BASE_MAX_PENDING_CERTS, ADAPTIVE_MAX_PENDING_CERTS)
    } else {
        BASE_MAX_PENDING_CERTS
    }
}
/// R1 Byzantine pending-timeout blackhole cap: an untrusted member with this many
/// wall-clock-elapsed formal `timeout` reports still awaiting trusted center adjudication
/// pauses formal claims until the center confirms or disproves at least one.
const MAX_UNCONFIRMED_TIMEOUTS: u32 = 3;
/// Leases one node may hold at once.
const MAX_ACTIVE_LEASES: u16 = 16;
/// A role checked this recently is good enough to hand out a job.
const DISPATCH_IDENTITY_AGE: Duration = Duration::from_secs(2);

pub(super) async fn claim(
    State(edge): State<Shared>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Body,
) -> Result<Response, EdgeError> {
    let caller = edge.admit(peer, &headers, edge.config.auth_ttl).await?;
    let request: ClaimRequest = edge
        .receive(&caller, body, |m: &ClaimRequest| &m.worker_id)
        .await?;
    if caller.identity.trusted {
        edge.metrics
            .node_toolchains(&caller.identity.worker_id, Some(&request.toolchains));
    }
    let started = Instant::now();
    let until = started + Duration::from_secs(u64::from(request.wait_secs.max(1)));
    let (store, worker_id) = (edge.store.clone(), caller.identity.worker_id.clone());
    let capacity_reports = edge.metrics.capacity_reports();
    let member_id = caller.identity.member_id.clone();
    let central = edge.is_central(&caller.identity);
    let (record, active, invalid, pending_certs, pending_certs_cap, faulty, slots) =
        blocking(&edge.reads, move || {
            let now = now_ms();
            let record = store.worker(&worker_id)?.ok_or(StoreError::UnknownWorker)?;
            let (capacity, blocked) = capacity_reports.for_claim(&worker_id, now);
            let since = now.saturating_sub(INVALID_CERTIFICATE_WINDOW_MS);
            let invalid = store.invalid_certificates(&member_id, since)?;
            let pending_certs = store.pending_certificates(&member_id)?;
            let since = now.saturating_sub(FAULT_WINDOW_MS);
            // Wave 12 RT-1: pass `min_faults = 1` (0 extra SQL on the 99% clean path where
            // `total_faults == 0`; indexed ~5.8 us covering scan only when `faults >= 1`) so
            // ANY recent countable fault immediately revokes W8 adaptive `cap > 4` expansion
            // without triggering D33 below `MIN_FAULTS = 5`.
            let fault_status = store.member_fault_status(&member_id, since, 1)?;
            let faulty = fault_status.unconfirmed_timeouts >= MAX_UNCONFIRMED_TIMEOUTS
                || fault_status
                    .faults
                    .is_some_and(|recent| fault_rate_exceeded(recent.runs, recent.faults));
            let has_recent_faults = fault_status.faults.is_some_and(|recent| recent.faults > 0);
            let active = store.active_leases(&worker_id, now)?;
            let cpu_slots = u32::from(record.profile.cpu_logical_cores.clamp(1, MAX_ACTIVE_LEASES));
            let slots = if blocked {
                0
            } else {
                capacity.map_or(cpu_slots, |capacity| {
                    let effective = cpu_slots.min(u32::from(capacity.report.effective_slots));
                    // The worker report is a snapshot. Discount leases acquired
                    // after that snapshot, then use the remaining reported offer
                    // as the center-side safety ceiling. This prevents a paused,
                    // draining, or memory-starved worker from receiving a new
                    // lease while retaining the independent CPU ceiling.
                    let newly_active =
                        u64::from(active).saturating_sub(u64::from(capacity.report.active_slots));
                    let available = if capacity.report.capacity_reason != "ok" {
                        0
                    } else {
                        u64::from(capacity.report.available_slots).saturating_sub(newly_active)
                    };
                    effective.min(
                        u64::from(active)
                            .saturating_add(available)
                            .min(u64::from(u32::MAX)) as u32,
                    )
                })
            };
            let in_slow_or_cooldown =
                invalid > 0 || faulty || fault_status.unconfirmed_timeouts > 0 || has_recent_faults;
            // Zero-overhead fast path: 99%+ of claims have `pending_certs < 4` (or are
            // central/small/cooldown) and run 0 extra SQLite queries. Only clean multi-slot
            // untrusted donors reaching the base cap of 4 pay the indexed 24h check (<20 us).
            let pending_certs_cap = if !central
                && pending_certs >= BASE_MAX_PENDING_CERTS
                && !in_slow_or_cooldown
                && slots >= ADAPTIVE_MIN_SLOTS
            {
                let donor_since = now.saturating_sub(ADAPTIVE_DONOR_WINDOW_MS);
                let invalid_24h = store.invalid_certificates(&member_id, donor_since)?;
                let has_min_verified_24h = if invalid_24h == 0 {
                    store.has_verified_accepted_certificates(
                        &member_id,
                        donor_since,
                        ADAPTIVE_MIN_VERIFIED_ACCEPTED,
                    )?
                } else {
                    false
                };
                pending_certificates_cap(
                    slots,
                    invalid_24h,
                    has_min_verified_24h,
                    in_slow_or_cooldown,
                )
            } else {
                BASE_MAX_PENDING_CERTS
            };
            Ok((
                record,
                active,
                invalid,
                pending_certs,
                pending_certs_cap,
                faulty,
                slots,
            ))
        })
        .await?;
    if record.trust_state == TrustState::Quarantined {
        edge.p2p.remove(&caller.identity.worker_id);
        return Err(EdgeError::QUARANTINED);
    }
    if central && invalid >= MAX_INVALID_CERTIFICATES {
        tracing::error!(target: LOG_TARGET,
            member_id = %caller.identity.member_id,
            invalid,
            "central member exceeded invalid certificate threshold; keeping formal claims enabled"
        );
    }
    let invalid_limit = !central && invalid >= MAX_INVALID_CERTIFICATES;
    let pending_limit = !central && pending_certs >= pending_certs_cap;
    let fault_limit = !central && faulty;
    let eligible = caller.identity.trusted && !invalid_limit && !fault_limit;
    let formal = eligible && !pending_limit;
    let limits = [
        // The center spends minutes on each certificate, valid or not. Central
        // machines are never auto-locked out of formal claims (see alert above).
        (FormalLimit::Certificates, invalid_limit || pending_limit),
        // The center keeps its own machines in order, and their results are final.
        (FormalLimit::Faults, fault_limit),
    ];
    for (reason, limited) in limits {
        let member_id = &caller.identity.member_id;
        if caller.identity.trusted && edge.metrics.formal_limit(reason, member_id, limited) {
            // Keep the aggregate metric and its warning cadence. A review backlog
            // alone says nothing about the validity of a member's certificates.
            if reason == FormalLimit::Certificates {
                tracing::warn!(target: LOG_TARGET,
                    %member_id, ?reason, pending_review_limit = pending_limit, pending_certs_cap,
                    invalid_limit, invalid_last_hour = invalid, invalid_cap = MAX_INVALID_CERTIFICATES,
                    "formal claims paused at a certificate limit"
                );
                continue;
            }
            tracing::warn!(target: LOG_TARGET, %member_id, ?reason, "a member gets no formal jobs for a while");
        }
    }
    let profile = record.profile;
    if profile.memory_tier != request.memory_tier {
        // The next heartbeat brings the new profile.
        return Err(EdgeError::busy(5));
    }
    // The validated profile only bounds a future idle offer. The scheduler
    // narrows this ceiling with observed Whole probes for Split placement.
    let idle_cap_mb = profile
        .sandbox_cap_ram_mb
        .min(profile.memory_tier.sandbox_ram_mb());
    let memory_cap_mb = memory_cap_mb(&profile, request.free_ram_mb);
    // Capability negotiation only. Authentication and lane permissions still
    // apply even for workers that explicitly opt in.
    let private_packs = headers
        .get_all(HEADER_PRIVATE_PACKS)
        .iter()
        .map(HeaderValue::as_bytes)
        .eq([PRIVATE_PACKS_R2_GET_V1.as_bytes()]);
    let memory_class = headers.get(HEADER_MEMORY_CLASS).and_then(|value| {
        [MemoryClass::Split, MemoryClass::Whole]
            .into_iter()
            .find(|class| value == class.header())
    });
    // A whole-only probe follows a short split poll or a drain. Do not leave
    // the node idle for a full long poll if the queue contains only light work.
    let until = if memory_class == Some(MemoryClass::Whole) {
        until.min(Instant::now() + Duration::from_secs(1))
    } else {
        until
    };
    let (filters, formal_lane) =
        edge.filters(&caller, &request, formal, memory_cap_mb, private_packs);
    let has_room = active < slots && memory_cap_mb >= MIN_MEMORY_CAP_MB;
    let recheck = has_room && eligible && pending_limit && formal_lane;
    let end_wait = || async {
        let mut shutdown = edge.shutdown.clone();
        tokio::select! {
            biased;
            () = stopped(&mut shutdown) => {}
            () = tokio::time::sleep_until(until) => {}
            () = edge.pending_slot(&caller.identity, pending_certs_cap, started, until), if recheck => {}
        }
    };
    if !has_room || filters.is_empty() {
        // A formal-only poll at the cap has no place in the dispatch queue.
        end_wait().await;
        return Ok(no_content());
    }
    let demand = Arc::new(Demand {
        memory_class,
        trusted: central,
        worker_id: caller.identity.worker_id.clone(),
        filters,
        memory_cap_mb,
        idle_cap_mb,
        active_leases: active,
        slots,
    });
    while let Some(offer) = edge.dispatcher.wait(demand.clone(), end_wait()).await {
        // The wait may have been long. This applies to every job alike, so the check
        // reveals nothing about the job. An early return gives the lease back.
        let identity = edge
            .auth
            .verify_within(&caller.token, DISPATCH_IDENTITY_AGE)
            .await?;
        if identity.trusted != caller.identity.trusted {
            return Ok(no_content());
        }
        let prepared = edge.prepare(&offer, profile.clone(), memory_cap_mb).await;
        match prepared {
            // The center is busy, whatever the job.
            Err(error) => {
                offer.postpone(TROUBLE_PAUSE_MS);
                return Err(error);
            }
            Ok(Prepared::Trouble) => {
                offer.trouble(TROUBLE_PAUSE_MS);
                return Err(EdgeError::busy(TROUBLE_PAUSE_MS / 1000));
            }
            Ok(Prepared::Ready(assignment, grants)) => {
                offer.keep();
                edge.metrics.r2_pack_grants.add(grants);
                let mut response = answer(StatusCode::OK, assignment);
                if edge.r2_uploads.is_some() && identity.trusted {
                    response.headers_mut().insert(
                        header::HeaderName::from_static(HEADER_KPROOF_UPLOAD),
                        HeaderValue::from_static(KPROOF_UPLOAD_R2_PUT_V1),
                    );
                }
                response.headers_mut().insert(
                    header::HeaderName::from_static(HEADER_ACCEPT_KPROOF_ENCODING),
                    HeaderValue::from_static(ACCEPT_KPROOF_ENCODINGS_VALUE),
                );
                return Ok(response);
            }
            Ok(Prepared::Refused(refusal)) => edge.refuse(offer, refusal).await?,
        }
    }
    Ok(no_content())
}

impl Edge {
    /// Also report whether a formal lane matches before applying member limits.
    fn filters(
        &self,
        caller: &Caller,
        request: &ClaimRequest,
        formal: bool,
        memory_cap_mb: u32,
        private_packs: bool,
    ) -> (Vec<ClaimFilter>, bool) {
        let wanted = |name: &str| request.capabilities.contains(name);
        let mut formal_lane = false;
        let filters = self
            .lanes
            .iter()
            .filter(|lane| private_packs || !lane.private_packs)
            .filter(|lane| match lane.capability.as_str() {
                pmev_scheduler::dag_l2::DAG_CAPABILITY => false,
                pmev_scheduler::dag_l2::MODULE_CAPABILITY => self
                    .dag_driver
                    .as_ref()
                    .and_then(|hook| hook.get())
                    .is_some_and(|driver| {
                        driver.lane_id() == lane.id && driver.environment_id() == lane.environment
                    }),
                _ => true,
            })
            .filter(|lane| {
                let environment = self.config.environments.get(&lane.environment);
                environment.is_some_and(|e| request.toolchains.contains(&e.toolchain))
            })
            .filter_map(|lane| {
                let mut capabilities = Vec::new();
                if wanted(&lane.capability) {
                    formal_lane = true;
                    if formal {
                        capabilities.push(lane.capability.clone());
                    }
                }
                if lane.drafts && wanted(DRAFT_CAPABILITY) {
                    capabilities.push(DRAFT_CAPABILITY.to_owned());
                }
                (!capabilities.is_empty()).then(|| ClaimFilter {
                    lane_id: lane.id.clone(),
                    worker_id: caller.identity.worker_id.clone(),
                    capabilities,
                    ip_prefix_16: caller.ip_prefix_16.clone(),
                    environment_ids: vec![lane.environment.clone()],
                    start_ttl_ms: CLAIM_TTL_MS,
                    trusted: self.is_central(&caller.identity),
                    memory_cap_mb,
                    request_id: None,
                })
            })
            .collect();
        (filters, formal_lane)
    }

    /// A lower count only ends the wait. The next claim checks all limits anew,
    /// including a cap that may have fallen after a rejection. Keep the original
    /// schedule even if an unusable draft makes the same request wait again.
    async fn pending_slot(&self, identity: &Identity, cap: u32, started: Instant, until: Instant) {
        let jitter = Duration::from_millis(u64::from(Sha256::digest(&identity.worker_id)[0]));
        for secs in [1, 3, 7, 15] {
            let at = started + Duration::from_secs(secs) + jitter;
            if at >= until {
                break;
            }
            if at <= Instant::now() {
                continue;
            }
            tokio::time::sleep_until(at).await;
            let (store, member) = (self.store.clone(), identity.member_id.clone());
            let released = self
                .reads
                .try_run(move || {
                    Ok(Instant::now() < until
                        && store.pending_certificates(&member).is_ok_and(|n| n < cap))
                })
                .await;
            if matches!(released, Ok(true)) {
                return;
            }
        }
        std::future::pending().await
    }
}
