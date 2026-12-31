//! Claim eligibility, member limits and long polling for an offer.

mod admission;
mod restricted;

use super::assign::{memory_cap_mb, MIN_MEMORY_CAP_MB};
use super::dispatch::{Demand, PilotReviewer};
use super::prepare::Prepared;
use super::protocol::{answer, no_content};
use super::{blocking, Caller, Edge, EdgeError, Identity, Shared, LOG_TARGET, TROUBLE_PAUSE_MS};
use crate::http_util::stopped;
use crate::metrics::FormalLimit;
use crate::now_ms;
use admission::{Admission, Limits, Phase};
use axum::body::Body;
use axum::extract::{ConnectInfo, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::Response;
use pmev_contract::edge_v2::{
    is_valid_poll_id, ClaimRequest, ClaimWithdrawRequest, EdgeErrorCode, MemoryClass, TrustState,
    ACCEPT_KPROOF_ENCODINGS_VALUE, HEADER_ACCEPT_KPROOF_ENCODING, HEADER_CLAIM_ID,
    HEADER_KPROOF_UPLOAD, HEADER_MEMORY_CLASS, HEADER_PRIVATE_PACKS, HEARTBEAT_INTERVAL_SECS,
    KPROOF_UPLOAD_R2_PUT_V1, PRIVATE_PACKS_R2_GET_V1,
};
use pmev_contract::pm_v1::DRAFT_CAPABILITY;
use pmev_store::{ClaimFilter, Store, StoreError};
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

/// Use the same durable limits for a non-central member in host capacity
/// statistics, including immediately after the center restarts.
pub(crate) fn formal_limited(
    store: &Store,
    member_id: &str,
    slots: u32,
) -> Result<bool, StoreError> {
    Ok(Limits::read(store, member_id, false, slots)?.limited())
}

/// A missing ID is a legacy poll. An ambiguous ID must never replace a live poll.
fn claim_id(headers: &HeaderMap) -> Result<Option<&str>, EdgeError> {
    let mut values = headers.get_all(HEADER_CLAIM_ID).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    let id = value.to_str().map_err(|_| EdgeError::INVALID)?;
    if values.next().is_some() || !is_valid_poll_id(id) {
        return Err(EdgeError::INVALID);
    }
    Ok(Some(id))
}

/// Called only under the dispatcher's queue lock for the matching poll.
fn clear_formal_offer(edge: &Edge, worker_id: &str) {
    if edge.config.formal_compute {
        edge.metrics
            .capacity_reports()
            .formal_offer(worker_id, None);
    }
}

pub(super) async fn withdraw(
    State(edge): State<Shared>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Body,
) -> Result<Response, EdgeError> {
    let caller = edge.admit(peer, &headers, edge.config.auth_ttl).await?;
    let request: ClaimWithdrawRequest = edge
        .receive(&caller, body, |m: &ClaimWithdrawRequest| &m.worker_id)
        .await?;
    let worker = &caller.identity.worker_id;
    let withdrawn = edge.dispatcher.withdraw_poll(worker, &request.poll_id, || {
        clear_formal_offer(&edge, worker)
    });
    if !withdrawn {
        return Err(EdgeError::new(
            StatusCode::CONFLICT,
            EdgeErrorCode::InvalidRequest,
        ));
    }
    // Delivery lost the race. Any outstanding Offer still returns asynchronously.
    Ok(no_content())
}

pub(super) async fn claim(
    State(edge): State<Shared>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Body,
) -> Result<Response, EdgeError> {
    let caller = edge.admit(peer, &headers, edge.config.auth_ttl).await?;
    let poll_id = claim_id(&headers)?;
    let request: ClaimRequest = edge
        .receive(&caller, body, |m: &ClaimRequest| &m.worker_id)
        .await?;
    let worker = &caller.identity.worker_id;
    let (poll, registration) = edge
        .dispatcher
        .register_poll(worker, poll_id, || clear_formal_offer(&edge, worker));
    let reports = edge.metrics.capacity_reports();
    if caller.identity.trusted {
        edge.metrics
            .node_toolchains(&caller.identity.worker_id, Some(&request.toolchains));
    }
    let started = Instant::now();
    let until = started + Duration::from_secs(u64::from(request.wait_secs.max(1)));
    let central = edge.is_central(&caller.identity);
    let admission = Admission::read(
        &edge,
        &caller.identity,
        request.capabilities.contains(DRAFT_CAPABILITY),
        Phase::Poll,
    )
    .await?;
    let record = &admission.record;
    let (active, slots) = (admission.active, admission.slots);
    let Limits {
        invalid,
        invalid_limit,
        pending_limit,
        pending_certs_cap,
        fault_limit,
    } = admission.limits;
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
            tracing::warn!(target: LOG_TARGET, %member_id, ?reason, "a member gets no formal jobs for a while");
        }
    }
    let profile = &record.profile;
    if profile.memory_tier != request.memory_tier {
        // The next heartbeat brings the new profile.
        return Err(EdgeError::busy(5));
    }
    // The validated profile only bounds a future idle offer. The scheduler
    // narrows this ceiling with observed Whole probes for Split placement.
    let idle_cap_mb = profile
        .sandbox_cap_ram_mb
        .min(profile.memory_tier.sandbox_ram_mb());
    let memory_cap_mb = admission.memory_cap(request.free_ram_mb);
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
    let has_room = active < slots
        && memory_cap_mb >= MIN_MEMORY_CAP_MB
        && (memory_class != Some(MemoryClass::Whole) || admission.idle());
    let restricted = if has_room && poll.current() {
        restricted::admit(&edge, &caller, &request, &admission).await
    } else {
        None
    };
    let (grant, waiting) = match restricted {
        Some(restricted::Outcome::Granted(grant)) => (Some(grant), None),
        Some(restricted::Outcome::Waiting(wait)) => (None, Some(wait)),
        None => (None, None),
    };
    let exam = grant.as_ref().is_some_and(|g| !g.ready);
    let idle_cap_mb = if grant.is_some() {
        idle_cap_mb.min(profile.total_ram_mb / 2)
    } else {
        idle_cap_mb
    };
    // A whole-only probe follows a short split poll or a drain. Do not leave
    // the node idle for a full long poll if the queue contains only light work.
    let until = if exam || memory_class == Some(MemoryClass::Whole) {
        until.min(Instant::now() + Duration::from_secs(1))
    } else if admission.awaiting_report() {
        // The first heartbeat negotiates the extension. Ask for a fresh
        // claim after the next heartbeat, without polling the report cache.
        until.min(started + Duration::from_secs(u64::from(HEARTBEAT_INTERVAL_SECS) + 1))
    } else {
        until
    };
    let (mut filters, formal_lane) = edge.filters(
        &caller,
        &request,
        formal,
        memory_cap_mb,
        private_packs,
        &admission,
    );
    let probe = admission
        .progress
        .as_ref()
        .filter(|_| admission.enrolled)
        .and_then(|p| {
            super::canary::draft::gate_drafts(
                &mut filters,
                admission.scope.as_deref(),
                p,
                record,
                admission.idle(),
            )
        });
    let mut assessment = None;
    if let Some(g) = &grant {
        let filter = g.filter(&caller, memory_cap_mb);
        if g.ready {
            edge.dispatcher.publish(&poll, || {
                reports.formal_offer(&request.worker_id, Some((g.permit.clone(), memory_cap_mb)));
            });
            if let Some(l1) = filters.iter_mut().find(|f| f.lane_id == "L1") {
                l1.capabilities.extend(filter.capabilities);
            } else {
                filters.push(filter);
            }
        } else if memory_class != Some(MemoryClass::Whole) {
            // One exam attempt per poll, even with a continuous draft backlog.
            assessment = edge
                .dispatcher
                .formal_probe(poll.clone(), filter, g.permit.clone(), slots)
                .await;
        }
    }
    let recheck = has_room && eligible && pending_limit && formal_lane;
    let end_wait = || async {
        let mut shutdown = edge.shutdown.clone();
        tokio::select! {
            biased;
            () = poll.cancelled() => {}
            () = stopped(&mut shutdown) => {}
            () = tokio::time::sleep_until(until) => {}
            () = edge.pending_slot(&caller.identity, pending_certs_cap, started, until), if recheck => {}
            () = restricted::released(&edge, &poll, waiting.as_ref(), profile, started, until) => {}
        }
    };
    if !has_room || (filters.is_empty() && probe.is_none() && assessment.is_none()) {
        // A formal-only poll at the cap has no place in the dispatch queue.
        end_wait().await;
        registration.finish_empty();
        return Ok(no_content());
    }
    // Only an existing formal verifier in probation can take a stock exam.
    // A draft grant or a restricted permit never confers this authority.
    let idle_member = (edge.config.idle_formal_probation
        && formal
        && formal_lane
        && !central
        && admission.idle()
        && record.trust_state == TrustState::Probation
        && super::canary::can_requalify(record)
        && probe.is_none()
        && grant.is_none())
    .then_some(caller.identity.member_id.as_str());
    let demand = Arc::new(Demand {
        pilot_reviewer: edge
            .config
            .formal_reviewer_worker
            .as_ref()
            .filter(|_| {
                edge.config.formal_callback.is_some()
                    && (grant.is_some() || central && caller.identity.trusted)
            })
            .map(|worker_id| PilotReviewer {
                worker_id: worker_id.clone(),
                stopped: !edge.config.formal_compute,
            }),
        restricted: grant.map(|g| g.permit),
        memory_class,
        trusted: central,
        worker_id: caller.identity.worker_id.clone(),
        filters,
        memory_cap_mb,
        idle_cap_mb,
        active_leases: active,
        slots,
    });
    loop {
        let offer = if let Some(assessment) = assessment.take() {
            assessment
        } else if let Some(offer) = edge
            .dispatcher
            .wait(
                &poll,
                &edge.metrics,
                demand.clone(),
                probe.clone(),
                idle_member,
                end_wait(),
            )
            .await
        {
            offer
        } else {
            registration.finish_empty();
            return Ok(no_content());
        };
        // The wait may have been long. This applies to every job alike, so the check
        // reveals nothing about the job. An early return gives the lease back.
        let identity = edge
            .confirm_identity(&caller.token, DISPATCH_IDENTITY_AGE)
            .await?;
        if identity != caller.identity || !poll.current() {
            return Ok(no_content());
        }
        let limited = !identity.trusted && offer.claimed.job.request.capability != DRAFT_CAPABILITY;
        if limited && demand.restricted.is_none() {
            return Ok(no_content());
        }
        let prepared = edge
            .prepare(&offer, profile.clone(), memory_cap_mb, limited)
            .await;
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
                // Preparing an assignment may itself take time. Check the
                // actual lane and the latest heartbeat just before handoff.
                let job = &offer.claimed.job;
                let draft = job.request.capability == DRAFT_CAPABILITY;
                let phase = if draft && job.schedule.canary_kind.is_some() {
                    Phase::ProbeDelivery
                } else {
                    Phase::Delivery
                };
                edge.fresh_identity(&caller).await?;
                if limited {
                    edge.dispatcher
                        .publish(&poll, || reports.formal_offer(&request.worker_id, None));
                    if !restricted::live(&edge, &caller, &demand, &offer.claimed).await? {
                        return Ok(no_content());
                    }
                } else if !draft
                    && demand.pilot_reviewer.is_some()
                    && !edge
                        .scheduler
                        .reviewer_ready(demand.reviewer_id(), job.schedule.est_peak_ram_mb)
                {
                    // The designated reviewer may still take ordinary work
                    // without the extension. Pilot reruns require fresh proof
                    // of its capability even after a long wait.
                    let store = edge.store.clone();
                    let id = offer.claimed.lease.lease_id.clone();
                    if blocking(&edge.reads, move || Ok(store.is_pilot(&id)?)).await? {
                        return Ok(no_content());
                    }
                }
                let current = Admission::read(&edge, &identity, draft, phase).await?;
                if offer.idle_formal
                    && (!current.idle()
                        || current.record.trust_state != TrustState::Probation
                        || !super::canary::can_requalify(&current.record)
                        || now_ms().saturating_sub(current.record.last_seen_at_ms)
                            > crate::internal_api::ONLINE_WINDOW_MS)
                {
                    return Ok(no_content());
                }
                if !current.allows_delivery(&edge, &admission, &request, &demand, &offer.claimed)
                    || !edge.dispatcher.deliver(&poll, offer)
                {
                    return Ok(no_content());
                }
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
            Ok(Prepared::Refused(_)) if limited => {
                // A compute grant cannot be used to settle a rejected proof.
                offer.postpone(TROUBLE_PAUSE_MS);
                return Ok(no_content());
            }
            Ok(Prepared::Refused(refusal)) => edge.refuse(offer, refusal).await?,
        }
    }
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
        admission: &Admission,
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
                if !lane.kind.is_draft()
                    && wanted(&lane.capability)
                    && admission.allows_formal(self, lane)
                {
                    formal_lane = true;
                    if formal {
                        capabilities.push(lane.capability.clone());
                    }
                }
                if lane.drafts && wanted(DRAFT_CAPABILITY) && admission.allows_draft(self, lane) {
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
        for at in recheck_times(&identity.worker_id, started, until) {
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

/// A rejected draft may restart the wait, never the poll's read budget.
fn recheck_times(
    worker_id: &str,
    started: Instant,
    until: Instant,
) -> impl Iterator<Item = Instant> {
    let jitter = Duration::from_millis(u64::from(Sha256::digest(worker_id)[0]));
    [1, 3, 7, 15]
        .into_iter()
        .map(move |secs| started + Duration::from_secs(secs) + jitter)
        .take_while(move |&at| at < until)
        .filter(|&at| at > Instant::now())
}
