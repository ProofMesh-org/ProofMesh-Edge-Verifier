//! Re-evaluate the worker and the actual offer at handoff. A poll may
//! outlive a heartbeat, a checker, a client update or an admission decision.

use super::{
    blocking, memory_cap_mb, now_ms, pending_certificates_cap, ClaimRequest, Demand, Edge,
    EdgeError, Identity, MemoryClass, TrustState, ADAPTIVE_DONOR_WINDOW_MS, ADAPTIVE_MIN_SLOTS,
    ADAPTIVE_MIN_VERIFIED_ACCEPTED, BASE_MAX_PENDING_CERTS, DRAFT_CAPABILITY,
    INVALID_CERTIFICATE_WINDOW_MS, MAX_ACTIVE_LEASES, MAX_INVALID_CERTIFICATES,
    MAX_UNCONFIRMED_TIMEOUTS,
};
use crate::edge_api::{canary, EdgeLane};
use crate::internal_api::{ReportedCapacity, ONLINE_WINDOW_MS};
use crate::scheduling::{fault_rate_exceeded, FAULT_WINDOW_MS};
use pmev_contract::tier::{home_sandbox_cap_mb, HOME_SMALL_LEAF_ESTIMATE_MB};
use pmev_store::{ClaimedJob, DraftProgress, Store, StoreError, WorkerRecord};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Phase {
    Poll,
    Delivery,
    ProbeDelivery,
}

pub(super) struct Admission {
    pub record: WorkerRecord,
    pub progress: Option<DraftProgress>,
    pub scope: Option<String>,
    pub enrolled: bool,
    pub active: u32,
    pub slots: u32,
    pub limits: Limits,
    capacity: Option<ReportedCapacity>,
    central: bool,
    pending_probe: bool,
    restricted: bool,
    draft_pending: bool,
}

impl Admission {
    pub async fn read(
        edge: &Edge,
        identity: &Identity,
        drafts: bool,
        phase: Phase,
    ) -> Result<Self, EdgeError> {
        let store = edge.store.clone();
        let reports = edge.metrics.capacity_reports();
        let central = edge.is_central(identity);
        let enrolled = !central && edge.config.draft_probation_for(&identity.member_id);
        let restricted = edge.config.formal_compute && enrolled && !identity.trusted;
        let identity = identity.clone();
        blocking(&edge.reads, move || {
            let worker_id = &identity.worker_id;
            let record = store.worker(worker_id)?.ok_or(StoreError::UnknownWorker)?;
            if !record
                .profile
                .member_id
                .eq_ignore_ascii_case(&identity.member_id)
            {
                return Err(EdgeError::UNAUTHORIZED);
            }
            // A rollback stops issuing probes, but never lifts a sanction.
            // Read pending first: if judgement just committed, the next
            // progress read must already see the resulting block or cooldown.
            // A probation poll may still queue for the next exam while its
            // preceding result is judged. Business delivery checks again.
            // A probe must not count its own newly assigned lease here.
            let check_pending = drafts
                && !central
                && phase != Phase::ProbeDelivery
                && (phase == Phase::Delivery
                    || !enrolled
                    || record.trust_state != TrustState::Probation);
            let draft_pending =
                (check_pending || restricted) && store.has_pending_draft_probe(worker_id)?;
            let pending_probe = check_pending && draft_pending;
            let leases = store.active_leases(worker_id, now_ms())?;
            // A pending delivery already owns one lease. Count every OTHER
            // lease once against the latest heartbeat, including canaries.
            let active = leases.saturating_sub(u32::from(phase != Phase::Poll));
            let (capacity, blocked) = reports.for_claim(worker_id, now_ms());
            let slots = if blocked
                || (enrolled && !identity.trusted && capacity.is_none())
                || (phase != Phase::Poll && leases == 0)
            {
                0
            } else {
                slot_limit(capacity.as_ref(), active, record.profile.cpu_logical_cores)
            };
            let limits = if phase != Phase::Poll && drafts {
                // Drafts have no authority to issue a certificate.
                Limits::default()
            } else {
                Limits::read(&store, &identity.member_id, central, slots)?
            };
            let scope = ((drafts || restricted) && enrolled)
                .then(|| reports.draft_scope())
                .flatten();
            // Read the effective member block last, including at handoff.
            // Central machines skip probation but still need draft permission.
            let progress = if drafts || restricted {
                Some(store.draft_progress(worker_id)?)
            } else {
                None
            };
            Ok(Self {
                record,
                progress,
                scope,
                enrolled,
                active,
                slots,
                limits,
                capacity,
                central,
                pending_probe,
                restricted,
                draft_pending,
            })
        })
        .await
    }

    pub fn awaiting_report(&self) -> bool {
        self.enrolled && self.progress.is_some() && self.capacity.is_none()
    }

    /// The claim encodes a per-slot offer while the heartbeat measures
    /// free host RAM. Either can narrow the budget, neither can enlarge it.
    pub fn memory_cap(&self, offered_free_mb: u32) -> u32 {
        let free_mb = self
            .capacity
            .as_ref()
            .filter(|_| self.enrolled)
            .and_then(|c| c.free_ram_mb)
            .map_or(offered_free_mb, |free| free.min(offered_free_mb));
        let profile = &self.record.profile;
        let cap = memory_cap_mb(profile, free_mb);
        if self.restricted {
            // A large self-reported tier cannot grant the dedicated-center exception.
            cap.min(home_sandbox_cap_mb(profile.total_ram_mb, free_mb))
        } else {
            cap
        }
    }

    /// Even a formal-only poll must pass the current draft exam. Neither
    /// a capacity declaration nor a cached ready bit is authority to work.
    pub fn candidate<'a>(&self, edge: &'a Edge, request: &ClaimRequest) -> Option<&'a EdgeLane> {
        let now = now_ms();
        if !self.restricted
            || self.record.trust_state != TrustState::Probation
            || self.record.client_version.is_none()
            || self.limits.limited()
            || self.draft_pending
            || self.active >= self.slots
            || self.memory_cap(request.free_ram_mb) < HOME_SMALL_LEAF_ESTIMATE_MB
            || !request.capabilities.contains("lean4:l1")
            || self.scope != edge.metrics.capacity_reports().draft_scope()
            || !canary::draft_ready(
                self.progress.as_ref()?,
                self.record.custody_failed,
                self.record.spot_audit_failed,
                self.scope.as_deref(),
                now,
            )
        {
            return None;
        }
        let capacity = self.capacity.as_ref()?;
        // A permit round trip or a read of member limits may have straddled
        // a new heartbeat. Never publish or hand off under a superseded one.
        let (latest, blocked) = edge
            .metrics
            .capacity_reports()
            .for_claim(&request.worker_id, now);
        if blocked
            || latest.is_none_or(|c| {
                c.expires_at_ms != capacity.expires_at_ms
                    || c.report != capacity.report
                    || c.free_ram_mb != capacity.free_ram_mb
                    || c.trusted
                    || c.central
                    || !c.l1_draft
                    || !c.probation_member
            })
        {
            return None;
        }
        edge.lanes.iter().find(|lane| {
            lane.id == "L1"
                && lane.capability == "lean4:l1"
                && !lane.private_packs
                && !capacity.central
                && !capacity.trusted
                && self.allows_draft(edge, lane)
                && supports(capacity, edge, lane, "lean4:l1")
                && edge
                    .config
                    .environments
                    .get(&lane.environment)
                    .is_some_and(|e| request.toolchains.contains(&e.toolchain))
        })
    }

    /// A legacy formal claim remains valid without a negotiated extension.
    /// Once present, the latest report must still support the actual lane.
    pub fn allows_formal(&self, edge: &Edge, lane: &EdgeLane) -> bool {
        !self.enrolled
            || self.capacity.as_ref().is_none_or(|capacity| {
                capacity.trusted && supports(capacity, edge, lane, &lane.capability)
            })
    }

    /// A migrated draft must have an actual report.
    pub fn allows_draft(&self, edge: &Edge, lane: &EdgeLane) -> bool {
        let now = now_ms();
        let Some(p) = self.progress.as_ref() else {
            return false;
        };
        if p.blocked || self.pending_probe || (!self.central && p.cooldown_until_ms > now) {
            return false;
        }
        if !self.enrolled {
            return true;
        }
        let Some(capacity) = self.capacity.as_ref() else {
            return false;
        };
        now.saturating_sub(self.record.last_seen_at_ms) <= ONLINE_WINDOW_MS
            && capacity.expires_at_ms > now
            && capacity.probation_member
            && capacity.free_ram_mb.is_some()
            && (lane.id != "L1" || capacity.l1_draft)
            && supports(capacity, edge, lane, DRAFT_CAPABILITY)
    }

    pub fn allows_delivery(
        &self,
        edge: &Edge,
        previous: &Self,
        request: &ClaimRequest,
        demand: &Demand,
        claimed: &ClaimedJob,
    ) -> bool {
        let now = now_ms();
        let job = &claimed.job;
        let profile = &self.record.profile;
        if self.record.trust_state == TrustState::Quarantined
            || self.record.client_version != previous.record.client_version
            || claimed.lease.expires_at_ms <= now
            || self.active >= self.slots
            || (previous.capacity.is_some() && self.capacity.is_none())
            || self
                .capacity
                .as_ref()
                .is_some_and(|c| c.expires_at_ms <= now)
            || (demand.memory_class == Some(MemoryClass::Whole) && !self.idle())
            || profile.memory_tier != request.memory_tier
            || self.memory_cap(request.free_ram_mb) < demand.memory_cap_mb
            || profile.zram_cap_mb
                < previous
                    .record
                    .profile
                    .zram_cap_mb
                    .min(profile.memory_tier.zram_mb())
        {
            return false;
        }
        let Some(lane) = edge.lanes.iter().find(|l| l.id == job.lane_id) else {
            return false;
        };
        if job.request.capability != DRAFT_CAPABILITY {
            if let Some(permit) = &demand.restricted {
                return permit.expires_at_ms > now
                    && (job.schedule.canary_kind.as_deref() == Some("formal_probe")
                        || edge.ready_for_work(job.schedule.est_peak_ram_mb))
                    && previous.scope == self.scope
                    && self.record.trust_state == previous.record.trust_state
                    && self.candidate(edge, request).is_some_and(|l| {
                        l.id == job.lane_id
                            && l.environment == job.request.environment_id
                            && l.capability == job.request.capability
                            && edge.formal_scope(&l.environment).as_ref() == Some(&permit.scope)
                    });
            }
            return !self.limits.limited() && self.allows_formal(edge, lane);
        }
        if !self.allows_draft(edge, lane) {
            return false;
        }
        let probe = job.schedule.canary_kind.is_some();
        if !self.enrolled {
            return !probe;
        }
        if self.record.trust_state != previous.record.trust_state {
            // Rebuild the filters if formal reputation changed the set of
            // draft lanes during the poll.
            return false;
        }
        if self.record.trust_state != TrustState::Probation {
            return !probe;
        }
        let Some(p) = self.progress.as_ref() else {
            return false;
        };
        // Probation only covers the L1 environment that was examined.
        if lane.id != "L1"
            || self.scope.is_none()
            || self.scope != previous.scope
            || self.scope != edge.metrics.capacity_reports().draft_scope()
        {
            return false;
        }
        let ready = canary::draft_ready(
            p,
            self.record.custody_failed,
            self.record.spot_audit_failed,
            self.scope.as_deref(),
            now,
        );
        if probe {
            !ready
                && self.idle()
                && self.progress == previous.progress
                && canary::can_requalify(&self.record)
        } else {
            ready
        }
    }

    pub fn idle(&self) -> bool {
        self.active == 0
            && self
                .capacity
                .as_ref()
                .is_none_or(|c| c.report.active_slots == 0)
    }
}

fn supports(capacity: &ReportedCapacity, edge: &Edge, lane: &EdgeLane, capability: &str) -> bool {
    let Some(env) = edge.config.environments.get(&lane.environment) else {
        return false;
    };
    capacity.report.capabilities.contains(capability)
        && capacity.report.toolchains.contains(&env.toolchain)
        && (!lane.private_packs || capacity.report.private_packs)
}

fn slot_limit(capacity: Option<&ReportedCapacity>, active: u32, cpu: u16) -> u32 {
    capacity.map_or_else(
        || u32::from(cpu.clamp(1, MAX_ACTIVE_LEASES)),
        |c| {
            let active = u64::from(active);
            c.ceiling(cpu).min(active + c.available(active, cpu)) as u32
        },
    )
}

#[derive(Default)]
pub(super) struct Limits {
    pub invalid: u32,
    pub invalid_limit: bool,
    pub pending_limit: bool,
    pub pending_certs_cap: u32,
    pub fault_limit: bool,
}

impl Limits {
    pub(super) fn limited(&self) -> bool {
        self.invalid_limit || self.pending_limit || self.fault_limit
    }

    pub(super) fn read(
        store: &Store,
        member_id: &str,
        central: bool,
        slots: u32,
    ) -> Result<Self, StoreError> {
        let now = now_ms();
        let since = now.saturating_sub(INVALID_CERTIFICATE_WINDOW_MS);
        let invalid = store.invalid_certificates(member_id, since)?;
        let pending_certs = store.pending_certificates(member_id)?;
        let since = now.saturating_sub(FAULT_WINDOW_MS);
        // Wave 12 RT-1: pass `min_faults = 1` (0 extra SQL on the 99% clean path where
        // `total_faults == 0`; indexed ~5.8 us covering scan only when `faults >= 1`) so
        // ANY recent countable fault immediately revokes W8 adaptive `cap > 4` expansion
        // without triggering D33 below `MIN_FAULTS = 5`.
        let fault_status = store.member_fault_status(member_id, since, 1)?;
        let faulty = fault_status.unconfirmed_timeouts >= MAX_UNCONFIRMED_TIMEOUTS
            || fault_status
                .faults
                .is_some_and(|recent| fault_rate_exceeded(recent.runs, recent.faults));
        let has_recent_faults = fault_status.faults.is_some_and(|recent| recent.faults > 0);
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
            let invalid_24h = store.invalid_certificates(member_id, donor_since)?;
            let has_min_verified_24h = if invalid_24h == 0 {
                store.has_verified_accepted_certificates(
                    member_id,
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
        Ok(Self {
            invalid,
            invalid_limit: !central && invalid >= MAX_INVALID_CERTIFICATES,
            pending_limit: !central && pending_certs >= pending_certs_cap,
            pending_certs_cap,
            fault_limit: !central && faulty,
        })
    }
}
