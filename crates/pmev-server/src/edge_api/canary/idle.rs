//! Stock-backed probation for existing formal verifiers. This path never
//! draws a business audit or consumes a public-compute or draft permit.
use super::{can_requalify, draft::Attempt, now_ms, parse, CanaryDesk, StoreError, MAX_AGE_MS};
use crate::edge_api::dispatch::Demand;
use crate::internal_api::ONLINE_WINDOW_MS;
use pmev_contract::edge_v2::TrustState;
use pmev_scheduler::stealth_canary::ConfirmedCanary;
use pmev_store::{ClaimFilter, StoredCanary};

impl CanaryDesk {
    pub(in crate::edge_api) fn try_idle_formal(
        &self,
        demand: &Demand,
        member: &str,
    ) -> Result<Attempt, StoreError> {
        self.try_idle_with(demand, member, |filter, now| {
            let random = getrandom::u64().map_err(|_| StoreError::Busy)?;
            self.store
                .idle_formal_candidate(filter, demand.memory_class, now, random)
        })
    }

    // Discovery is advisory. Only the named writer can grant a lease.
    pub(super) fn try_idle_with(
        &self,
        demand: &Demand,
        member: &str,
        mut candidate: impl FnMut(&ClaimFilter, u64) -> Result<Option<StoredCanary>, StoreError>,
    ) -> Result<Attempt, StoreError> {
        let id = &demand.worker_id;
        let now = now_ms();
        let (capacity, barred) = self.capacity_reports.for_claim(id, now);
        if barred
            || demand.trusted
            || demand.restricted.is_some()
            || demand.active_leases != 0
            || demand.slots == 0
        {
            return Ok(Attempt::Wait);
        }
        let w = self.store.worker(id)?.ok_or(StoreError::UnknownWorker)?;
        if w.trust_state != TrustState::Probation
            || !can_requalify(&w)
            || !w.profile.member_id.eq_ignore_ascii_case(member)
            || now.saturating_sub(w.last_seen_at_ms) > ONLINE_WINDOW_MS
            || self.store.active_leases(id, now)? != 0
            || capacity.as_ref().is_some_and(|c| {
                !c.trusted
                    || c.central
                    || c.report.active_slots != 0
                    || c.available(0, w.profile.cpu_logical_cores) == 0
            })
        {
            return Ok(Attempt::Wait);
        }
        for offer in &demand.filters {
            let Some(lane) = self.lanes.iter().find(|l| {
                l.supports_canaries
                    && l.id == offer.lane_id
                    && !offer.trusted
                    && offer.worker_id == *id
                    && offer.capabilities.contains(&l.capability)
                    && offer.environment_ids.contains(&l.environment)
                    && capacity
                        .as_ref()
                        .is_none_or(|c| c.report.capabilities.contains(&l.capability))
            }) else {
                continue;
            };
            let Some(fingerprint) = self.fingerprint(&lane.environment) else {
                continue;
            };
            let filter = ClaimFilter {
                capabilities: vec![lane.capability.clone()],
                ..offer.clone()
            };
            if let Some(sample) = candidate(&filter, now)? {
                let valid = parse(&sample.record)
                    .and_then(ConfirmedCanary::from_record)
                    .is_some_and(|c| {
                        let r = c.record();
                        r.canary_id == sample.canary_id
                            && r.task.request.request_id == sample.request_id
                            && r.task.request.capability == lane.capability
                            && r.task.request.environment_id == lane.environment
                            && r.environment_fingerprint == fingerprint
                            && now.saturating_sub(r.confirmed_at_ms) <= MAX_AGE_MS
                    });
                if !valid {
                    self.store.withdraw_queued_formal(&sample.canary_id, now)?;
                    self.stock_poke.notify_one();
                    return Ok(Attempt::Recheck);
                }
                if self.fingerprint(&lane.environment).as_ref() != Some(&fingerprint) {
                    return Ok(Attempt::Recheck);
                }
                let named = ClaimFilter {
                    request_id: Some(sample.request_id),
                    ..filter
                };
                let Some(job) = self.store.claim_idle_formal(
                    named,
                    demand.memory_class,
                    &sample.canary_id,
                    now_ms(),
                )?
                else {
                    // A competing claim or withdrawal only lost this lane.
                    // Try each remaining offer at most once in this turn.
                    continue;
                };
                self.metrics.idle_formal_leases.add(1);
                if sample.worker_id.is_none() {
                    self.metrics.canary_assigned(&lane.id);
                    self.stock_poke.notify_one();
                }
                return Ok(Attempt::Claimed(Box::new(job)));
            }
            // A full lane of seen work is a miss. No claim executes Lean.
            self.metrics.idle_formal_no_sample.add(1);
            self.need_idle_sample(&lane.id, &w, demand.memory_cap_mb, demand.memory_class);
        }
        Ok(Attempt::Wait)
    }
}
