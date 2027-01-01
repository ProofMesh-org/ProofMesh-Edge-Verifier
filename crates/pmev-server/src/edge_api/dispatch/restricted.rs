//! A formal audit consumes the same slot and backfill window as the work
//! it displaces. A failed audit claim never falls through to business.
use super::{
    now_ms, CanaryDesk, ClaimFilter, ClaimedJob, Demand, FormalPermit, Pick, Store, StoreError,
};
use pmev_contract::edge_v2::MemoryClass;
use pmev_contract::pm_v1::InternalJobState;
use pmev_contract::tier::{MemoryTier, HOME_LEAF_ESTIMATE_MB};
use pmev_store::{FormalPurpose, JobRecord};

fn fits(job: &JobRecord, demand: &Demand, permit: &FormalPermit, pick: &Pick) -> bool {
    let split = job.schedule.min_memory_tier == MemoryTier::T1_16G
        && job.schedule.est_peak_ram_mb <= HOME_LEAF_ESTIMATE_MB
        && job.oom_escalations == 0;
    job.state == InternalJobState::Queued
        && job.lane_id == "L1"
        && job.request.capability == "lean4:l1"
        && job.schedule.min_memory_tier == MemoryTier::T1_16G
        && job.request.environment_id == permit.environment_id
        && job
            .submitter_member_id
            .as_ref()
            .is_some_and(|id| !id.is_empty() && !id.eq_ignore_ascii_case(&permit.member_id))
        && !job.allow_sorry
        && job.schedule.est_peak_ram_mb <= demand.memory_cap_mb
        && demand
            .memory_class
            .is_none_or(|class| (class == MemoryClass::Split) == split)
        && pick.within_reservation(now_ms(), job.schedule.timeout_secs)
}

pub(super) fn claim(
    store: &Store,
    scheduler: &super::Scheduler,
    canaries: &CanaryDesk,
    demand: &Demand,
    pick: &Pick,
    filter: &ClaimFilter,
    permit: &FormalPermit,
) -> Result<Option<ClaimedJob>, StoreError> {
    if demand.trusted
        || filter.trusted
        || filter.lane_id != "L1"
        || !filter.capabilities.iter().any(|c| c == "lean4:l1")
        || !store.formal_eligible(permit, now_ms())?
        || !store.public_l1_request("L1", &pick.request_id)?
    {
        return Ok(None);
    }
    let Some(work) = store.job("L1", &pick.request_id)? else {
        return Ok(None);
    };
    if work.schedule.canary_kind.is_some()
        || !fits(&work, demand, permit, pick)
        || !scheduler.reviewer_ready(demand.reviewer_id(), work.schedule.est_peak_ram_mb)
    {
        return Ok(None);
    }
    let (job, purpose) = match canaries.pick_restricted(
        permit,
        demand.memory_cap_mb,
        demand.memory_class,
        Some(pick),
    )? {
        Some(id) => {
            let Some(audit) = store.job("L1", &id)? else {
                return Ok(None);
            };
            if audit.schedule.canary_kind.is_none() || !fits(&audit, demand, permit, pick) {
                return Ok(None);
            }
            (audit, FormalPurpose::Audit)
        }
        None => (work, FormalPurpose::Work),
    };
    let now = now_ms();
    if !pick.within_reservation(now, job.schedule.timeout_secs) {
        return Ok(None);
    }
    let named = ClaimFilter {
        capabilities: vec!["lean4:l1".into()],
        request_id: Some(job.request.request_id),
        ..filter.clone()
    };
    if purpose == FormalPurpose::Audit {
        store.claim_audit(named, demand.slots, permit, &pick.request_id, now)
    } else {
        store.claim_formal(named, demand.slots, permit, purpose, now)
    }
}
