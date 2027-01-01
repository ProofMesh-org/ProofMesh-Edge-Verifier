use super::*;
use pmev_scheduler::chbl_router::Closure;
use std::sync::Arc;

#[test]
fn usage_halves_every_five_minutes_and_inflight_is_independent() {
    let mut policy = Policy::default();
    policy.record(Some("Alice"), 100);
    policy.record(Some("ALICE"), 100);
    assert_eq!(policy.fair_share("alice", 1, 100), 500);
    assert_eq!(policy.fair_share("alice", 0, 300_100), 1_000);
    assert_eq!(policy.fair_share("alice", 0, 600_100), 1_333);
    assert_eq!(policy.fair_share("bob", 0, 600_100), 2_000);
    policy.sweep(4_000_000);
    assert!(policy.recent.is_empty());
    assert_eq!(policy.fair_share("alice", 1, 4_000_000), 1_000);
}

#[test]
fn whole_ceiling_expires_and_resets_on_capacity_profile_or_boot_change() {
    let tier = MemoryTier::T2_32G;
    let mut worker = WorkerPlan::default();
    let mut offer = Demand {
        restricted: None,
        pilot_reviewer: None,
        worker_id: "w".into(),
        trusted: false,
        filters: vec![],
        memory_cap_mb: 3072,
        idle_cap_mb: 16_384,
        memory_class: Some(MemoryClass::Split),
        active_leases: 1,
        slots: 4,
    };
    worker.heartbeat(1, tier, 32_768, 16_384);
    worker.observe(Some(MemoryClass::Whole), 13_260, 0);
    worker.heartbeat(1, tier, 32_768, 16_384);
    worker.observe(offer.memory_class, offer.memory_cap_mb, WHOLE_TTL_MS - 1);
    assert_eq!(worker.idle_cap(&offer, WHOLE_TTL_MS - 1), 13_260);
    assert_eq!(worker.idle_cap(&offer, WHOLE_TTL_MS), 16_384);
    worker.observe(Some(MemoryClass::Whole), 13_260, WHOLE_TTL_MS);
    worker.observe(Some(MemoryClass::Whole), 15_360, WHOLE_TTL_MS);
    assert_eq!(worker.idle_cap(&offer, WHOLE_TTL_MS), 15_360);
    offer.memory_class = None;
    assert_eq!(worker.idle_cap(&offer, WHOLE_TTL_MS), 16_384);
    offer.memory_class = Some(MemoryClass::Split);
    worker.heartbeat(2, tier, 32_768, 16_384);
    assert_eq!(worker.idle_cap(&offer, WHOLE_TTL_MS), 16_384);
    worker.observe(Some(MemoryClass::Whole), 13_260, WHOLE_TTL_MS);
    worker.heartbeat(2, tier, 36_864, 16_384);
    assert_eq!(worker.idle_cap(&offer, WHOLE_TTL_MS), 16_384);
}

#[test]
fn reserve_first_sufficient_release_or_drain_for_exclusive_work() {
    let mut offer = Demand {
        restricted: None,
        pilot_reviewer: None,
        worker_id: "w".into(),
        trusted: false,
        filters: vec![],
        memory_cap_mb: 4096,
        idle_cap_mb: 16_384,
        memory_class: None,
        active_leases: 3,
        slots: 4,
    };
    let mut job = JobDemand::new(Arc::new(Closure::empty()), MemoryTier::T2_32G);
    let leases = [(31_000, 4096), (91_000, 4096), (110_000, 4096)];
    job.peak_ram_mb = 12_288;
    assert_eq!(
        horizon(&offer, offer.idle_cap_mb, &job, &leases, 1000),
        Some(91_000)
    );
    assert!(finishes_by(1_000, 30, 91_000));
    assert!(finishes_by(1_000, 90, 91_000));
    assert!(!finishes_by(1_001, 90, 91_000));
    assert!(!finishes_by(1_000, 180, 91_000));
    assert!(!finishes_by(u64::MAX, u32::MAX, u64::MAX));
    offer.memory_class = Some(MemoryClass::Split);
    assert_eq!(
        horizon(&offer, offer.idle_cap_mb, &job, &leases, 1000),
        Some(110_000)
    );
    job.peak_ram_mb += 4097;
    assert_eq!(
        horizon(&offer, offer.idle_cap_mb, &job, &leases, 1000),
        None
    );
}
