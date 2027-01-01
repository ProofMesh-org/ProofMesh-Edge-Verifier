use super::*;
use pmev_contract::edge_v2::CapacityReport;
use pmev_contract::pm_v1::DRAFT_CAPABILITY;
use pmev_contract::tier::MemoryTier;
use pmev_store::DraftProgress;

fn newcomer() -> (HostCapacityWorker, ReportedCapacity) {
    let worker = HostCapacityWorker {
        worker_id: "worker".into(),
        member_id: "member".into(),
        trust_state: TrustState::Probation,
        custody_failed: 0,
        spot_audit_failed: 0,
        pending_draft_probe: false,
        check_formal_limits: false,
        draft_progress: DraftProgress {
            scope: "l1-v1".into(),
            ready: true,
            positive: 4,
            passed: 4,
            retest_due_ms: 2_000,
            jobs_remaining: 1,
            ..Default::default()
        },
        cpu_logical_cores: 4,
        memory_tier: MemoryTier::T1_16G,
        total_ram_mb: 16_384,
        sandbox_cap_ram_mb: 8_192,
        active_lease_count: 2,
        active_jobs: 2,
        ready: false,
        owned: true,
    };
    let cap = ReportedCapacity {
        report: CapacityReport {
            configured_slots: 4,
            effective_slots: 4,
            active_slots: 1,
            available_slots: 3,
            capabilities: [DRAFT_CAPABILITY.into()].into(),
            toolchains: ["leanprover/lean4:v4.36.0".into()].into(),
            private_packs: false,
            capacity_reason: "ok".into(),
        },
        effective_kinds: vec![LeanLane::L1Draft.name().into()],
        trusted: false,
        central: false,
        l1_draft: true,
        probation_member: true,
        free_ram_mb: Some(8_192),
        expires_at_ms: 31_000,
        expired: false,
        center_draining: false,
    };
    (worker, cap)
}

#[test]
fn draft_offer_requires_current_evidence_and_matching_l1_environment() {
    let (mut worker, mut cap) = newcomer();
    let slots = |worker: &HostCapacityWorker, cap: &ReportedCapacity, scope: Option<&str>, now| {
        Offer::new(worker, Some(cap), scope, now, true, false).free
    };
    let current = Some("l1-v1");
    // One of the two leases was already counted in the heartbeat.
    assert_eq!(slots(&worker, &cap, current, 1_000), 2);
    assert_eq!(slots(&worker, &cap, current, 2_000), 0);
    worker.draft_progress.jobs_remaining = 0;
    assert_eq!(slots(&worker, &cap, current, 1_000), 0);
    worker.draft_progress.jobs_remaining = 1;
    assert_eq!(slots(&worker, &cap, None, 1_000), 0);
    assert_eq!(slots(&worker, &cap, Some("l1-v2"), 1_000), 0);
    cap.l1_draft = false; // GLUE matches, L1 does not.
    let glue = Offer::new(&worker, Some(&cap), current, 1_000, true, false);
    assert_eq!(glue.reason, Some("environment_mismatch"));
    assert!(!glue.draft && !glue.l1_draft());
    assert_eq!(glue.free, 0);
    cap.l1_draft = true;
    cap.free_ram_mb = None;
    assert_eq!(slots(&worker, &cap, current, 1_000), 0);
    cap.free_ram_mb = Some(4_016); // floor(60% of floor(85%)) = 2047 MiB
    assert_eq!(slots(&worker, &cap, current, 1_000), 0);
    cap.free_ram_mb = Some(4_017);
    assert_eq!(slots(&worker, &cap, current, 1_000), 2);
    worker.custody_failed = 100;
    assert_eq!(slots(&worker, &cap, current, 1_000), 0);
    worker.custody_failed = 0;
    worker.draft_progress.retest_negative_pending = true;
    assert_eq!(slots(&worker, &cap, current, 1_000), 0);
    worker.draft_progress.retest_negative_pending = false;
    worker.draft_progress.cooldown_until_ms = 1_001;
    assert_eq!(slots(&worker, &cap, current, 1_000), 0);
    assert_eq!(slots(&worker, &cap, current, 1_001), 2);
}

#[test]
fn draft_block_survives_rollout_change_without_revoking_independent_formal_work() {
    let (mut worker, mut cap) = newcomer();
    cap.trusted = true;
    cap.effective_kinds.push("L1".into());
    cap.report.capabilities.insert("lean4:l1".into());
    let current = Some("l1-v1");
    let both = Offer::new(&worker, Some(&cap), current, 1_000, true, false);
    assert!(both.trusted && both.draft && both.probation && !both.formal);
    assert_eq!(both.free, 2);
    cap.free_ram_mb = Some(3_700);
    let small = Offer::new(&worker, Some(&cap), current, 1_000, true, false);
    assert_eq!(small.reason, Some("insufficient_memory"));
    assert!(!small.probation && !small.draft);
    assert_eq!(small.free, 0);
    cap.free_ram_mb = Some(8_192);
    cap.probation_member = false;
    worker.trust_state = TrustState::Active;
    worker.ready = true;
    worker.draft_progress.blocked = true;
    let blocked = Offer::new(&worker, Some(&cap), None, 1_000, true, false);
    assert!(blocked.formal && !blocked.draft && blocked.draft_blocked);
    assert_eq!(blocked.free, 2);
    worker.draft_progress.blocked = false;
    worker.pending_draft_probe = true;
    let pending = Offer::new(&worker, Some(&cap), None, 1_000, true, false);
    assert!(pending.formal && !pending.draft);
    worker.trust_state = TrustState::Quarantined;
    worker.ready = false;
    let quarantined = Offer::new(&worker, Some(&cap), None, 1_000, true, false);
    assert_eq!(quarantined.reason, Some("quarantined"));
    assert!(!quarantined.formal && !quarantined.probation && !quarantined.draft);
    assert_eq!(quarantined.free, 0);
}

#[test]
fn dag_module_does_not_restore_an_unusable_l1_offer() {
    let (mut worker, mut cap) = newcomer();
    cap.trusted = true;
    cap.effective_kinds
        .extend([LeanLane::L1, LeanLane::DagModule].map(|kind| kind.name().to_owned()));
    cap.report
        .capabilities
        .extend(["lean4:l1", "lean4:dag-module"].map(str::to_owned));
    cap.free_ram_mb = Some(3_700);
    for state in [TrustState::Probation, TrustState::Active] {
        worker.trust_state = state;
        worker.ready = state == TrustState::Active;
        let offer = Offer::new(&worker, Some(&cap), Some("l1-v1"), 1_000, true, false);
        assert_eq!(offer.draft_memory_ceiling_mb, Some(1_887));
        assert_eq!(offer.reason, Some("insufficient_memory"));
        assert!(!offer.formal && !offer.probation && !offer.draft);
        assert_eq!((offer.max, offer.free), (0, 0));
    }
    cap.free_ram_mb = Some(8_192);
    let restored = Offer::new(&worker, Some(&cap), Some("l1-v1"), 1_000, true, false);
    assert!(restored.formal && restored.draft);
    assert_eq!(restored.free, 2);
}

#[test]
fn a_busy_single_slot_draft_worker_keeps_its_qualification() {
    let (mut worker, mut cap) = newcomer();
    worker.active_lease_count = 1;
    worker.active_jobs = 1;
    worker.owned = true;
    cap.report.effective_slots = 1;
    cap.report.available_slots = 0;
    cap.report.capacity_reason = "slots_busy".into();
    cap.free_ram_mb = Some(2_048);
    let busy = Offer::new(&worker, Some(&cap), Some("l1-v1"), 1_000, true, false);
    assert_eq!(busy.reason, Some("slots_busy"));
    assert!(busy.draft && busy.l1_draft());
    assert_eq!((busy.max, busy.free), (1, 0));
    worker.active_lease_count = 0;
    worker.active_jobs = 0;
    cap.report.capacity_reason = "ok".into();
    cap.report.active_slots = 0;
    cap.report.available_slots = 1;
    cap.free_ram_mb = Some(8_192);
    let idle = Offer::new(&worker, Some(&cap), Some("l1-v1"), 1_001, true, false);
    assert!(idle.draft && idle.l1_draft());
    assert_eq!((idle.max, idle.free), (1, 1));
}

mod member_block {
    use super::*;

    #[test]
    fn central_member_loses_only_the_draft_offer_without_a_checker() {
        let (mut worker, mut cap) = newcomer();
        cap.central = true;
        cap.trusted = true;
        cap.probation_member = false;
        worker.trust_state = TrustState::Active;
        worker.ready = true;
        worker.draft_progress.blocked = true;
        let draft = Offer::new(&worker, Some(&cap), None, 1_000, true, false);
        assert_eq!(draft.reason, Some("draft_blocked"));
        assert!(draft.draft_blocked && !draft.draft && !draft.l1_draft());
        assert_eq!((draft.max, draft.free), (0, 0));

        cap.effective_kinds.push(LeanLane::L1.name().into());
        cap.report.capabilities.insert("lean4:l1".into());
        let mixed = Offer::new(&worker, Some(&cap), None, 1_000, true, false);
        assert!(mixed.formal && !mixed.draft && !mixed.l1_draft());
        assert_eq!(mixed.free, 2);
    }
}
