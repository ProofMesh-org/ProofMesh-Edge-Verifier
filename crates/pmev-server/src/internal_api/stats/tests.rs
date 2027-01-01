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

impl LaneState {
    // Exercise both admission and reporting on the same SQLite worker snapshot.
    pub(crate) fn assert_member_pool(
        &self,
        permit: &pmev_store::FormalPermit,
        review: &dyn crate::edge_api::FinalReview,
        eligible: bool,
    ) {
        let now = now_ms();
        let reports = self.metrics.capacity_reports();
        let id = permit.worker_id.as_str();
        let limit = HOME_SMALL_LEAF_ESTIMATE_MB;
        assert_eq!(reports.permit(id, now, limit).as_ref(), Some(permit));
        let stored = self.store.formal_permit(id, now).unwrap();
        assert_eq!(stored.as_ref(), Some(permit));
        assert_eq!(self.store.formal_eligible(permit, now).unwrap(), eligible);
        let online = now.saturating_sub(ONLINE_WINDOW_MS);
        let stats = self
            .store
            .host_stats(&self.id, &self.idle_lane, now, 0, online, 10)
            .unwrap();
        let worker = stats
            .capacity_workers
            .iter()
            .find(|w| w.worker_id == id)
            .unwrap();
        assert_eq!(worker.draft_progress.blocked, !eligible);
        assert_eq!(stats.eligible_formal.get(id), eligible.then_some(permit));
        for public in [false, true] {
            let slot = admission_offer(&reports, worker, now, limit, public);
            assert_eq!(slot.map(|s| s.free), eligible.then_some(2));
        }
        let pool = pool::Totals::for_pool(
            "test",
            Some(&self.environment),
            Some("review"),
            || review.formal_ready(&self.environment) && review.decisions_healthy(),
            &reports,
            now,
        );
        let answer = stats_answer(self, stats, now, vec![], Some(pool)).unwrap();
        let members = u64::from(eligible);
        assert_eq!(answer.draft_workers, members);
        assert_eq!(answer.available_l1_draft_slots, Some(2 * members));
        let pool = serde_json::to_value(answer.pool_v2.unwrap()).unwrap();
        assert_eq!(pool["review_ready"], true);
        assert_eq!(pool["shared_free"], 2 * members);
        assert_eq!(pool["l1"]["members"], members);
        assert_eq!(pool["l1"]["free"], 2 * members);
        assert_eq!(pool["formal_compute"]["members"], members);
        assert_eq!(pool["formal_compute"]["free"], members);
    }
}

#[test]
fn formal_offer_needs_a_live_poll_and_fresh_heartbeat_with_enough_memory() {
    let (mut worker, mut cap) = newcomer();
    worker.active_lease_count = 0;
    worker.draft_progress.retest_due_ms = 90_000;
    cap.report.capabilities.insert("lean4:l1".into());
    let reports = crate::internal_api::CapacityReports::default();
    reports.set_draft_scope("l1-v1".into());
    let heartbeat = |now| {
        reports
            .after_trust_check("worker", None)
            .unwrap()
            .report_for_worker(
                "worker",
                cap.report.clone(),
                cap.effective_kinds.clone(),
                false,
                false,
                true,
                true,
                Some(16_384),
                now,
            );
    };
    let publish = |now| {
        reports.formal_offer_at(
            "worker",
            Some((
                pmev_store::FormalPermit {
                    permit_id: "test".into(),
                    generation: 1,
                    member_id: "member".into(),
                    worker_id: "worker".into(),
                    scope: "test".into(),
                    environment_id: "env".into(),
                    expires_at_ms: 80_000,
                },
                2_048,
            )),
            now,
        );
    };
    heartbeat(1_000);
    assert!(admission_offer(&reports, &worker, 1_001, 2_048, true).is_none());
    assert!(admission_offer(&reports, &worker, 1_001, 2_048, false).is_some());
    publish(1_001);
    assert!(admission_offer(&reports, &worker, 1_002, 2_048, true).is_some());
    reports.set_audit_unavailable(true);
    assert!(admission_offer(&reports, &worker, 1_002, 2_048, true).is_none());
    assert!(admission_offer(&reports, &worker, 1_002, 2_048, false).is_some());
    reports.set_audit_unavailable(false);
    assert!(admission_offer(&reports, &worker, 1_002, 2_049, true).is_none());
    assert!(admission_offer(&reports, &worker, 31_000, 2_048, true).is_none());
    heartbeat(31_001);
    assert!(admission_offer(&reports, &worker, 31_001, 2_048, true).is_none());
    publish(31_001);
    heartbeat(46_001);
    let offer = admission_offer(&reports, &worker, 61_000, 2_048, true).unwrap();
    assert_eq!(offer.expires_ms, 61_001);
    assert!(admission_offer(&reports, &worker, 61_001, 2_048, true).is_none());
    assert!(admission_offer(&reports, &worker, 61_001, 2_048, false).is_some());
    publish(61_002);
    assert!(admission_offer(&reports, &worker, 61_002, 2_048, true).is_some());
    reports.set_center_draining("worker", true);
    assert!(admission_offer(&reports, &worker, 61_003, 2_048, false).is_none());
    reports.lift_center_draining("worker");
    assert!(admission_offer(&reports, &worker, 61_003, 2_048, true).is_none());
}

#[test]
fn reviewer_must_be_the_configured_online_central_machine() {
    let reports = crate::internal_api::CapacityReports::default();
    let (_, mut cap) = newcomer();
    cap.report.capabilities.insert("lean4:l1".into());
    let publish = |trusted, central, confirmed| {
        let mut current = reports.after_trust_check("review", None).unwrap();
        current.report_for_worker(
            "review",
            cap.report.clone(),
            vec!["L1".into()],
            trusted,
            central,
            false,
            false,
            Some(16_384),
            1_000,
        );
        if confirmed {
            current.reviewer_offer("review", "Carol".into(), 4096);
        }
    };
    for (trusted, central, confirmed) in [
        (true, false, true),
        (false, true, true),
        (true, true, false),
    ] {
        publish(trusted, central, confirmed);
        assert!(!reports.reviewer_ready("review", 1_001, 2048));
    }
    publish(true, true, true);
    assert!(!reports.reviewer_ready("another", 1_001, 2048));
    assert!(reports.reviewer_ready("review", 1_001, 4096));
    assert!(reports
        .reviewer_until("review", 1_001, 4096, Some("CAROL"))
        .is_none());
    assert!(reports
        .reviewer_until("review", 1_001, 4096, Some("Alice"))
        .is_some());
    assert!(!reports.reviewer_ready("review", 1_001, 4097));
    assert!(!reports.reviewer_ready("review", 31_000, 2048));
    reports.set_center_draining("review", true);
    assert!(!reports.reviewer_ready("review", 1_002, 2048));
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
