use super::{candidate, wait};
use crate::internal_api::{stats::admission_offer, CapacityReports, LaneState, StatusWaiters};
use pmev_contract::{
    edge_v2::{CapacityReport, TrustState},
    lane::LeanLane,
    pm_v1::DRAFT_CAPABILITY,
    tier::{MemoryTier, HOME_SMALL_LEAF_ESTIMATE_MB as REQUIRED_MB},
};
use pmev_store::{DraftProgress, FormalPermit, HostCapacityWorker, Store};
use tokio::time::{timeout, Duration, Instant};

const NOW: u64 = 100_000;
const DUE: u64 = NOW - 435;

fn worker() -> HostCapacityWorker {
    HostCapacityWorker {
        worker_id: "worker".into(),
        member_id: "member".into(),
        trust_state: TrustState::Probation,
        custody_failed: 0,
        spot_audit_failed: 0,
        pending_draft_probe: false,
        check_formal_limits: false,
        draft_progress: DraftProgress {
            scope: "l1-v1".into(),
            positive: 4,
            passed: 4,
            retest_due_ms: DUE,
            ..Default::default()
        },
        cpu_logical_cores: 4,
        memory_tier: MemoryTier::T1_16G,
        total_ram_mb: 16_384,
        sandbox_cap_ram_mb: 8_192,
        active_lease_count: 0,
        active_jobs: 0,
        ready: false,
        owned: true,
    }
}

fn heartbeat(at: u64, reason: &str, free_mb: Option<u32>) -> CapacityReports {
    let reports = CapacityReports::default();
    reports.set_draft_scope("l1-v1".into());
    let report = CapacityReport {
        configured_slots: 1,
        effective_slots: 1,
        active_slots: u16::from(reason == "slots_busy"),
        available_slots: u16::from(reason == "ok"),
        capabilities: [DRAFT_CAPABILITY.into(), "lean4:l1".into()].into(),
        toolchains: ["leanprover/lean4:v4.36.0".into()].into(),
        private_packs: false,
        capacity_reason: reason.into(),
    };
    reports
        .after_trust_check("worker", None)
        .unwrap()
        .report_for_worker(
            "worker",
            report,
            vec![LeanLane::L1Draft.name().into()],
            false,
            false,
            true,
            true,
            free_mb,
            at,
        );
    reports
}

#[test]
fn recent_due_time_is_enough_before_the_first_probe_and_between_probes() {
    let mut w = worker();
    let reports = heartbeat(NOW, "ok", Some(8192));
    assert!(reports.polled_permit("worker", NOW, REQUIRED_MB).is_none());
    assert!(admission_offer(&reports, &w, NOW, REQUIRED_MB, true).is_none());
    assert!(candidate(&reports, &w, NOW, REQUIRED_MB));
    w.draft_progress.retest_negative_pending = true;
    assert!(candidate(&reports, &w, NOW, REQUIRED_MB));
    w.draft_progress.retest_due_ms = NOW - 6_001;
    assert!(!candidate(&reports, &w, NOW, REQUIRED_MB));
    w.draft_progress.retest_negative_pending = false;
    w.draft_progress.ready = true;
    w.draft_progress.jobs_remaining = 1;
    for (due, expected) in [
        (NOW + 1, false),
        (NOW, true),
        (NOW - 6_000, true),
        (NOW - 6_001, false),
    ] {
        w.draft_progress.retest_due_ms = due;
        assert_eq!(
            candidate(&reports, &w, NOW, REQUIRED_MB),
            expected,
            "due={due}"
        );
    }
    w.draft_progress.retest_due_ms = 0;
    assert!(!candidate(
        &heartbeat(435, "ok", Some(8192)),
        &w,
        435,
        REQUIRED_MB
    ));
}

#[test]
fn current_exam_trust_and_scope_are_required_even_if_previously_ready() {
    let reports = heartbeat(NOW, "ok", Some(8192));
    let invalid: &[fn(&mut HostCapacityWorker)] = &[
        |w| w.trust_state = TrustState::Quarantined,
        |w| w.trust_state = TrustState::Active,
        |w| w.draft_progress.positive = 3,
        |w| w.draft_progress.passed = 3,
        |w| w.draft_progress.blocked = true,
        |w| w.draft_progress.cooldown_until_ms = NOW + 1,
        |w| w.custody_failed = 1,
        |w| w.spot_audit_failed = 1,
        |w| w.sandbox_cap_ram_mb = REQUIRED_MB - 1,
    ];
    let mut base = worker();
    base.draft_progress.ready = true;
    base.draft_progress.cooldown_until_ms = NOW;
    assert!(candidate(&reports, &base, NOW, REQUIRED_MB));
    for change in invalid {
        let mut w = base.clone();
        change(&mut w);
        assert!(!candidate(&reports, &w, NOW, REQUIRED_MB), "{w:?}");
    }
    reports.set_draft_scope("l1-v2".into());
    assert!(!candidate(&reports, &base, NOW, REQUIRED_MB));
    reports.clear_draft_scope();
    assert!(!candidate(&reports, &base, NOW, REQUIRED_MB));
}

#[test]
fn heartbeat_and_memory_must_still_cover_this_request() {
    let w = worker();
    let expired_at = NOW - CapacityReports::LEASE_MS;
    // The worker reserves 15% before applying the home memory ceiling.
    for (at, reason, free, expected) in [
        (NOW, "ok", None, false),
        (NOW, "ok", Some(4016), false),
        (NOW, "ok", Some(4017), true),
        (NOW, "host_busy", Some(8192), false),
        (expired_at, "ok", Some(8192), false),
        (expired_at + 1, "ok", Some(8192), true),
    ] {
        let reports = heartbeat(at, reason, free);
        assert_eq!(
            candidate(&reports, &w, NOW, REQUIRED_MB),
            expected,
            "{at} {reason} {free:?}"
        );
    }
    let reports = heartbeat(NOW, "ok", Some(4017));
    assert!(!candidate(&reports, &w, NOW, REQUIRED_MB + 1));
    reports.set_audit_unavailable(true);
    assert!(!candidate(&reports, &w, NOW, REQUIRED_MB));
    reports.set_audit_unavailable(false);
    reports.set_center_draining("worker", true);
    assert!(!candidate(&reports, &w, NOW, REQUIRED_MB));
}

#[test]
fn only_the_retest_or_a_lagging_last_draft_can_explain_a_busy_slot() {
    let mut w = worker();
    let busy = |at| heartbeat(at, "slots_busy", Some(8192));
    assert!(candidate(&busy(DUE), &w, NOW, REQUIRED_MB));
    assert!(!candidate(&busy(DUE + 1), &w, NOW, REQUIRED_MB));
    w.draft_progress.jobs_remaining = 1;
    assert!(!candidate(&busy(DUE), &w, NOW, REQUIRED_MB));
    let reports = busy(NOW);
    w.active_lease_count = 1;
    assert!(!candidate(&reports, &w, NOW, REQUIRED_MB));
    w.pending_draft_probe = true;
    assert!(candidate(&reports, &w, NOW, REQUIRED_MB));
    w.active_lease_count = 0; // submitted, verdict pending
    assert!(candidate(&reports, &w, NOW, REQUIRED_MB));
    w.active_lease_count = 1;
    w.active_jobs = 1;
    assert!(!candidate(&reports, &w, NOW, REQUIRED_MB));
    w.pending_draft_probe = false;
    assert!(!candidate(
        &heartbeat(NOW, "ok", Some(8192)),
        &w,
        NOW,
        REQUIRED_MB
    ));
}

#[tokio::test]
async fn no_offer_waits_until_the_deadline_but_shutdown_takes_priority() {
    let dir = tempfile::tempdir().unwrap();
    let config = crate::config::ServerConfig::load(&|name| {
        Ok(match name {
            "PM_VERIFY_STATE" => Some(dir.path().to_str().unwrap().into()),
            "PM_VERIFY_ENVIRONMENT" => Some("env-v1".into()),
            "PM_VERIFY_SUBMIT_TOKEN" => Some("test-submit-token-0123456789abcdef".into()),
            "PM_VERIFY_RECEIPT_KEY" => Some("test-receipt-key-0123456789abcdef".into()),
            _ => None,
        })
    })
    .unwrap();
    let (stop, shutdown) = tokio::sync::watch::channel(false);
    let lane = LaneState::for_pool(
        &config.lanes[0],
        &config.lanes,
        Store::open(dir.path(), Default::default()).unwrap(),
        Default::default(),
        config.limits.body_timeout,
        Default::default(),
        Default::default(),
        None,
        StatusWaiters::new(),
        shutdown,
    );
    let permit = FormalPermit {
        permit_id: "test".into(),
        generation: 1,
        member_id: "member".into(),
        worker_id: "worker".into(),
        scope: "test".into(),
        environment_id: "env-v1".into(),
        expires_at_ms: crate::now_ms() + 60_000,
    };
    let until = Instant::now() + Duration::from_millis(25);
    assert!(timeout(
        Duration::from_secs(2),
        wait(&lane, &permit, REQUIRED_MB, until)
    )
    .await
    .unwrap());
    assert!(Instant::now() >= until);
    stop.send(true).unwrap();
    assert!(!wait(&lane, &permit, REQUIRED_MB, until).await);
    stop.send(false).unwrap();
    drop(stop);
    let later = Instant::now() + Duration::from_secs(6);
    assert!(!timeout(
        Duration::from_secs(2),
        wait(&lane, &permit, REQUIRED_MB, later)
    )
    .await
    .unwrap());
}
