//! Real reports, SQLite and judge, with a test double for the checker.
use crate::edge_api::canary::draft::{sample, scope};
use crate::edge_api::{sha256_hex, CanaryDesk};
use crate::metrics::Metrics;
use crate::now_ms;
use pmev_contract::{edge_v2::NatType, pm_v1::DRAFT_CAPABILITY, tier::MemoryTier};
use pmev_scheduler::stealth_canary::{CheckVerdict, EdgeTask, TrustedChecker};
use pmev_store::{ClaimFilter, NewCanary, Store, Submission, WorkerProfile, WorkerReport};
use std::sync::Arc;

mod scope_change;

struct Checker(&'static str);

impl TrustedChecker for Checker {
    fn environment_fingerprint(&self) -> String {
        self.0.into()
    }

    fn check(&mut self, _: &EdgeTask) -> CheckVerdict {
        CheckVerdict::Accepted
    }
}

fn submit_probe(store: &Store, worker: &str, env: &str) {
    let current = scope(env, "checker-v1");
    let probe = sample::make(env, &mut Checker("checker-v1"), false, &current).unwrap();
    submit_sample(store, worker, probe);
}

fn submit_sample(store: &Store, worker: &str, probe: NewCanary) {
    let profile = WorkerProfile {
        worker_id: worker.into(),
        member_id: format!("member-{worker}"),
        display_name: None,
        memory_tier: MemoryTier::T1_16G,
        total_ram_mb: 16_384,
        sandbox_cap_ram_mb: 8_192,
        zram_cap_mb: 0,
        cpu_logical_cores: 8,
        nat_type: NatType::Cone,
        uplink_kbps: 20_000,
        isp_region_tag: "test".into(),
        iroh_node_id: None,
    };
    store.register_worker(profile, now_ms()).unwrap();
    let id = probe.canary_id.clone();
    let filter = ClaimFilter {
        worker_id: worker.into(),
        lane_id: "L1".into(),
        capabilities: vec![DRAFT_CAPABILITY.into()],
        ip_prefix_16: "203.0".into(),
        start_ttl_ms: 30_000,
        trusted: false,
        memory_cap_mb: 8_192,
        request_id: Some(probe.job.payload.request.request_id.clone()),
        environment_ids: vec![probe.job.payload.request.environment_id.clone()],
    };
    let now = now_ms();
    assert!(store.insert_canary(probe, now).unwrap());
    assert!(store
        .assign_draft_probe_if_fits(&id, worker, 8_192, now, None)
        .unwrap());
    let lease = store
        .claim_and_start(filter, 60_000, now)
        .unwrap()
        .unwrap()
        .lease;
    store
        .submit(
            Submission {
                lease: lease.lease_ref(),
                worker_id: worker.into(),
                digest: sha256_hex(id.as_bytes()),
                report: WorkerReport::DraftPassed { detail: None },
            },
            now_ms(),
        )
        .unwrap();
}

#[test]
fn missing_checker_does_not_starve_report_257_and_reattach_drains_once() {
    let dir = tempfile::tempdir().unwrap();
    let open = || Store::open(dir.path(), Default::default()).unwrap();
    {
        let store = open();
        for i in 0..256 {
            submit_probe(&store, &format!("old-{i}"), "offline");
        }
        submit_probe(&store, "new", "online");
        assert_eq!(store.reported_canaries(300).unwrap().len(), 257);
    }
    // Restart with generation disabled. The checker attachment alone
    // suffices for judging already submitted work.
    let store = open();
    let metrics = Arc::new(Metrics::default());
    let desk = CanaryDesk::new(
        store.clone(),
        &[],
        Default::default(),
        metrics.clone(),
        metrics.capacity_reports(),
        Default::default(),
    );
    desk.attach("online", Box::new(Checker("checker-v1")));
    for _ in 0..3 {
        desk.judge_all();
        assert_eq!(store.draft_progress("new").unwrap().positive, 1);
        assert_eq!(store.reported_canaries(300).unwrap().len(), 256);
    }
    desk.attach("offline", Box::new(Checker("checker-v1")));
    desk.judge_all();
    desk.judge_all();
    assert!(store.reported_canaries(300).unwrap().is_empty());
    for i in 0..256 {
        let p = store.draft_progress(&format!("old-{i}")).unwrap();
        assert_eq!((p.positive, p.passed, p.ready), (1, 0, false));
    }
}
