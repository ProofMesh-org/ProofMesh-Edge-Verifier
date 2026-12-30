use pmev_contract::edge_v2::NatType;
use pmev_contract::tier::MemoryTier;
use pmev_server::now_ms;
use pmev_store::{ClaimFilter, ClaimedJob, Store, Submission, WorkerProfile, WorkerReport};
use sha2::{Digest, Sha256};

pub fn register(store: &Store, worker_id: &str) {
    let profile = WorkerProfile {
        worker_id: worker_id.into(),
        member_id: format!("member-{worker_id}"),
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
}

/// Claim and start one job, as the edge listener does for a worker.
pub fn run_job(store: &Store, lane: &str, capability: &str, worker_id: &str) -> ClaimedJob {
    let filter = ClaimFilter {
        lane_id: lane.into(),
        worker_id: worker_id.into(),
        capabilities: vec![capability.into()],
        ip_prefix_16: "203.0".into(),
        start_ttl_ms: 30_000,
        trusted: true,
        memory_cap_mb: 8_192,
        request_id: None,
        environment_ids: ["env-v1", "env-ax"].map(String::from).into(),
    };
    let job = store.claim(filter, now_ms()).unwrap().expect("a job");
    store
        .start(&job.lease.lease_ref(), worker_id, 60_000, now_ms())
        .unwrap();
    job
}

pub fn submit(store: &Store, job: &ClaimedJob, report: WorkerReport) {
    let submission = Submission {
        lease: job.lease.lease_ref(),
        worker_id: job.lease.worker_id.clone(),
        digest: hex::encode(Sha256::digest(format!("{report:?}"))),
        report,
    };
    store.submit(submission, now_ms()).unwrap();
}
