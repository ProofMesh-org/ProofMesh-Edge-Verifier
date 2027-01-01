//! With a real store and a clock the test sets.

use super::*;
use pmev_contract::edge_v2::{BaselineDigest, NatType, P2pStatus, EDGE_PROTOCOL_VERSION};
use pmev_store::{
    ClaimFilter, ClaimedJob, JobSchedule, NewJob, StoreOptions, Submission, SubmitOutcome,
    WorkerProfile,
};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::sync::atomic::AtomicU64;
use tempfile::TempDir;

const LANE: &str = "L1";
const HOUR: u64 = 3_600_000;
const T1: MemoryTier = MemoryTier::T1_16G;
const T2: MemoryTier = MemoryTier::T2_32G;
const T4: MemoryTier = MemoryTier::T4_128G;

fn pack(byte: u8, size: u64) -> PackRef {
    PackRef {
        pack_id: format!("pack-{byte}"),
        bao_root: hex::encode([byte; 32]),
        size,
        r2_url: "https://packs.example.org/a".into(),
        manifest_url: "https://packs.example.org/b".into(),
        manifest_size: 4096,
        outboard_url: "https://packs.example.org/c".into(),
        dictionary_url: None,
        p2p_peers: Vec::new(),
    }
}

/// `env-a` and `env-b` need different packs.
fn environments() -> BTreeMap<String, EdgeEnvironment> {
    [("env-a", 1), ("env-b", 2)]
        .map(|(id, byte)| {
            let environment = EdgeEnvironment {
                toolchain: format!("leanprover/lean4:v4.{byte}.0"),
                base_packs: vec![pack(byte, 3 << 30)],
                extension_packs: vec![],
            };
            (id.to_owned(), environment)
        })
        .into()
}

/// A node; its member has the same number unless set.
#[derive(Clone)]
struct Node {
    worker_id: String,
    member_id: String,
    tier: MemoryTier,
    memory_cap_mb: u32,
    environments: Vec<&'static str>,
    trusted: bool,
}

fn node(number: u32, tier: MemoryTier) -> Node {
    Node {
        worker_id: format!("draft-{number:012x}"),
        member_id: format!("member-{number}"),
        tier,
        memory_cap_mb: 8_192,
        environments: vec!["env-a", "env-b"],
        trusted: false,
    }
}

impl Node {
    fn only(mut self, environment: &'static str) -> Self {
        self.environments = vec![environment];
        self
    }

    fn filter(&self) -> ClaimFilter {
        ClaimFilter {
            lane_id: LANE.into(),
            worker_id: self.worker_id.clone(),
            capabilities: vec!["lean4:l1".into()],
            ip_prefix_16: "20.1".into(),
            environment_ids: self.environments.iter().map(|e| (*e).to_owned()).collect(),
            start_ttl_ms: 60_000,
            trusted: self.trusted,
            memory_cap_mb: self.memory_cap_mb,
            request_id: None,
        }
    }
}

struct Rig {
    dir: TempDir,
    now: Arc<AtomicU64>,
    store: Store,
    scheduler: Scheduler,
}

fn scheduler(store: &Store, now: &Arc<AtomicU64>) -> Scheduler {
    let now = now.clone();
    let counter = AtomicU64::new(1);
    Scheduler::new(
        store.clone(),
        &environments(),
        Arc::new(move || now.load(Ordering::SeqCst)),
        Arc::new(move |bytes| {
            let n = counter.fetch_add(1, Ordering::SeqCst);
            let random = Sha256::digest(n.to_le_bytes());
            bytes
                .iter_mut()
                .zip(random)
                .for_each(|(to, from)| *to = from);
            true
        }),
    )
}

impl Rig {
    fn new() -> Self {
        Self::with_options(StoreOptions::default())
    }

    fn with_options(options: StoreOptions) -> Self {
        let dir = TempDir::new().unwrap();
        let store = Store::open(&dir.path().join("store"), options).unwrap();
        let now = Arc::new(AtomicU64::new(1_800_000_000_000));
        let scheduler = scheduler(&store, &now);
        Self {
            dir,
            now,
            store,
            scheduler,
        }
    }

    /// Forget everything that is not in the store.
    fn restart(self) -> Self {
        let Self {
            dir,
            now,
            store,
            scheduler: old,
        } = self;
        drop((old, store));
        let store = Store::open(&dir.path().join("store"), StoreOptions::default()).unwrap();
        let scheduler = scheduler(&store, &now);
        Self {
            dir,
            now,
            store,
            scheduler,
        }
    }

    fn now(&self) -> u64 {
        self.now.load(Ordering::SeqCst)
    }

    fn wait(&self, ms: u64) {
        self.now.fetch_add(ms, Ordering::SeqCst);
    }

    fn join(&self, node: &Node) {
        let profile = WorkerProfile {
            worker_id: node.worker_id.clone(),
            member_id: node.member_id.clone(),
            display_name: None,
            memory_tier: node.tier,
            total_ram_mb: 16_384,
            sandbox_cap_ram_mb: 8_192,
            zram_cap_mb: 0,
            cpu_logical_cores: 4,
            nat_type: NatType::Cone,
            uplink_kbps: 20_000,
            isp_region_tag: "test".into(),
            iroh_node_id: None,
        };
        self.store.register_worker(profile, self.now()).unwrap();
    }

    /// Tell the scheduler what the node holds.
    fn holds(&self, node: &Node, keys: &[u64]) -> Advice {
        let filter = BaselineFilter::build(keys).unwrap();
        self.heartbeat(
            node,
            CacheReport {
                incarnation: 1,
                baseline: Some(BaselineDigest {
                    generation: 1,
                    covers_seq: 0,
                    filter_b64: STANDARD.encode(filter.encode()),
                }),
                ..CacheReport::default()
            },
        )
    }

    fn heartbeat(&self, node: &Node, cache: CacheReport) -> Advice {
        let request = HeartbeatRequest {
            protocol_version: EDGE_PROTOCOL_VERSION,
            worker_id: node.worker_id.clone(),
            free_ram_mb: 12_000,
            sandbox_slots_free: 1,
            p2p: P2pStatus {
                iroh_node_id: None,
                listen_port: None,
                nat_type: NatType::Cone,
                uplink_kbps: 20_000,
                upload_limit_kbps: 4_000,
            },
            cache,
            profile: None,
            custody_response: None,
            trust_root_version: None,
        };
        self.scheduler.heartbeat(node.trusted, &request).unwrap()
    }

    fn enqueue(&self, id: &str, environment: &str, submitter: &str, schedule: JobSchedule) {
        let source = "theorem Demo.ok : True := trivial\n";
        let payload = json!({
            "request": {
                "schema_version": 1,
                "request_id": id,
                "project_id": "project-1",
                "bench_id": "lean4",
                "manifest_version": "m1",
                "work_id": "work-1",
                "work_version": 1,
                "delivery_id": "delivery-1",
                "capability": "lean4:l1",
                "environment_id": environment,
                "content_sha256": hex::encode(Sha256::digest(source)),
            },
            "source": source,
            "signatures": ["theorem Demo.ok : True"],
            "allowed_imports": [],
            "submitter_member_id": submitter,
        });
        let job = NewJob {
            lane_id: LANE.into(),
            payload: serde_json::from_value(payload).unwrap(),
            request_envelope: None,
            schedule,
        };
        self.store.enqueue(job, self.now()).unwrap();
    }

    fn leaf(&self, id: &str, environment: &str) {
        self.enqueue(id, environment, "member-submitter", JobSchedule::default());
    }

    /// Plan for these nodes as if all of them were waiting. Pairs of worker and job.
    fn plan(&self, nodes: &[&Node]) -> Vec<(String, String)> {
        let demands: Vec<Demand> = nodes
            .iter()
            .map(|node| Demand {
                restricted: None,
                pilot_reviewer: None,
                worker_id: node.worker_id.clone(),
                trusted: node.trusted,
                filters: vec![node.filter()],
                memory_cap_mb: node.memory_cap_mb,
                idle_cap_mb: node.memory_cap_mb,
                memory_class: None,
                active_leases: 0,
                slots: 1,
            })
            .collect();
        let seekers: Vec<Seeker<'_>> = demands
            .iter()
            .map(|demand| Seeker {
                demand,
                active_leases: 0,
                slots: 1,
            })
            .collect();
        let picks = self.scheduler.plan(&seekers).unwrap();
        picks
            .into_iter()
            .map(|pick| (pick.worker_id, pick.request_id))
            .collect()
    }

    /// Claim exactly this job, as the listener does with a pick.
    fn claim(&self, node: &Node, id: &str) -> Option<ClaimedJob> {
        let filter = ClaimFilter {
            request_id: Some(id.into()),
            ..node.filter()
        };
        self.store.claim(filter, self.now()).unwrap()
    }

    /// Plan, claim, start and run out of memory.
    fn run_out_of_memory(&self, node: &Node, id: &str) -> SubmitOutcome {
        assert_eq!(
            self.plan(&[node]),
            [(node.worker_id.clone(), id.to_owned())]
        );
        let job = self.claim(node, id).expect("the store agrees");
        let lease = job.lease.lease_ref();
        let worker = node.worker_id.as_str();
        self.store
            .start(&lease, worker, 600_000, self.now())
            .unwrap();
        let held = self.store.find_lease(&lease.lease_id).unwrap().unwrap();
        let report = OomReport {
            trigger: OomTrigger::MemoryMax,
            peak_rss_mb: held.memory_cap_mb,
            peak_zram_mb: 0,
            samples: Vec::new(),
        };
        let report = self
            .scheduler
            .resource_report(&held, worker, node.trusted, &report)
            .unwrap();
        let submission = Submission {
            digest: hex::encode(Sha256::digest(&lease.lease_id)),
            lease,
            worker_id: worker.into(),
            report,
        };
        self.store.submit(submission, self.now()).unwrap().outcome
    }
}

// Keep the original scheduling::tests::<name> paths for test filters and CI.
include!("placement.rs");
include!("escalation.rs");
include!("custody.rs");
