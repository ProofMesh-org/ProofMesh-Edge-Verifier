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
            cache: CacheReport {
                incarnation: 1,
                delta_seq: 0,
                delta_added: Vec::new(),
                delta_evicted: Vec::new(),
                baseline: Some(BaselineDigest {
                    generation: 1,
                    covers_seq: 0,
                    filter_b64: STANDARD.encode(filter.encode()),
                }),
            },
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

#[test]
fn jobs_go_where_their_packs_are() {
    let rig = Rig::new();
    let (a, b) = (node(1, T1), node(2, T1));
    for (node, byte) in [(&a, 1), (&b, 2)] {
        rig.join(node);
        let root = [byte; 32];
        rig.holds(node, &[digest_key(&root)]);
    }
    for round in 0..10 {
        let (for_a, for_b) = (format!("a-{round}"), format!("b-{round}"));
        rig.leaf(&for_b, "env-b");
        rig.leaf(&for_a, "env-a");
        let mut picks = rig.plan(&[&a, &b]);
        picks.sort();
        assert_eq!(
            picks,
            [
                (a.worker_id.clone(), for_a.clone()),
                (b.worker_id.clone(), for_b.clone())
            ]
        );
        for (node, id) in [(&a, for_a), (&b, for_b)] {
            assert!(rig.claim(node, &id).is_some());
        }
        rig.wait(1_000);
    }
}

#[test]
fn jobs_without_a_node_for_their_toolchain_hold_up_nobody() {
    let rig = Rig::new();
    let node_a = node(1, T1).only("env-a");
    rig.join(&node_a);
    // Older, urgent, and more than one plan reads.
    for i in 0..2_000 {
        let urgent = JobSchedule {
            priority: 100,
            ..JobSchedule::default()
        };
        rig.enqueue(&format!("b-{i}"), "env-b", "member-submitter", urgent);
    }
    rig.wait(HOUR);
    for i in 0..3 {
        rig.leaf(&format!("a-{i}"), "env-a");
    }
    let mut done = Vec::new();
    for _ in 0..12 {
        for (worker, id) in rig.plan(&[&node_a]) {
            assert_eq!(worker, node_a.worker_id);
            assert!(id.starts_with("a-"), "{id} needs another toolchain");
            assert!(rig.claim(&node_a, &id).is_some());
            done.push(id);
        }
        rig.wait(1_000);
    }
    done.sort();
    assert_eq!(done, ["a-0", "a-1", "a-2"]);
    // The store would not have given them out either.
    assert!(rig.claim(&node_a, "b-0").is_none());
    // They run as soon as somebody can.
    let node_b = node(2, T1).only("env-b");
    rig.join(&node_b);
    let picks = rig.plan(&[&node_a, &node_b]);
    assert_eq!(picks, [(node_b.worker_id.clone(), "b-0".into())]);
}

#[test]
fn only_a_large_enough_machine_of_the_center_counts_as_the_center() {
    let rig = Rig::new();
    let member = node(1, T4);
    let center = Node {
        trusted: true,
        ..node(2, T2).only("env-a")
    };
    rig.join(&member);
    rig.join(&center);
    rig.plan(&[&member]);
    assert!(!rig.scheduler.center_can_run("env-a", T1));
    rig.plan(&[&center]);
    assert!(rig.scheduler.center_can_run("env-a", T2));
    assert!(!rig.scheduler.center_can_run("env-a", T4));
    assert!(!rig.scheduler.center_can_run("env-b", T1));
    // Gone for a while.
    rig.wait(HOUR);
    rig.plan(&[&member]);
    assert!(!rig.scheduler.center_can_run("env-a", T1));
}

#[test]
fn nobody_gets_a_job_of_their_own() {
    let rig = Rig::new();
    let own = node(1, T1);
    // Another machine of the same member, and even one of the center.
    let second = Node {
        member_id: "MEMBER-1".into(),
        trusted: true,
        ..node(2, T1)
    };
    let other = node(3, T1);
    for node in [&own, &second, &other] {
        rig.join(node);
    }
    rig.enqueue("r1", "env-a", "member-1", JobSchedule::default());
    for _ in 0..5 {
        assert_eq!(rig.plan(&[&own, &second]), []);
        rig.wait(HOUR);
    }
    assert_eq!(
        rig.plan(&[&own, &second, &other]),
        [(other.worker_id.clone(), "r1".into())]
    );
}

#[test]
fn waiting_an_hour_costs_nothing_and_an_escalation_moves_the_job_up() {
    let rig = Rig::new();
    let (small, same_member, large) = (
        node(1, T1),
        Node {
            member_id: "member-1".into(),
            ..node(2, T2)
        },
        node(3, T2),
    );
    for node in [&small, &same_member, &large] {
        rig.join(node);
    }
    rig.leaf("r1", "env-a");
    // Longer than the whole run budget, see decision D29.
    rig.wait(HOUR);
    assert_eq!(
        rig.run_out_of_memory(&small, "r1"),
        SubmitOutcome::Escalated { tier: T2 }
    );
    let job = rig.store.job(LANE, "r1").unwrap().unwrap();
    // The attempt is given back until the next start.
    assert_eq!((job.attempts, job.oom_escalations), (0, 1));
    // Neither the small node nor the larger one of the same member gets it back,
    // however long it waits and even after a restart.
    let rig = rig.restart();
    for _ in 0..5 {
        assert_eq!(rig.plan(&[&small, &same_member]), []);
        assert!(rig.claim(&same_member, "r1").is_none());
        rig.wait(60_000);
    }
    let picks = rig.plan(&[&small, &same_member, &large]);
    assert_eq!(picks, [(large.worker_id.clone(), "r1".into())]);
    let again = rig.claim(&large, "r1").unwrap();
    rig.store
        .start(
            &again.lease.lease_ref(),
            &large.worker_id,
            60_000,
            rig.now(),
        )
        .unwrap();
    let job = rig.store.job(LANE, "r1").unwrap().unwrap();
    assert_eq!(job.attempts, 1, "moving up is not a new attempt");
}

/// Finding L of the control plane review, decision D35.
#[test]
fn one_report_of_too_little_memory_does_not_keep_a_job_from_equal_nodes() {
    let rig = Rig::new();
    let nodes: Vec<Node> = (1..=5).map(|n| node(n, T1)).collect();
    nodes.iter().for_each(|n| rig.join(n));
    for id in ["r1", "r2"] {
        rig.leaf(id, "env-a");
        let outcome = rig.run_out_of_memory(&nodes[0], id);
        assert_eq!(outcome, SubmitOutcome::Escalated { tier: T2 });
    }
    let rig = rig.restart();
    let saved = rig.store.escalation(LANE, "r1").unwrap().unwrap();
    assert_eq!((saved.min_tier, saved.preferred_tier), (T1, T2));

    // Nobody larger is there, so the others get both jobs at once.
    assert_eq!(rig.plan(&[&nodes[0]]), []);
    let others: Vec<&Node> = nodes[1..].iter().collect();
    assert_eq!(rig.plan(&others).len(), 2);
    // A larger node comes first, although an equal one has the data.
    let large = node(9, T2);
    rig.join(&large);
    rig.holds(&nodes[1], &[digest_key(&[1; 32])]);
    let mut everyone = others.clone();
    everyone.push(&large);
    let picks = rig.plan(&everyone);
    assert_eq!(picks.len(), 2);
    assert_eq!(picks[0].0, large.worker_id);

    // The second member that runs out of memory settles it.
    rig.leaf("r3", "env-b");
    for id in ["r1", "r2"] {
        assert!(rig.claim(&large, id).is_some());
    }
    rig.run_out_of_memory(&nodes[0], "r3");
    // The larger node is online, so the job is kept for it, but not for long.
    assert_eq!(rig.plan(&[&nodes[1]]), []);
    rig.wait(HOLD_MS);
    rig.run_out_of_memory(&nodes[1], "r3");
    let saved = rig.store.escalation(LANE, "r3").unwrap().unwrap();
    assert_eq!((saved.min_tier, saved.preferred_tier), (T2, T2));
    assert_eq!(saved.escalations, 1);
    assert_eq!(rig.plan(&others), []);
}

#[test]
fn small_t1_leases_raise_the_offer_floor_across_restarts() {
    let rig = Rig::new();
    let [a, b, mut c] = [1, 2, 3].map(|n| Node {
        memory_cap_mb: 4_096,
        ..node(n, T1)
    });
    for worker in [&a, &b, &c] {
        rig.join(worker);
    }
    rig.leaf("r", "env-a");
    rig.run_out_of_memory(&a, "r");
    let rig = rig.restart();
    rig.run_out_of_memory(&b, "r");
    let rig = rig.restart();
    let state = rig.store.escalation(LANE, "r").unwrap().unwrap();
    assert_eq!((state.min_tier, state.preferred_tier), (T1, T2));
    let job = rig.store.job(LANE, "r").unwrap().unwrap();
    assert_eq!(
        (
            job.schedule.est_peak_ram_mb,
            job.attempts,
            job.oom_escalations
        ),
        (4_097, 0, 1)
    );
    // A split offer is too small both for the router and for a stale named pick.
    assert!(rig.plan(&[&c]).is_empty());
    assert!(rig.claim(&c, "r").is_none());
    // The same node can re-offer all its memory when its other slot is free.
    c.memory_cap_mb = 8_188;
    assert_eq!(rig.plan(&[&c]), [(c.worker_id.clone(), "r".into())]);
    let claimed = rig.claim(&c, "r").unwrap();
    assert_eq!((claimed.lease.epoch, claimed.lease.attempt), (3, 1));
}

/// Finding K: two machines of one member claim a job over and over and never start it.
#[test]
fn a_member_that_never_starts_does_not_hold_a_job_for_long() {
    for (attacker_has_data, honest_has_data) in [(true, true), (true, false), (false, true)] {
        let rig = Rig::new();
        let (first, honest) = (node(1, T1), node(9, T1));
        let second = Node {
            member_id: first.member_id.clone(),
            ..node(2, T1)
        };
        let nodes = [&first, &second, &honest];
        nodes.iter().for_each(|n| rig.join(n));
        let key = [digest_key(&[1; 32])];
        let begin = rig.now();
        rig.leaf("r1", "env-a");
        let mut hoarded = 0;
        loop {
            for n in nodes {
                let is_honest = n.worker_id == honest.worker_id;
                let has_data = if is_honest {
                    honest_has_data
                } else {
                    attacker_has_data
                };
                rig.holds(n, if has_data { &key } else { &[7] });
            }
            let picks = rig.plan(&nodes);
            if let Some((worker, _)) = picks.first() {
                let n = nodes.iter().find(|n| n.worker_id == *worker).unwrap();
                assert!(rig.claim(n, "r1").is_some());
                if n.worker_id == honest.worker_id {
                    break;
                }
                hoarded += 1;
            }
            assert!(rig.now() < begin + HOUR, "hoarded {hoarded} times");
            rig.wait(61_000);
            rig.store.reap_expired(rig.now(), 256).unwrap();
        }
        assert!(hoarded <= 2, "hoarded {hoarded} times");
    }
}

#[test]
fn one_member_cannot_end_a_job_on_the_largest_tier() {
    let rig = Rig::new();
    let machines: Vec<Node> = (1..=4)
        .map(|number| Node {
            member_id: "member-1".into(),
            ..node(number, T4)
        })
        .collect();
    machines.iter().for_each(|node| rig.join(node));
    let other = node(9, T4);
    rig.join(&other);
    let schedule = JobSchedule {
        min_memory_tier: T4,
        ..JobSchedule::default()
    };
    rig.enqueue("r1", "env-a", "member-submitter", schedule);
    let first = rig.run_out_of_memory(&machines[0], "r1");
    assert!(
        !matches!(first, SubmitOutcome::NeedsReceipt { .. }),
        "{first:?}"
    );
    // From now on the member is out, on every machine and after a restart.
    let rig = rig.restart();
    for _ in 0..5 {
        assert_eq!(rig.plan(&machines.iter().collect::<Vec<_>>()), []);
        for machine in &machines {
            assert!(rig.claim(machine, "r1").is_none());
        }
        rig.wait(60_000);
    }
    let escalation = rig.store.escalation(LANE, "r1").unwrap().unwrap();
    assert!(
        !escalation.trusted_only,
        "there is no machine of the center"
    );
    // A second member settles it.
    let second = rig.run_out_of_memory(&other, "r1");
    assert!(
        matches!(second, SubmitOutcome::NeedsReceipt { .. }),
        "{second:?}"
    );
}

#[test]
fn refused_picks_go_to_somebody_else_first() {
    let rig = Rig::new();
    let (a, b) = (node(1, T1), node(2, T1));
    rig.join(&a);
    rig.join(&b);
    rig.leaf("r1", "env-a");
    let (worker_id, request_id) = rig.plan(&[&a, &b]).remove(0);
    let first = if worker_id == a.worker_id { &a } else { &b };
    rig.scheduler.refused(&Pick {
        worker_id: worker_id.clone(),
        lane_id: LANE.into(),
        request_id,
        is_draft: false,
        backfill_until_ms: None,
        exact_fit: true,
    });
    assert_eq!(rig.plan(&[first]), []);
    assert_ne!(rig.plan(&[&a, &b])[0].0, worker_id);
    rig.wait(REFUSAL_MS);
    assert_eq!(rig.plan(&[first]).len(), 1);
}

#[test]
fn malformed_cache_reports_do_no_harm() {
    let rig = Rig::new();
    let a = node(1, T1);
    // Not registered yet.
    assert_eq!(rig.holds(&a, &[1]), Advice::default());
    rig.join(&a);
    assert!(!rig.holds(&a, &[1]).need_baseline);
    let b = node(2, T1);
    rig.join(&b);
    let mut state = rig.scheduler.state();
    let record = rig.store.worker(&b.worker_id).unwrap().unwrap();
    state.admit(&record, false, rig.now());
    for filter_b64 in [String::new(), "!".into(), STANDARD.encode([0xff; 64])] {
        let report = CacheReport {
            incarnation: 1,
            delta_seq: 0,
            delta_added: Vec::new(),
            delta_evicted: Vec::new(),
            baseline: Some(BaselineDigest {
                generation: 1,
                covers_seq: 0,
                filter_b64,
            }),
        };
        state.absorb(&b.worker_id, &report);
        assert!(state.router.wants_baseline(&b.worker_id));
    }
}

#[test]
fn legacy_low_peak_t4_stops_after_one_center_confirmation() {
    let rig = Rig::new();
    let mut a = node(1, T4);
    a.trusted = true;
    a.memory_cap_mb = 12_288;
    let mut b = node(2, T4);
    b.memory_cap_mb = a.memory_cap_mb;
    rig.join(&a);
    rig.join(&b);
    assert!(rig.plan(&[&a]).is_empty());
    rig.leaf("legacy", "env-a");
    let mut ids = HashSet::new();
    for (i, worker) in [&b, &a].into_iter().enumerate() {
        let claimed = rig.claim(worker, "legacy").unwrap();
        let lease = claimed.lease.lease_ref();
        assert!(ids.insert(lease.lease_id.clone()));
        assert_eq!(lease.attempt, 1);
        rig.store
            .start(&lease, &worker.worker_id, 90_000, rig.now())
            .unwrap();
        rig.wait(50_000);
        let held = rig.store.find_lease(&lease.lease_id).unwrap().unwrap();
        assert_eq!(held.memory_cap_mb, 12_288);
        let report = rig
            .scheduler
            .resource_report(
                &held,
                &worker.worker_id,
                worker.trusted,
                &OomReport {
                    trigger: OomTrigger::MemoryMax,
                    peak_rss_mb: 9791,
                    peak_zram_mb: 0,
                    samples: vec![],
                },
            )
            .unwrap();
        let reply = rig
            .store
            .submit(
                Submission {
                    digest: hex::encode(Sha256::digest(&lease.lease_id)),
                    lease,
                    worker_id: worker.worker_id.clone(),
                    report,
                },
                rig.now(),
            )
            .unwrap();
        if i == 0 {
            assert!(matches!(reply.outcome, SubmitOutcome::Escalated { .. }));
            assert!(
                !rig.store
                    .escalation(LANE, "legacy")
                    .unwrap()
                    .unwrap()
                    .trusted_only
            );
            let other = node(3, T4);
            rig.join(&other);
            assert!(rig.plan(&[&other]).is_empty());
            assert_eq!(
                rig.plan(&[&other, &a]),
                [(a.worker_id.clone(), "legacy".into())]
            );
            // An ineligible offer releases the preference immediately,
            // even if this center was eligible on the preceding poll.
            let mut small = a.clone();
            small.memory_cap_mb = 1_024;
            assert_eq!(
                rig.plan(&[&other, &small]),
                [(other.worker_id.clone(), "legacy".into())]
            );
            assert_eq!(
                rig.plan(&[&other, &a]),
                [(a.worker_id.clone(), "legacy".into())]
            );
            rig.wait(HOLD_MS);
            assert_eq!(rig.plan(&[&other]), [(other.worker_id, "legacy".into())]);
        } else {
            assert_eq!(
                reply.outcome,
                SubmitOutcome::NeedsReceipt {
                    outcome: pmev_contract::pm_v1::Outcome::InfraFault,
                    failure_class: pmev_contract::pm_v1::FailureClass::ResourceLimit,
                }
            );
        }
        rig.wait(31_000);
    }
    assert_eq!(ids.len(), 2);
    assert!(rig.claim(&a, "legacy").is_none());
    let job = rig.store.job(LANE, "legacy").unwrap().unwrap();
    assert_eq!((job.attempts, job.oom_escalations), (1, 0));
}

#[test]
fn runtime_key_tracks_toolchains_and_pack_contents_not_urls() {
    use crate::app::resource_runtime;
    let mut envs = environments();
    let base = resource_runtime(&envs);
    envs.get_mut("env-a").unwrap().base_packs[0]
        .r2_url
        .push_str("?updated");
    assert_eq!(resource_runtime(&envs), base);
    envs.get_mut("env-a").unwrap().toolchain.push_str("-new");
    let changed = resource_runtime(&envs);
    assert_ne!(changed, base);
    envs.get_mut("env-a")
        .unwrap()
        .extension_packs
        .push(pack(4, 100));
    assert_ne!(resource_runtime(&envs), changed);
}

#[test]
fn tier_fit_is_soft_and_age_beats_both_affinity_and_recent_usage() {
    let rig = Rig::new();
    let high = node(1, MemoryTier::T3_64G);
    let low = node(2, T1);
    rig.join(&high);
    rig.join(&low);
    let first = || rig.plan(&[&high]).remove(0).1;
    rig.enqueue("light", "env-a", "busy", JobSchedule::default());
    assert_eq!(first(), "light");
    rig.wait(1_000);
    rig.enqueue(
        "medium",
        "env-a",
        "other",
        JobSchedule {
            min_memory_tier: T2,
            ..JobSchedule::default()
        },
    );
    assert_eq!(first(), "medium");
    rig.enqueue(
        "heavy",
        "env-a",
        "other",
        JobSchedule {
            min_memory_tier: high.tier,
            ..JobSchedule::default()
        },
    );
    assert_eq!(first(), "heavy");
    let mut picks = rig.plan(&[&low, &high]);
    picks.sort();
    assert_eq!(
        picks,
        [
            (high.worker_id.clone(), "heavy".into()),
            (low.worker_id.clone(), "light".into())
        ]
    );

    let rig = Rig::new();
    rig.join(&high);
    rig.enqueue("old", "env-a", "busy", JobSchedule::default());
    rig.wait(300_000);
    for _ in 0..50 {
        rig.scheduler.state().policy.record(Some("BUSY"), rig.now());
    }
    rig.enqueue(
        "fresh",
        "env-a",
        "quiet",
        JobSchedule {
            min_memory_tier: high.tier,
            ..JobSchedule::default()
        },
    );
    assert_eq!(rig.plan(&[&high])[0].1, "old");
    rig.wait(600_000);
    rig.holds(&high, &[7]);
    assert_eq!(rig.plan(&[&high])[0].1, "old");
}

#[test]
fn reservations_ignore_ineligible_work_and_do_not_slide_on_renewal() {
    let rig = Rig::new();
    let worker = Node {
        memory_cap_mb: 4096,
        ..node(1, T2).only("env-a")
    };
    rig.join(&worker);
    let light = |timeout_secs| JobSchedule {
        timeout_secs,
        est_peak_ram_mb: 3072,
        ..JobSchedule::default()
    };
    rig.enqueue("running", "env-a", "other", light(90));
    let running = rig.claim(&worker, "running").unwrap().lease.lease_ref();
    rig.store
        .start(&running, &worker.worker_id, 90_000, rig.now())
        .unwrap();
    let offer = Demand {
        worker_id: worker.worker_id.clone(),
        trusted: false,
        filters: vec![worker.filter()],
        memory_cap_mb: worker.memory_cap_mb,
        idle_cap_mb: 8192,
        memory_class: Some(MemoryClass::Split),
        active_leases: 1,
        slots: 4,
    };
    let plan = || {
        rig.scheduler
            .plan(&[Seeker {
                demand: &offer,
                active_leases: 1,
                slots: 4,
            }])
            .unwrap()
    };
    let heavy = JobSchedule {
        min_memory_tier: T2,
        est_peak_ram_mb: 8192,
        ..JobSchedule::default()
    };
    rig.enqueue("own", "env-a", "MEMBER-1", heavy.clone());
    rig.enqueue("wrong-env", "env-b", "author", heavy.clone());
    rig.enqueue(
        "too-large",
        "env-a",
        "author",
        JobSchedule {
            min_memory_tier: T4,
            ..heavy.clone()
        },
    );
    rig.enqueue("long", "env-a", "author", light(180));
    assert_eq!(plan()[0].request_id, "long");
    rig.enqueue("head", "env-a", "author", heavy);
    assert!(plan().is_empty());
    rig.enqueue("short", "env-a", "author", light(30));
    let picks = plan();
    assert_eq!(picks[0].request_id, "short");
    assert_eq!(picks[0].backfill_until_ms, Some(rig.now() + 90_000));
    rig.wait(60_001);
    rig.store
        .renew(&running, &worker.worker_id, 90_000, rig.now())
        .unwrap();
    assert!(plan().is_empty());
    assert_eq!(
        rig.scheduler.metrics.scheduler_backfill_reservations.get(),
        1
    );
    assert_eq!(rig.scheduler.metrics.scheduler_backfill_dispatches.get(), 0);
}

#[test]
fn points_tracks_accepted_cache_health_before_last_seen_throttling() {
    let rig = Rig::with_options(StoreOptions {
        uptime_from_ms: Some(1_800_000_000_000),
        ..StoreOptions::default()
    });
    let warm = node(1, T1);
    let cold = node(2, T1);
    rig.join(&warm);
    rig.join(&cold);
    rig.holds(&warm, &[1, 2]);
    rig.holds(&cold, &[]);
    rig.wait(15_000);
    rig.holds(&warm, &[1, 2]);
    rig.wait(HOUR / 2);
    let window = rig.store.uptime_window(rig.now()).unwrap().unwrap();
    assert_eq!(window.workers[0].uptime_ratio, 2.0 / 120.0);
    assert!(window.workers[0].lcas_warm && window.workers[0].sandbox_ok);
    assert!(!window.workers[1].lcas_warm);
}

#[tokio::test]
async fn depleted_follower_blocks_whole_module_and_wakes_refill_without_a_penalty() {
    let mut rig = Rig::new();
    let legacy = rig.dir.path().join("legacy");
    std::fs::create_dir(&legacy).unwrap();
    std::fs::write(legacy.join("keep"), b"unchanged").unwrap();
    rig.scheduler = rig.scheduler.with_references(&legacy).unwrap();
    custody_pool::test_reference(&rig.scheduler, true);
    let worker = node(1, T1);
    rig.join(&worker);
    let advice = rig.holds(&worker, &[digest_key(&[1; 32])]);
    assert!(advice.custody_challenge.is_none());
    let refs = rig.scheduler.references.as_ref().unwrap();
    tokio::time::timeout(Duration::from_secs(1), refs.wake.notified())
        .await
        .unwrap();
    assert!(rig
        .scheduler
        .challenge(&worker.worker_id, rig.now())
        .is_none());
    assert!(
        tokio::time::timeout(Duration::from_millis(10), refs.wake.notified())
            .await
            .is_err()
    );
    assert!(rig.scheduler.state().asked.is_empty());
    assert_eq!(
        rig.store
            .worker(&worker.worker_id)
            .unwrap()
            .unwrap()
            .custody_failed,
        0
    );
    assert_eq!(std::fs::read_dir(&legacy).unwrap().count(), 1);
    assert_eq!(std::fs::read(legacy.join("keep")).unwrap(), b"unchanged");
}

#[test]
fn fixed_dispatch_trace_is_unchanged_with_active_or_exhausted_custody() {
    fn trace(exhausted: Option<bool>) -> Vec<Pick> {
        let mut rig = Rig::new();
        if let Some(empty) = exhausted {
            rig.scheduler = rig.scheduler.with_references(rig.dir.path()).unwrap();
            custody_pool::test_reference(&rig.scheduler, empty);
        }
        let nodes = [node(1, T1), node(2, T2)];
        let demands: Vec<_> = nodes
            .iter()
            .map(|n| {
                rig.join(n);
                let advice = rig.holds(n, &[digest_key(&[1; 32])]);
                assert_eq!(advice.custody_challenge.is_some(), exhausted == Some(false));
                Demand {
                    worker_id: n.worker_id.clone(),
                    trusted: false,
                    filters: vec![n.filter()],
                    memory_cap_mb: n.memory_cap_mb,
                    idle_cap_mb: n.memory_cap_mb,
                    memory_class: None,
                    active_leases: 0,
                    slots: 1,
                }
            })
            .collect();
        let seekers: Vec<_> = demands
            .iter()
            .map(|d| Seeker {
                demand: d,
                active_leases: 0,
                slots: 1,
            })
            .collect();
        let mut trace = Vec::new();
        for i in 0..3 {
            rig.enqueue(
                &format!("light-{i}"),
                "env-a",
                "busy",
                JobSchedule::default(),
            );
            rig.enqueue(
                &format!("heavy-{i}"),
                "env-b",
                "quiet",
                JobSchedule {
                    min_memory_tier: T2,
                    ..Default::default()
                },
            );
            let picks = rig.scheduler.plan(&seekers).unwrap();
            assert_eq!(picks.len(), 2);
            for pick in picks {
                let worker = nodes
                    .iter()
                    .find(|n| n.worker_id == pick.worker_id)
                    .unwrap();
                rig.claim(worker, &pick.request_id).unwrap();
                let job = rig.store.job(LANE, &pick.request_id).unwrap().unwrap();
                rig.scheduler.dispatched(&pick, &job);
                trace.push(pick);
            }
            rig.wait(1000);
        }
        trace
    }
    let baseline = trace(None);
    assert_eq!(baseline, trace(Some(false)));
    assert_eq!(baseline, trace(Some(true)));
}

fn load_signed_group(
    scheduler: &Scheduler,
    salt: u64,
    check_contention: bool,
) -> (VerifiedManifest, Vec<Vec<u8>>) {
    use ed25519_dalek::SigningKey;
    use pmev_cas::packfile::*;
    use pmev_cas::r2_fetcher::FetchConfig;
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;
    let raw: Vec<_> = (0..5u64)
        .map(|i| {
            let base = BASE_WINDOW.start + (i << 20);
            let mut bytes = b"olean\x02\x01".to_vec();
            bytes.resize(80, 0);
            bytes.extend(base.to_le_bytes());
            bytes.extend((base + 96 + 2399 * 16).to_le_bytes());
            for n in 0..2400u64 {
                bytes.extend([0, 0, 0, 0, 16, 0, 0, 9]);
                bytes.extend((n + i * 37 + salt).to_le_bytes());
            }
            bytes
        })
        .collect();
    let built = build_pack_with_compression(
        &PackSpec {
            pack_id: "group",
            toolchain: "leanprover/lean4:v4.36.0",
            epoch: 1,
            zstd_level: 4,
        },
        &[ModuleInput {
            name: "Mathlib.Sample",
            layout: ModuleLayout::WithSidecars,
            files: FileKind::ALL
                .into_iter()
                .zip(&raw)
                .map(|(kind, data)| FileInput { kind, data })
                .collect(),
        }],
        None,
        PackCompression::OleanzS11,
    )
    .unwrap();
    let key = SigningKey::from_bytes(&[1; 32]);
    let trust = TrustStore::new(
        TrustRoot::new(TrustRootSpec {
            version: 1,
            base_keys: vec![key.verifying_key().to_bytes()],
            base_threshold: 1,
            extension_keys: vec![],
            extension_threshold: 1,
            reserved_namespaces: BASE_NAMESPACES.map(str::to_owned).to_vec(),
        })
        .unwrap(),
    );
    let toc = sign_manifest(&built.manifest, &[key]).unwrap();
    let manifest = trust
        .verify_manifest(
            &toc,
            &ExpectedPack {
                pack_id: "group",
                bao_root: built.manifest.lcas_root,
                lcas_len: built.manifest.lcas_len,
                toolchain: &built.manifest.toolchain,
                modules: &[],
            },
        )
        .unwrap();
    let groups = manifest.modules[0].storage_groups();
    assert_eq!(groups.len(), 2);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let pack = PackRef {
        pack_id: "group".into(),
        bao_root: manifest.lcas_root.to_string(),
        size: manifest.lcas_len,
        manifest_size: toc.len() as u32,
        r2_url: format!("{origin}/pack"),
        outboard_url: format!("{origin}/tree"),
        ..pack(1, 0)
    };
    let expected: Vec<_> = groups
        .iter()
        .map(|g| built.outboard.align(g[0].stored_range()).unwrap())
        .collect();
    let server = std::thread::spawn(move || {
        let tree = built.outboard.encode();
        if !tree.is_empty() {
            let (mut socket, _) = listener.accept().unwrap();
            let mut input = BufReader::new(&socket);
            while input.read_line(&mut String::new()).unwrap() > 2 {}
            write!(
                socket,
                "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
                tree.len()
            )
            .unwrap();
            socket.write_all(&tree).unwrap();
        }
        for span in expected {
            let (mut socket, _) = listener.accept().unwrap();
            let mut input = BufReader::new(&socket);
            let mut request = String::new();
            while input.read_line(&mut request).unwrap() > 2 {}
            assert!(request.to_lowercase().contains(&format!(
                "bytes={}-{}",
                span.start,
                span.end - 1
            )));
            let data = &built.lcas[span.start as usize..span.end as usize];
            write!(socket,"HTTP/1.1 206 Partial Content\r\nConnection: close\r\nContent-Range: bytes {}-{}/{}\r\nContent-Length: {}\r\n\r\n",span.start,span.end-1,built.lcas.len(),data.len()).unwrap();
            socket.write_all(data).unwrap();
        }
    });
    let fetcher = HttpFetcher::new(FetchConfig {
        allow_loopback_http: true,
        max_attempts: 1,
        ..Default::default()
    });
    if check_contention {
        let readers = scheduler.references.as_ref().unwrap().pin_all();
        // No budget means no HTTP. The fixture serves just one load.
        assert_eq!(
            scheduler
                .load_reference(&fetcher, &pack, &manifest)
                .unwrap(),
            ReferenceLoad::Deferred
        );
        drop(readers);
    }
    assert_eq!(
        scheduler
            .load_reference(&fetcher, &pack, &manifest)
            .unwrap(),
        ReferenceLoad::Installed
    );
    server.join().unwrap();
    let mut stale = pack.clone();
    stale.bao_root = hex::encode([9; 32]);
    assert!(scheduler
        .load_reference(&fetcher, &stale, &manifest)
        .is_err());
    (manifest, raw)
}

#[test]
fn full_custody_pool_defers_pinned_victims_then_challenges_a_new_pack() {
    let mut rig = Rig::new();
    // Two modules, five files each, eight slices per file. All 80 buffers
    // are in use long before the global 512-module limit.
    rig.scheduler.references = Some(References::scaled(10));
    let root = |salt, check| {
        let (m, _) = load_signed_group(&rig.scheduler, salt, check);
        *m.lcas_root.as_bytes()
    };
    let first = root(0, false);
    let second = root(1, false);
    let next = root(2, true);
    let refs = rig.scheduler.references.as_ref().unwrap();
    assert_eq!(
        (refs.count(first), refs.count(second), refs.count(next)),
        (0, 1, 1)
    );
    for i in 1..=10 {
        let worker = node(i, T1);
        rig.join(&worker);
        assert!(rig
            .holds(&worker, &[digest_key(&next)])
            .custody_challenge
            .is_some());
    }
    assert_eq!(
        (
            refs.next_start(3),
            refs.next_start(3),
            refs.next_start(3),
            refs.next_start(3)
        ),
        (0, 1, 2, 0)
    );
}

#[test]
fn signed_group_custody_resamples_private_and_ir_followers_in_manifest_order() {
    use pmev_scheduler::custody::{custody_digest, SLICE_LEN};
    let mut rig = Rig::new();
    let dir = rig.dir.path().join("no-custody-files");
    rig.scheduler = rig.scheduler.with_references(&dir).unwrap();
    let (manifest, raw) = load_signed_group(&rig.scheduler, 0, false);
    let mut nonces = HashSet::new();
    for i in [2, 4] {
        assert_eq!(manifest.modules[0].files[i].stored_len, 0);
        let hash = blake3::hash(&raw[i]);
        for j in 0..10 {
            let worker = node((10 * i + j) as u32, T1);
            rig.join(&worker);
            let c = rig
                .holds(&worker, &[digest_key(hash.as_bytes())])
                .custody_challenge
                .unwrap();
            assert_eq!(c.file_blake3, hash.to_string());
            let nonce = hash_of(&c.nonce).unwrap();
            assert!(nonces.insert(nonce));
            let start = c.byte_offset as usize;
            let answer =
                custody_digest(&nonce, &raw[i][start..start + SLICE_LEN as usize]).to_string();
            assert!(matches!(
                rig.scheduler.state().custody.answer(
                    &worker.worker_id,
                    &nonce,
                    Answer::Digest(&answer),
                    rig.now()
                ),
                Verdict::Passed { .. }
            ));
        }
    }
    assert!(!dir.exists());
}
