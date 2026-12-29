//! Placement, custody and escalation over the edge listener, with real HTTP and SQLite.

mod common;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use common::{config, identity_host, payload_for, vars};
use ed25519_dalek::SigningKey;
use pmev_cas::packfile::{
    build_pack, sign_manifest, ExpectedPack, FileInput, FileKind, ModuleInput, ModuleLayout,
    PackSpec, TrustRoot, TrustRootSpec, TrustStore, VerifiedManifest, BASE_ALIGN, BASE_NAMESPACES,
    BASE_WINDOW,
};
use pmev_cas::r2_fetcher::{FetchConfig, HttpFetcher};
use pmev_contract::cache_digest::{custody_digest, BaselineFilter};
use pmev_contract::edge_v2::*;
use pmev_contract::pm_v1::InternalJobState;
use pmev_contract::tier::MemoryTier;
use pmev_server::edge_api::{
    self, EdgeConfig, EdgeEnvironment, EdgeHooks, EdgeSetup, UploadTimeouts,
};
use pmev_server::http_util::serve;
use pmev_server::internal_api::{router as internal_router, LaneState, StoreGates};
use pmev_server::metrics::Metrics;
use pmev_server::now_ms;
use pmev_server::scheduling::Scheduler;
use pmev_store::{JobSchedule, NewJob, Store, StoreError, StoreOptions};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::{watch, Notify};

const TOOLCHAIN: &str = "leanprover/lean4:v4.36.0";
const BOUNDARY: &str = "scheduling-test-boundary";

// ---------------------------------------------------------------- the pack

/// Two modules, signed, and served over HTTP with byte ranges.
struct Pack {
    /// As configured. Its URLs lead nowhere.
    public: PackRef,
    /// The same pack on the local server.
    local: PackRef,
    trust: TrustStore,
    manifest: VerifiedManifest,
    /// Contents by BLAKE3.
    files: HashMap<String, Vec<u8>>,
}

type Objects = Arc<HashMap<String, Vec<u8>>>;

async fn object(State(objects): State<Objects>, uri: Uri, headers: HeaderMap) -> Response {
    let Some(bytes) = objects.get(uri.path()) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let range = headers.get("range").map(|value| {
        let value = value.to_str().unwrap().strip_prefix("bytes=").unwrap();
        let (from, to) = value.split_once('-').unwrap();
        (from.parse::<usize>().unwrap(), to.parse::<usize>().unwrap())
    });
    match range {
        Some((from, to)) => (
            StatusCode::PARTIAL_CONTENT,
            [(
                "content-range",
                format!("bytes {from}-{to}/{}", bytes.len()),
            )],
            bytes[from..=to].to_vec(),
        )
            .into_response(),
        None => bytes.clone().into_response(),
    }
}

async fn pack() -> Pack {
    let mut base = BASE_WINDOW.start;
    let mut contents = Vec::new();
    for seed in 0..2u32 {
        let mut data = b"olean\x02\x01".to_vec();
        data.resize(80, 0);
        data.extend_from_slice(&base.to_le_bytes());
        for n in 0u32.. {
            if data.len() >= 60_000 {
                break;
            }
            data.extend_from_slice(&Sha256::digest((seed, n).0.to_le_bytes())[..8]);
            data.extend_from_slice(format!("Lean.Expr.app {n} ").as_bytes());
        }
        base += (data.len() as u64).next_multiple_of(BASE_ALIGN);
        contents.push((format!("Mathlib.Algebra.M{seed}"), data));
    }
    let modules: Vec<ModuleInput<'_>> = contents
        .iter()
        .map(|(name, data)| ModuleInput {
            name,
            layout: ModuleLayout::Plain,
            files: vec![FileInput {
                kind: FileKind::Olean,
                data,
            }],
        })
        .collect();
    let spec = PackSpec {
        pack_id: "mathlib-base",
        toolchain: TOOLCHAIN,
        epoch: 1,
        zstd_level: 3,
    };
    let built = build_pack(&spec, &modules, None).unwrap();
    let key = SigningKey::from_bytes(&[7; 32]);
    let root = TrustRoot::new(TrustRootSpec {
        version: 1,
        base_keys: vec![key.verifying_key().to_bytes()],
        base_threshold: 1,
        extension_keys: Vec::new(),
        extension_threshold: 1,
        reserved_namespaces: BASE_NAMESPACES.map(str::to_owned).to_vec(),
    })
    .unwrap();
    let trust = TrustStore::new(root);
    let signed = sign_manifest(&built.manifest, &[key]).unwrap();
    let expected = ExpectedPack {
        pack_id: "mathlib-base",
        bao_root: built.manifest.lcas_root,
        lcas_len: built.manifest.lcas_len,
        toolchain: TOOLCHAIN,
        modules: &[],
    };
    let manifest = trust.verify_manifest(&signed, &expected).unwrap();
    let public = PackRef {
        pack_id: "mathlib-base".into(),
        bao_root: manifest.lcas_root.to_hex().to_string(),
        size: manifest.lcas_len,
        r2_url: "https://127.0.0.1:9/base.pack".into(),
        manifest_url: "https://127.0.0.1:9/base.json".into(),
        manifest_size: signed.len() as u32,
        outboard_url: "https://127.0.0.1:9/base.obao".into(),
        dictionary_url: None,
        p2p_peers: vec![],
    };
    let objects: Objects = Arc::new(HashMap::from([
        ("/base.pack".to_owned(), built.lcas),
        ("/base.obao".to_owned(), built.outboard.encode()),
    ]));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let app = axum::Router::new().fallback(object).with_state(objects);
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let local = PackRef {
        r2_url: format!("{origin}/base.pack"),
        outboard_url: format!("{origin}/base.obao"),
        ..public.clone()
    };
    let files = contents
        .into_iter()
        .map(|(_, data)| (blake3::hash(&data).to_hex().to_string(), data))
        .collect();
    Pack {
        public,
        local,
        trust,
        manifest,
        files,
    }
}

impl Pack {
    fn key(&self) -> u64 {
        module_key64(&self.public.bao_root).unwrap()
    }

    /// Give the scheduler something to ask about.
    async fn load_into(self: &Arc<Self>, scheduler: &Arc<Scheduler>) {
        let (pack, scheduler) = (self.clone(), scheduler.clone());
        let load = move || {
            let fetcher = HttpFetcher::new(FetchConfig {
                allow_loopback_http: true,
                ..FetchConfig::default()
            });
            for _ in 0..2 {
                scheduler
                    .load_reference(&fetcher, &pack.local, &pack.manifest)
                    .unwrap();
            }
        };
        tokio::task::spawn_blocking(load).await.unwrap();
    }

    /// What a node that has the file answers.
    fn answer(&self, challenge: &CustodyChallenge) -> CustodyResponse {
        let from = challenge.byte_offset as usize;
        let slice = &self.files[&challenge.file_blake3][from..];
        let slice = &slice[..slice.len().min(CUSTODY_SLICE_BYTES as usize)];
        let mut nonce = [0; 32];
        hex::decode_to_slice(&challenge.nonce, &mut nonce).unwrap();
        CustodyResponse {
            nonce: challenge.nonce.clone(),
            digest: Some(custody_digest(&nonce, slice).to_hex().to_string()),
        }
    }
}

// ----------------------------------------------------------------- the rig

struct Rig {
    dir: Arc<TempDir>,
    pack: Arc<Pack>,
    store: Store,
    scheduler: Arc<Scheduler>,
    metrics: Arc<Metrics>,
    wake: Arc<Notify>,
    address: SocketAddr,
    http: reqwest::Client,
    stop: watch::Sender<bool>,
}

async fn rig() -> Rig {
    rig_in(Arc::new(TempDir::new().unwrap()), Arc::new(pack().await)).await
}

async fn rig_in(dir: Arc<TempDir>, pack: Arc<Pack>) -> Rig {
    let environment = EdgeEnvironment {
        toolchain: TOOLCHAIN.into(),
        base_packs: vec![pack.public.clone()],
        extension_packs: vec![],
    };
    let edge = EdgeConfig {
        r2: None,
        bind: "127.0.0.1:0".parse().unwrap(),
        environments: BTreeMap::from([("env-v1".to_owned(), environment)]),
        trusted_proxies: vec!["127.0.0.1".parse().unwrap()],
        central_members: BTreeSet::new(),
        auth_ttl: Duration::from_secs(60),
        source_per_minute: 100_000,
        worker_per_minute: 100_000,
        max_connections: 64,
        upload_timeouts: UploadTimeouts {
            idle: Duration::from_secs(2),
            total: Duration::from_secs(20),
        },
        max_kproof_bytes: 64 << 20,
        upload_stall: Duration::from_secs(120),
        max_unstarted: Duration::from_secs(600),
        pack_trust: Some(pack.trust.clone()),
        trust_root_base_url: None,
        min_trust_root_version: None,
        module_indexes: Arc::default(),
    };
    // A server that was just stopped may take a moment to let go of the store.
    let end = Instant::now() + Duration::from_secs(20);
    let store = loop {
        match Store::open(&dir.path().join("store"), StoreOptions::default()) {
            Err(StoreError::AlreadyOpen) if Instant::now() < end => {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            opened => break opened.unwrap(),
        }
    };
    let host_origin = identity_host().await;
    let wake = Arc::new(Notify::new());
    let (stop, shutdown) = watch::channel(false);
    let limits = edge.connection_limits();
    let metrics = Arc::new(Metrics::default());
    let service = edge_api::build(EdgeSetup {
        config: edge,
        state_dir: dir.path(),
        lanes: &config(&vars(dir.path())).lanes,
        host_origin: &host_origin,
        store: store.clone(),
        metrics: metrics.clone(),
        wake: wake.clone(),
        hooks: EdgeHooks::default(),
        shutdown: shutdown.clone(),
    })
    .unwrap();
    for task in service.tasks {
        tokio::spawn(task);
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(serve(listener, service.router, limits, shutdown));
    Rig {
        dir,
        pack,
        store,
        scheduler: service.scheduler,
        metrics,
        wake,
        address,
        http: reqwest::Client::builder().no_proxy().build().unwrap(),
        stop,
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        let _ = self.stop.send(true);
    }
}

impl Rig {
    /// The same state directory in a new process, as far as the server can tell.
    async fn restart(self) -> Self {
        let (dir, pack) = (self.dir.clone(), self.pack.clone());
        drop(self);
        rig_in(dir, pack).await
    }

    fn enqueue(&self, id: &str, submitter: &str, schedule: JobSchedule) {
        let source = "theorem Demo.ok : True := trivial\n";
        let mut payload = payload_for(id, "lean4:l1", "env-v1", source);
        payload["submitter_member_id"] = submitter.into();
        let job = NewJob {
            lane_id: "L1".into(),
            payload: serde_json::from_value(payload).unwrap(),
            request_envelope: None,
            schedule,
        };
        self.store.enqueue(job, now_ms()).unwrap();
    }

    fn leaf(&self, id: &str) {
        self.enqueue(id, "member-submitter", JobSchedule::default());
        self.wake.notify_waiters();
    }

    /// A node with a token, and so a member, of its own.
    async fn node(&self, name: &str, tier: MemoryTier) -> Node<'_> {
        let token = format!("pmt_{name}");
        let node = Node {
            rig: self,
            worker_id: edge_worker_id(&token),
            member_id: format!("member-{}", &hex::encode(Sha256::digest(&token))[..12]),
            token,
            tier,
            toolchain: TOOLCHAIN,
            seq: AtomicU64::new(0),
        };
        assert_eq!(
            node.heartbeat(true, CacheReport::default(), None)
                .await
                .custody_challenge,
            None
        );
        node
    }
}

// ----------------------------------------------------------------- a node

struct Node<'a> {
    rig: &'a Rig,
    token: String,
    worker_id: String,
    member_id: String,
    tier: MemoryTier,
    toolchain: &'static str,
    seq: AtomicU64,
}

impl Node<'_> {
    fn ram_mb(&self) -> u32 {
        // Enough for the sandbox of the tier: half of it may go there.
        2 * self.tier.sandbox_ram_mb().max(8_192)
    }

    async fn send(&self, path: &str, content_type: &str, body: Vec<u8>) -> (u16, Vec<u8>) {
        let response = self
            .rig
            .http
            .post(format!("http://{}{path}", self.rig.address))
            .bearer_auth(&self.token)
            .header("content-type", content_type)
            .body(body)
            .send()
            .await
            .unwrap();
        let status = response.status().as_u16();
        (status, response.bytes().await.unwrap().to_vec())
    }

    async fn json<T: EdgeMessage>(&self, path: &str, message: &T) -> (u16, Vec<u8>) {
        self.send(path, "application/json", message.encode().unwrap())
            .await
    }

    async fn heartbeat(
        &self,
        profile: bool,
        cache: CacheReport,
        custody_response: Option<CustodyResponse>,
    ) -> HeartbeatResponse {
        let mut request = common::first_heartbeat(&self.worker_id);
        request.free_ram_mb = self.ram_mb();
        request.cache = cache;
        request.custody_response = custody_response;
        request.profile = request.profile.filter(|_| profile).map(|p| NodeProfile {
            memory_tier: self.tier,
            total_ram_mb: self.ram_mb(),
            sandbox_cap_ram_mb: self.tier.sandbox_ram_mb(),
            cpu_logical_cores: 16,
            ..p
        });
        let (status, body) = self.json(PATH_HEARTBEAT, &request).await;
        assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
        HeartbeatResponse::decode(&body).unwrap()
    }

    /// Claim to hold these keys.
    async fn holds(&self, keys: &[u64]) -> HeartbeatResponse {
        let generation = self.seq.fetch_add(1, Ordering::SeqCst) + 1;
        let filter = BaselineFilter::build(keys).unwrap();
        let cache = CacheReport {
            incarnation: 1,
            baseline: Some(BaselineDigest {
                generation,
                covers_seq: 0,
                filter_b64: STANDARD.encode(filter.encode()),
            }),
            ..CacheReport::default()
        };
        self.heartbeat(false, cache, None).await
    }

    /// A job, or `None` if there is none within the time.
    async fn claim(&self, wait_secs: u8) -> Option<ClaimAssignment> {
        let mut request = common::claim_request(&self.worker_id, "lean4:l1", wait_secs);
        request.memory_tier = self.tier;
        request.free_ram_mb = self.ram_mb();
        request.toolchains = [self.toolchain.to_owned()].into();
        let (status, body) = self.json(PATH_CLAIM, &request).await;
        if status == 204 {
            return None;
        }
        assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
        Some(ClaimAssignment::decode(&body).unwrap())
    }

    async fn claim_class(&self, class: MemoryClass) -> Option<pmev_store::JobLease> {
        let cap = if class == MemoryClass::Split {
            4096
        } else {
            self.tier.sandbox_ram_mb()
        };
        self.offer(class, cap).await.map(|(lease, _)| lease)
    }

    async fn offer(
        &self,
        class: MemoryClass,
        cap: u32,
    ) -> Option<(pmev_store::JobLease, ClaimAssignment)> {
        let mut request = common::claim_request(&self.worker_id, "lean4:l1", 1);
        request.memory_tier = self.tier;
        request.free_ram_mb = if self.tier == T4 {
            cap
        } else {
            (cap * 100).div_ceil(60)
        };
        request.toolchains = [self.toolchain.to_owned()].into();
        let response = self
            .rig
            .http
            .post(format!("http://{}{PATH_CLAIM}", self.rig.address))
            .bearer_auth(&self.token)
            .header(HEADER_MEMORY_CLASS, class.header())
            .header("content-type", "application/json")
            .body(request.encode().unwrap())
            .send()
            .await
            .unwrap();
        if response.status() == StatusCode::NO_CONTENT {
            return None;
        }
        assert_eq!(response.status(), StatusCode::OK);
        let assignment = ClaimAssignment::decode(&response.bytes().await.unwrap()).unwrap();
        let held = self
            .rig
            .store
            .find_lease(&assignment.lease.lease_id)
            .unwrap()
            .unwrap();
        assert_eq!(held.memory_cap_mb, assignment.execution_spec.memory_cap_mb);
        assert_eq!(held.memory_cap_mb, cap);
        Some((held.lease, assignment))
    }

    /// The real id of the job claimed.
    async fn takes(&self, wait_secs: u8) -> Option<String> {
        let assignment = self.claim(wait_secs).await?;
        let lease = self.rig.store.find_lease(&assignment.lease.lease_id);
        Some(lease.unwrap().unwrap().lease.request_id)
    }

    /// Take a job, start it and report that its memory ran out.
    async fn runs_out_of_memory(&self) -> SubmitDisposition {
        let assignment = self.claim(10).await.expect("a job");
        let lease = LeaseRef {
            lease_id: assignment.lease.lease_id.clone(),
            request_id: assignment.lease.request_id.clone(),
            epoch: assignment.lease.epoch,
            attempt: assignment.lease.attempt,
        };
        let start = StartRequest {
            protocol_version: EDGE_PROTOCOL_VERSION,
            worker_id: self.worker_id.clone(),
            lease: lease.clone(),
        };
        assert_eq!(self.json(PATH_START, &start).await.0, 200);
        let held = self.rig.store.find_lease(&lease.lease_id).unwrap().unwrap();
        let result = SubmitResultRequest {
            protocol_version: EDGE_PROTOCOL_VERSION,
            worker_id: self.worker_id.clone(),
            lease,
            elapsed_ms: 1_000,
            result: EdgeResult::OomExceededTier(OomReport {
                trigger: OomTrigger::MemoryMax,
                peak_rss_mb: held.memory_cap_mb,
                peak_zram_mb: 0,
                samples: vec![MemorySample {
                    at_ms: 1_000,
                    rss_mb: held.memory_cap_mb,
                }],
            }),
        };
        let meta = String::from_utf8(result.encode().unwrap()).unwrap();
        let body = format!(
            "--{BOUNDARY}\r\ncontent-disposition: form-data; name=\"{PART_META}\"\r\n\r\n\
             {meta}\r\n--{BOUNDARY}--\r\n"
        );
        let form = format!("multipart/form-data; boundary={BOUNDARY}");
        let (status, body) = self
            .send(PATH_SUBMIT_RESULT, &form, body.into_bytes())
            .await;
        assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
        SubmitResultResponse::decode(&body).unwrap().disposition
    }
}

// ------------------------------------------------------------------- tests

const T1: MemoryTier = MemoryTier::T1_16G;
const T2: MemoryTier = MemoryTier::T2_32G;
const T4: MemoryTier = MemoryTier::T4_128G;

#[tokio::test(flavor = "multi_thread")]
async fn jobs_go_to_the_node_that_has_the_data() {
    let rig = rig().await;
    let (empty, warm) = (rig.node("empty", T1).await, rig.node("warm", T1).await);
    warm.holds(&[rig.pack.key()]).await;
    let waiting = empty.takes(20);
    let rounds = async {
        // Well after the other node began to wait.
        tokio::time::sleep(Duration::from_millis(500)).await;
        for id in ["r1", "r2", "r3"] {
            let enqueue = async {
                tokio::time::sleep(Duration::from_millis(500)).await;
                rig.leaf(id);
            };
            let (taken, ()) = tokio::join!(warm.takes(10), enqueue);
            assert_eq!(taken.as_deref(), Some(id));
        }
        // Nobody else is waiting now, so the empty node gets work as well.
        rig.leaf("r4");
    };
    let (left, ()) = tokio::join!(waiting, rounds);
    assert_eq!(left.as_deref(), Some("r4"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_node_without_the_data_is_found_out() {
    let rig = rig().await;
    rig.pack.load_into(&rig.scheduler).await;
    let (honest, liar) = (rig.node("honest", T1).await, rig.node("liar", T1).await);
    let key = [rig.pack.key()];
    let asked = honest
        .holds(&key)
        .await
        .custody_challenge
        .expect("a challenge");
    let answer = rig.pack.answer(&asked);
    honest
        .heartbeat(false, CacheReport::default(), Some(answer.clone()))
        .await;

    // The answer of somebody else is worth nothing: the nonce is a different one.
    let asked = liar
        .holds(&key)
        .await
        .custody_challenge
        .expect("a challenge");
    liar.heartbeat(false, CacheReport::default(), Some(answer))
        .await;
    let forged = CustodyResponse {
        nonce: asked.nonce.clone(),
        digest: Some("00".repeat(32)),
    };
    liar.heartbeat(false, CacheReport::default(), Some(forged))
        .await;
    // Too late: a challenge is good for one answer.
    let answer = rig.pack.answer(&asked);
    liar.heartbeat(false, CacheReport::default(), Some(answer))
        .await;
    let record = |node: &Node<'_>| rig.store.worker(&node.worker_id).unwrap().unwrap();
    let custody = |node| (record(node).custody_passed, record(node).custody_failed);
    assert_eq!(custody(&honest), (1, 0));
    assert_eq!(custody(&liar), (0, 1));

    // Claiming it again does not help before the next challenge is passed.
    liar.holds(&key).await;
    let waiting = liar.takes(20);
    let rounds = async {
        tokio::time::sleep(Duration::from_millis(500)).await;
        let enqueue = async {
            tokio::time::sleep(Duration::from_millis(500)).await;
            rig.leaf("r1");
        };
        let (taken, ()) = tokio::join!(honest.takes(10), enqueue);
        assert_eq!(taken.as_deref(), Some("r1"));
        rig.leaf("r2");
    };
    let (left, ()) = tokio::join!(waiting, rounds);
    assert_eq!(left.as_deref(), Some("r2"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_job_out_of_memory_moves_up_and_stays_there_after_a_restart() {
    let rig = rig().await;
    rig.leaf("r1");
    let small = rig.node("small", T1).await;
    let disposition = small.runs_out_of_memory().await;
    assert_eq!(disposition, SubmitDisposition::Escalated);
    drop(small);

    let rig = rig.restart().await;
    let (small, large) = (rig.node("small", T1).await, rig.node("large", T2).await);
    assert_eq!(small.takes(2).await, None);
    assert_eq!(large.takes(10).await.as_deref(), Some("r1"));
    let job = rig.store.job("L1", "r1").unwrap().unwrap();
    // Claimed but not started: the attempt that ran out of memory was given back.
    assert_eq!((job.attempts, job.oom_escalations), (0, 1));
}

#[tokio::test(flavor = "multi_thread")]
async fn one_member_cannot_end_a_job_and_stays_excluded_after_a_restart() {
    let rig = rig().await;
    let schedule = JobSchedule {
        min_memory_tier: T4,
        ..JobSchedule::default()
    };
    rig.enqueue("r1", "member-submitter", schedule);
    let first = rig.node("first", T4).await;
    first.runs_out_of_memory().await;
    let member = first.member_id.clone();
    drop(first);

    let rig = rig.restart().await;
    let first = rig.node("first", T4).await;
    assert_eq!(first.takes(2).await, None);
    let escalation = rig.store.escalation("L1", "r1").unwrap().unwrap();
    assert_eq!(escalation.excluded_members, [member]);
    let state = || rig.store.job("L1", "r1").unwrap().unwrap().state;
    assert_eq!(state(), InternalJobState::Queued);
    let second = rig.node("second", T4).await;
    second.runs_out_of_memory().await;
    assert_ne!(state(), InternalJobState::Queued);
    assert_eq!(rig.store.job("L1", "r1").unwrap().unwrap().attempts, 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn nobody_verifies_a_job_of_their_own() {
    let rig = rig().await;
    let own = rig.node("own", T1).await;
    rig.enqueue("r1", &own.member_id.to_uppercase(), JobSchedule::default());
    assert_eq!(own.takes(2).await, None);
    let other = rig.node("other", T1).await;
    assert_eq!(other.takes(10).await.as_deref(), Some("r1"));
}

#[tokio::test(flavor = "multi_thread")]
async fn jobs_nobody_can_run_starve_no_others() {
    let rig = rig().await;
    // Older, more urgent, and more than one plan reads.
    for i in 0..1_500 {
        let schedule = JobSchedule {
            min_memory_tier: T4,
            priority: 100,
            ..JobSchedule::default()
        };
        rig.enqueue(&format!("big-{i}"), "member-submitter", schedule);
    }
    rig.leaf("small");
    let node = rig.node("node", T1).await;
    assert_eq!(node.takes(15).await.as_deref(), Some("small"));
    let large = rig.node("large", T4).await;
    assert_eq!(large.takes(10).await.as_deref(), Some("big-0"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_node_with_another_toolchain_gets_nothing() {
    let rig = rig().await;
    rig.leaf("r1");
    let old = Node {
        toolchain: "leanprover/lean4:v4.35.0",
        ..rig.node("old", T1).await
    };
    assert_eq!(old.takes(2).await, None);
    let current = rig.node("current", T1).await;
    assert_eq!(current.takes(10).await.as_deref(), Some("r1"));
}

/// Gate of milestone M5: every forged digest is caught. One hundred nodes claim to hold
/// the pack without a byte of it; half of them guess, the others stay silent.
#[tokio::test(flavor = "multi_thread")]
async fn every_forged_digest_is_caught() {
    let rig = rig().await;
    let now = Arc::new(AtomicU64::new(now_ms()));
    let clock = now.clone();
    let environment = EdgeEnvironment {
        toolchain: TOOLCHAIN.into(),
        base_packs: vec![rig.pack.public.clone()],
        extension_packs: vec![],
    };
    let scheduler = Scheduler::new(
        rig.store.clone(),
        &BTreeMap::from([("env-v1".to_owned(), environment)]),
        Arc::new(move || clock.load(Ordering::SeqCst)),
        Arc::new(|bytes| getrandom::fill(bytes).is_ok()),
    );
    let directory = rig.dir.path().join("references");
    let scheduler = Arc::new(scheduler.with_references(&directory).unwrap());
    rig.pack.load_into(&scheduler).await;
    let nodes: Vec<String> = (0..100)
        .map(|i| edge_worker_id(&format!("forger-{i}")))
        .collect();
    let filter = BaselineFilter::build(&[rig.pack.key()]).unwrap();
    let send = |worker_id: &str, claim: bool, custody_response| {
        let mut request = common::first_heartbeat(worker_id);
        request.custody_response = custody_response;
        request.cache.incarnation = 1;
        request.cache.baseline = claim.then(|| BaselineDigest {
            generation: 1,
            covers_seq: 0,
            filter_b64: STANDARD.encode(filter.encode()),
        });
        scheduler.heartbeat(false, &request).unwrap()
    };
    for (i, worker_id) in nodes.iter().enumerate() {
        common::register(&rig.store, worker_id);
        let asked = send(worker_id, true, None)
            .custody_challenge
            .expect("a challenge");
        let guess = CustodyResponse {
            nonce: asked.nonce,
            digest: Some(hex::encode(Sha256::digest(worker_id))),
        };
        send(worker_id, false, (i % 2 == 0).then_some(guess));
    }
    now.fetch_add(60_000, Ordering::SeqCst);
    send(&nodes[0], false, None);
    for worker_id in &nodes {
        let record = rig.store.worker(worker_id).unwrap().unwrap();
        assert_eq!((record.custody_passed, record.custody_failed), (0, 1));
    }
}

/// Private memory of this process, in bytes.
fn private_memory() -> u64 {
    if cfg!(windows) {
        let query = format!(
            "(Get-Process -Id {}).PrivateMemorySize64",
            std::process::id()
        );
        let output = std::process::Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &query])
            .output()
            .unwrap();
        return String::from_utf8(output.stdout)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
    }
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let line = status.lines().find(|l| l.starts_with("RssAnon:")).unwrap();
    line.split_whitespace()
        .nth(1)
        .unwrap()
        .parse::<u64>()
        .unwrap()
        * 1024
}

/// What 2,000 nodes cost in memory. Run it alone and in release mode:
/// `cargo test --release -p pmev-server --test scheduling memory_of -- --ignored --nocapture`
#[test]
#[ignore = "a measurement"]
fn memory_of_two_thousand_nodes() {
    const NODES: u64 = 2_000;
    let ids: Vec<String> = (0..NODES)
        .map(|i| edge_worker_id(&format!("node-{i}")))
        .collect();
    for keys in [0u64, 100, 8_000, 32_768] {
        let dir = TempDir::new().unwrap();
        let store = Store::open(dir.path(), StoreOptions::default()).unwrap();
        ids.iter().for_each(|id| common::register(&store, id));
        let scheduler = Scheduler::new(
            store,
            &BTreeMap::new(),
            Arc::new(now_ms),
            Arc::new(|bytes| getrandom::fill(bytes).is_ok()),
        );
        let before = private_memory();
        for (i, worker_id) in (0u64..).zip(&ids) {
            let mut request = common::first_heartbeat(worker_id);
            request.cache.incarnation = 1;
            let base = (i + 1) << 32;
            let held: Vec<u64> = (base..base + keys).collect();
            request.cache.baseline = (keys > 0).then(|| BaselineDigest {
                generation: 1,
                covers_seq: 0,
                filter_b64: STANDARD.encode(BaselineFilter::build(&held).unwrap().encode()),
            });
            // Full overlays as well: that is the worst a node can do.
            if keys == 32_768 {
                request.cache.delta_seq = 1;
                request.cache.delta_added = (base + keys..base + keys + 2_000).collect();
            }
            scheduler.heartbeat(false, &request).unwrap();
        }
        let after = private_memory();
        let used = scheduler.digest_bytes();
        println!(
            "{keys:>6} keys per node: digests {:.1} MiB, process {:.1} -> {:.1} MiB",
            used as f64 / 1_048_576.0,
            before as f64 / 1_048_576.0,
            after as f64 / 1_048_576.0,
        );
        assert!(used <= pmev_scheduler::chbl_router::DIGEST_BUDGET_BYTES);
        assert!(after.saturating_sub(before) < 250 << 20);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn backfill_drains_for_a_whole_tier_two_claim_and_exports_counters() {
    let rig = rig().await;
    let big = rig.node("big", T2).await;
    let split = MemoryClass::Split;
    let light = |timeout_secs| JobSchedule {
        timeout_secs,
        est_peak_ram_mb: 3_072,
        ..JobSchedule::default()
    };
    rig.enqueue("running", "owner", light(90));
    let running = big.claim_class(split).await.unwrap();
    rig.store
        .renew(
            &running.lease_ref(),
            &big.worker_id,
            90_000,
            running.acquired_at_ms,
        )
        .unwrap();
    rig.enqueue("long", "owner", light(180));
    rig.enqueue(
        "heavy",
        "owner",
        JobSchedule {
            min_memory_tier: T2,
            est_peak_ram_mb: 12_288,
            ..JobSchedule::default()
        },
    );
    rig.enqueue("short", "owner", light(30));
    let short = big.claim_class(split).await.unwrap();
    assert_eq!(short.request_id, "short");
    assert_eq!(big.claim_class(split).await, None);
    // An incapable node can take the long job immediately.
    let small = rig.node("small", T1).await;
    assert_eq!(small.claim_class(split).await.unwrap().request_id, "long");
    for lease in [running, short] {
        rig.store
            .give_back(&lease.lease_ref(), &big.worker_id, 60_000, now_ms())
            .unwrap();
    }
    let heavy = big.claim_class(MemoryClass::Whole).await.unwrap();
    assert_eq!(heavy.request_id, "heavy");
    let mut metrics = String::new();
    rig.metrics.render(&mut metrics);
    for (counter, count) in [
        ("backfill_dispatches", 1),
        ("backfill_reservations", 1),
        ("best_fit_hits", 2),
    ] {
        assert!(metrics.contains(&format!("# TYPE pmev_scheduler_{counter}_total counter\n")));
        assert!(metrics.contains(&format!("pmev_scheduler_{counter}_total {count}\n")));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn fair_share_prefers_a_quiet_member_and_keeps_all_legacy_slots_busy() {
    let rig = rig().await;
    let worker = rig.node("multi", T2).await;
    for i in 0..20 {
        rig.enqueue(&format!("flood-{i}"), "Flood", JobSchedule::default());
    }
    assert_eq!(worker.takes(2).await.as_deref(), Some("flood-0"));
    rig.enqueue("quiet", "other", JobSchedule::default());
    assert_eq!(worker.takes(2).await.as_deref(), Some("quiet"));
    for _ in 2..16 {
        assert!(worker.takes(2).await.unwrap().starts_with("flood-"));
    }
    assert_eq!(
        rig.store
            .active_leases(&worker.worker_id, now_ms())
            .unwrap(),
        16
    );
    assert_eq!(worker.takes(1).await, None);
}

#[tokio::test(flavor = "multi_thread")]
async fn host_backfill_uses_the_execution_budget_across_edge_renewals() {
    let rig = rig().await;
    let mut env = vars(rig.dir.path());
    env.insert("PM_VERIFY_LARGE_LEAF_TIMEOUT_SECS".into(), "300".into());
    let cfg = config(&env);
    let lane = LaneState::new(
        &cfg.lanes[0],
        rig.store.clone(),
        StoreGates::default(),
        cfg.limits.body_timeout,
        rig.metrics.clone(),
        rig.wake.clone(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let host = common::Host::new(listener.local_addr().unwrap(), common::SUBMIT);
    let server = tokio::spawn(async move {
        axum::serve(listener, internal_router(lane)).await.unwrap();
    });

    // All jobs go through /v1/enqueue-lean. Large standalone leaves get
    // 300 s, ordinary ones 180 s. A Mathlib umbrella needs a Whole offer.
    let node = rig.node("budget", T2).await;
    let large = format!(
        "theorem Demo.ok : True := trivial\n{}",
        " ".repeat(256 * 1024)
    );
    let enqueue = |id: &str, source: &str| payload_for(id, "lean4:l1", "env-v1", source);
    assert_eq!(host.enqueue(&enqueue("running", &large)).await.0, 200);
    let (_, active) = node.offer(MemoryClass::Split, 3072).await.unwrap();
    assert_eq!(active.execution_spec.timeout_secs, 300);
    let start = StartRequest {
        protocol_version: EDGE_PROTOCOL_VERSION,
        worker_id: node.worker_id.clone(),
        lease: active.lease.lease_ref(),
    };
    let (status, body) = node.json(PATH_START, &start).await;
    assert_eq!(status, 200);
    let expires = StartResponse::decode(&body).unwrap().expires_at_ms;
    let release = expires - 120_000 + 300_000;
    assert_eq!(
        rig.store.active_allocations(now_ms()).unwrap()[0].release_ms,
        release
    );
    let heavy = enqueue(
        "heavy",
        "import Mathlib\ntheorem Demo.ok : True := trivial\n",
    );
    for body in [heavy, enqueue("long", &large), common::payload("short")] {
        assert_eq!(host.enqueue(&body).await.0, 200);
    }
    let schedule = |id| rig.store.job("L1", id).unwrap().unwrap().schedule;
    assert_eq!(schedule("heavy").est_peak_ram_mb, 4096);
    assert_eq!(schedule("long").timeout_secs, 300);
    let (short, assignment) = node.offer(MemoryClass::Split, 3072).await.unwrap();
    assert_eq!(short.request_id, "short");
    assert_eq!(assignment.execution_spec.timeout_secs, 180);
    assert!(node.offer(MemoryClass::Split, 3072).await.is_none());

    let renew = RenewRequest {
        protocol_version: EDGE_PROTOCOL_VERSION,
        worker_id: node.worker_id.clone(),
        lease: start.lease,
        phase: ExecutionPhase::ElaboratingTarget,
        rss_mb: 100,
        zram_used_mb: 0,
        psi_some_avg10: 0.0,
    };
    let (status, body) = node.json(PATH_RENEW, &renew).await;
    assert_eq!(status, 200);
    assert!(RenewResponse::decode(&body).unwrap().expires_at_ms > expires);
    let allocations = rig.store.active_allocations(now_ms()).unwrap();
    assert_eq!(
        allocations.iter().map(|a| a.release_ms).max(),
        Some(release)
    );
    assert!(node.offer(MemoryClass::Split, 3072).await.is_none());
    let mut metrics = String::new();
    rig.metrics.render(&mut metrics);
    assert!(metrics.contains("pmev_scheduler_backfill_reservations_total 1\n"));
    assert!(metrics.contains("pmev_scheduler_backfill_dispatches_total 1\n"));
    server.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn missed_whole_probes_keep_split_workers_busy_until_capacity_recovers() {
    let rig = rig().await;
    let nodes = [rig.node("one", T2).await, rig.node("two", T2).await];
    let light = |timeout_secs| JobSchedule {
        est_peak_ram_mb: 3072,
        timeout_secs,
        ..JobSchedule::default()
    };
    let mut first = Vec::new();
    for (n, node) in nodes.iter().enumerate() {
        rig.enqueue(&format!("first-{n}"), "owner", light(180));
        first.push(node.offer(MemoryClass::Split, 3072).await.unwrap().0);
    }
    rig.enqueue(
        "oversized",
        "owner",
        JobSchedule {
            min_memory_tier: T2,
            est_peak_ram_mb: 15_360,
            ..JobSchedule::default()
        },
    );
    for i in 0..16 {
        rig.enqueue(&format!("leaf-{i}"), "owner", light(300));
    }
    let release = |lease: pmev_store::JobLease| {
        rig.store
            .postpone(&lease.lease_ref(), &lease.worker_id, 300_000, now_ms())
            .unwrap();
    };
    // The first miss on one machine must not suppress the other's reservation.
    for (node, lease) in nodes.iter().zip(first) {
        assert!(node.offer(MemoryClass::Split, 3072).await.is_none());
        release(lease);
        assert!(node.offer(MemoryClass::Whole, 13_260).await.is_none());
    }
    for cycle in 0..2 {
        let mut held = Vec::new();
        for node in &nodes {
            if cycle > 0 {
                assert!(node.offer(MemoryClass::Whole, 13_260).await.is_none());
            }
            for _ in 0..4 {
                let (lease, _) = node.offer(MemoryClass::Split, 3072).await.unwrap();
                assert!(lease.request_id.starts_with("leaf-"));
                held.push(lease);
            }
            assert_eq!(
                rig.store.active_leases(&node.worker_id, now_ms()).unwrap(),
                4
            );
        }
        held.into_iter().for_each(release);
    }
    let mut metrics = String::new();
    rig.metrics.render(&mut metrics);
    assert!(metrics.contains("pmev_scheduler_backfill_reservations_total 2\n"));
    let (lease, _) = nodes[0].offer(MemoryClass::Whole, 15_360).await.unwrap();
    assert_eq!(lease.request_id, "oversized");
}
