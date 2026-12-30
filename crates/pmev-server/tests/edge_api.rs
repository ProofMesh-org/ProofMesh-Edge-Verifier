//! The edge listener over real HTTP, against a stand-in for the Host.

#[path = "edge_api/canary_inventory.rs"]
mod canary_inventory;
mod common;
#[path = "edge_api/extensions.rs"]
mod extensions;
#[path = "edge_api/r2.rs"]
mod r2;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::get;
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use common::{config, mac_is_valid, payload_for, read_all, vars, RECEIPT};
use pmev_arbiter::receipt_signer::ReceiptSigner;
use pmev_contract::edge_v2::*;
use pmev_contract::kproof_meta::KPROOF_MAGIC;
use pmev_contract::pm_v1::{
    FailureClass, InternalJobState, JobState, LeanPayload, Outcome, Receipt, DRAFT_CAPABILITY,
};
use pmev_contract::tier::MemoryTier;
use pmev_scheduler::stealth_canary::{CheckVerdict, EdgeTask, TrustedChecker};
use pmev_server::app::lane_signer;
use pmev_server::edge_api::{
    self, CanaryDesk, EdgeConfig, EdgeEnvironment, EdgeHooks, EdgeSetup, FinalReview, PackIndex,
    UploadTimeouts, Vault,
};
use pmev_server::http_util::{serve, stopped};
use pmev_server::internal_api::CapacityReports;
use pmev_server::metrics::Metrics;
use pmev_server::now_ms;
use pmev_server::scheduling::fault_rate_exceeded;
use pmev_store::{
    JobSchedule, LeaseState, NewJob, ResourceDecision, Store, StoreOptions, Verdict, WorkerReport,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tempfile::TempDir;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Notify};
use tokio::task::JoinSet;

const ENVIRONMENT: &str = "env-v1";
const TOOLCHAIN: &str = "leanprover/lean4:v4.36.0";
const GOOD: &str = "theorem Demo.ok : True := trivial\n";
const BOUNDARY: &str = "edge-test-boundary";

fn sha(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

// ---------------------------------------------------------------- the Host

#[derive(Default)]
struct Members {
    /// Token to member and role.
    known: Mutex<HashMap<String, (String, String)>>,
    calls: AtomicUsize,
    down: Mutex<bool>,
}

async fn health(
    State(members): State<Arc<Members>>,
    headers: HeaderMap,
) -> Result<Json<Value>, StatusCode> {
    members.calls.fetch_add(1, Ordering::SeqCst);
    if *members.down.lock().unwrap() {
        return Err(StatusCode::BAD_GATEWAY);
    }
    let token = headers["authorization"].to_str().unwrap();
    let token = token.strip_prefix("Bearer ").unwrap();
    match members.known.lock().unwrap().get(token) {
        Some((member, role)) => Ok(Json(json!({
            "ok": true, "member_id": member, "role": role,
        }))),
        None => Err(StatusCode::UNAUTHORIZED),
    }
}

// ----------------------------------------------------------------- the rig

struct Rig {
    dir: Arc<TempDir>,
    store: Store,
    metrics: Arc<Metrics>,
    vault: Vault,
    canaries: Arc<CanaryDesk>,
    packs: Option<Arc<PackIndex>>,
    wake: Arc<Notify>,
    members: Arc<Members>,
    capacity_reports: CapacityReports,
    address: SocketAddr,
    http: reqwest::Client,
    stop: watch::Sender<bool>,
    tasks: JoinSet<()>,
}

impl Drop for Rig {
    fn drop(&mut self) {
        let _ = self.stop.send(true);
    }
}

async fn rig() -> Rig {
    rig_with(EdgeHooks::default(), |_| {}).await
}

async fn rig_with(hooks: EdgeHooks, change: impl FnOnce(&mut EdgeConfig)) -> Rig {
    rig_in(Arc::new(TempDir::new().unwrap()), hooks, change).await
}

/// On a state directory that may have been used before.
async fn rig_in(dir: Arc<TempDir>, hooks: EdgeHooks, change: impl FnOnce(&mut EdgeConfig)) -> Rig {
    let mut tasks = JoinSet::new();
    let (stop, shutdown) = watch::channel(false);
    let members = Arc::new(Members::default());
    let host = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let host_origin = format!("http://{}", host.local_addr().unwrap());
    let app = Router::new()
        .route("/api/health", get(health))
        .with_state(members.clone());
    let mut host_shutdown = shutdown.clone();
    tasks.spawn(async move {
        axum::serve(host, app)
            .with_graceful_shutdown(async move { stopped(&mut host_shutdown).await })
            .await
            .unwrap()
    });

    let pack = PackRef {
        pack_id: "mathlib-base".into(),
        bao_root: "ab".repeat(32),
        size: 1 << 20,
        r2_url: "https://packs.example.org/base.pack".into(),
        manifest_url: "https://packs.example.org/base.json".into(),
        manifest_size: 4096,
        outboard_url: "https://packs.example.org/base.obao".into(),
        dictionary_url: None,
        p2p_peers: vec![],
    };
    let environment = EdgeEnvironment {
        toolchain: TOOLCHAIN.into(),
        base_packs: vec![pack],
        extension_packs: vec![],
    };
    let mut edge = EdgeConfig {
        r2: None,
        bind: "127.0.0.1:0".parse().unwrap(),
        environments: BTreeMap::from([(ENVIRONMENT.to_owned(), environment)]),
        trusted_proxies: vec!["127.0.0.1".parse().unwrap()],
        auth_ttl: Duration::from_secs(60),
        source_per_minute: 100_000,
        worker_per_minute: 100_000,
        max_connections: 64,
        central_members: BTreeSet::new(),
        upload_timeouts: UploadTimeouts {
            idle: Duration::from_secs(2),
            total: Duration::from_secs(20),
        },
        max_kproof_bytes: 64 << 20,
        upload_stall: Duration::from_secs(120),
        max_unstarted: Duration::from_secs(600),
        pack_trust: None,
        trust_root_base_url: None,
        min_trust_root_version: None,
        module_indexes: Arc::default(),
    };
    change(&mut edge);
    let lanes = config(&vars(dir.path())).lanes;
    // Members that faulted on a job get it back soon.
    let options = StoreOptions {
        retry_backoff_ms: 500,
        max_transient_failures: 2,
        ..StoreOptions::default()
    };
    let store = Store::open(&dir.path().join("store"), options).unwrap();
    let wake = Arc::new(Notify::new());
    let limits = edge.connection_limits();
    let metrics = Arc::new(Metrics::default());
    let capacity_reports = metrics.capacity_reports();
    let service = edge_api::build(EdgeSetup {
        config: edge,
        state_dir: dir.path(),
        lanes: &lanes,
        host_origin: &host_origin,
        store: store.clone(),
        metrics: metrics.clone(),
        wake: wake.clone(),
        hooks,
        shutdown: shutdown.clone(),
    })
    .unwrap();
    // The order of `app::start`.
    service.recover.await;
    for task in service.tasks {
        tasks.spawn(task);
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tasks.spawn(serve(listener, service.router, limits, shutdown));
    Rig {
        dir,
        store,
        metrics,
        vault: service.vault,
        canaries: service.canaries,
        packs: service.packs,
        wake,
        members,
        capacity_reports,
        address,
        http: reqwest::Client::builder().no_proxy().build().unwrap(),
        stop,
        tasks,
    }
}

fn lean_payload(id: &str, capability: &str, source: &str) -> LeanPayload {
    serde_json::from_value(payload_for(id, capability, ENVIRONMENT, source)).unwrap()
}

impl Rig {
    /// Like Server::wait, drain the listener and background tasks before reopening
    /// the state directory. A leftover Store clone must fail the very first open.
    async fn shutdown(mut self) {
        self.stop.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(20), async {
            while let Some(task) = self.tasks.join_next().await {
                task.unwrap();
            }
        })
        .await
        .expect("edge listener or background task did not stop");
    }

    fn enqueue(&self, id: &str) {
        self.enqueue_as(lean_payload(id, "lean4:l1", GOOD), JobSchedule::default());
    }

    fn enqueue_as(&self, payload: LeanPayload, schedule: JobSchedule) {
        let job = NewJob {
            lane_id: "L1".into(),
            payload,
            request_envelope: None,
            schedule,
        };
        self.store.enqueue(job, now_ms()).unwrap();
        self.wake.notify_waiters();
    }

    fn state(&self, id: &str) -> InternalJobState {
        self.store.job("L1", id).unwrap().unwrap().state
    }

    async fn until(&self, id: &str, state: InternalJobState) {
        self.eventually(&format!("{id} in {state:?}"), |rig| rig.state(id) == state)
            .await;
    }

    /// A member with its own token and network, not yet known to the listener.
    fn stranger(&self, number: u8, role: &str) -> Node<'_> {
        let token = format!("pmt_secret{number:02}x7Qw9");
        let member = format!("member-{number}");
        let entry = (member, role.to_owned());
        self.members
            .known
            .lock()
            .unwrap()
            .insert(token.clone(), entry);
        Node {
            rig: self,
            worker_id: edge_worker_id(&token),
            address: format!("20.{number}.0.1"),
            token,
        }
    }

    async fn node(&self, number: u8) -> Node<'_> {
        let node = self.stranger(number, "trusted_verifier");
        assert_eq!(node.heartbeat(true).await.0, 200);
        node
    }

    /// The job behind a handle, and whether it is a canary.
    fn behind(&self, lease: &LeaseRef) -> (String, bool) {
        let found = self.store.find_lease(&lease.lease_id).unwrap().unwrap();
        (found.lease.request_id, found.canary)
    }

    async fn eventually(&self, what: &str, condition: impl Fn(&Self) -> bool) {
        let end = Instant::now() + Duration::from_secs(10);
        while !condition(self) {
            assert!(Instant::now() < end, "never happened: {what}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    fn rendered(&self) -> String {
        let mut out = String::new();
        self.metrics.render(&mut out);
        out
    }

    fn staged(&self) -> usize {
        let dir: PathBuf = self.dir.path().join("edge").join("incoming");
        std::fs::read_dir(dir).unwrap().count()
    }
}

// ----------------------------------------------------------------- a node

struct Node<'a> {
    rig: &'a Rig,
    token: String,
    worker_id: String,
    address: String,
}

type Answer = (u16, Vec<u8>);

fn code(answer: &Answer) -> (u16, String) {
    let body: Value = serde_json::from_slice(&answer.1).unwrap_or_default();
    let error = body["error"].as_str().unwrap_or_default();
    (answer.0, error.to_owned())
}

fn refused(answer: &Answer, status: u16, error: &str) {
    assert_eq!(code(answer), (status, error.to_owned()));
}

impl Node<'_> {
    fn post(&self, path: &str) -> reqwest::RequestBuilder {
        self.rig
            .http
            .post(format!("http://{}{path}", self.rig.address))
            .bearer_auth(&self.token)
            .header("x-forwarded-for", &self.address)
    }

    async fn send(&self, path: &str, content_type: &str, body: Vec<u8>) -> Answer {
        let response = self
            .post(path)
            .header("content-type", content_type)
            .body(body)
            .send()
            .await
            .unwrap();
        let status = response.status().as_u16();
        (status, response.bytes().await.unwrap().to_vec())
    }

    async fn json<T: EdgeMessage>(&self, path: &str, message: &T) -> Answer {
        self.send(path, "application/json", message.encode().unwrap())
            .await
    }

    async fn heartbeat(&self, profile: bool) -> Answer {
        self.json(PATH_HEARTBEAT, &heartbeat(&self.worker_id, profile))
            .await
    }

    async fn heartbeat_report(
        &self,
        profile: bool,
        report: Option<&CapacityReport>,
    ) -> (Answer, Option<String>) {
        let mut request = self
            .post(PATH_HEARTBEAT)
            .header("content-type", "application/json");
        if let Some(report) = report {
            request = request.header(
                HEADER_CAPACITY_REPORT,
                serde_json::to_string(report).unwrap(),
            );
        }
        let response = request
            .body(heartbeat(&self.worker_id, profile).encode().unwrap())
            .send()
            .await
            .unwrap();
        let accepted = response
            .headers()
            .get(HEADER_ACCEPT_CAPACITY_REPORT)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        let status = response.status().as_u16();
        ((status, response.bytes().await.unwrap().to_vec()), accepted)
    }

    async fn claim_for(&self, wait_secs: u8, capability: &str) -> Answer {
        let request = claim_request(&self.worker_id, wait_secs, capability);
        self.json(PATH_CLAIM, &request).await
    }

    async fn claim(&self) -> ClaimAssignment {
        let answer = self.claim_for(10, "lean4:l1").await;
        assert_eq!(answer.0, 200, "{:?}", code(&answer));
        ClaimAssignment::decode(&answer.1).unwrap()
    }

    async fn start(&self, lease: &LeaseRef) -> Answer {
        let request = StartRequest {
            protocol_version: EDGE_PROTOCOL_VERSION,
            worker_id: self.worker_id.clone(),
            lease: lease.clone(),
        };
        self.json(PATH_START, &request).await
    }

    async fn begin(&self) -> LeaseRef {
        let lease = lease_of(&self.claim().await);
        assert_eq!(self.start(&lease).await.0, 200);
        lease
    }

    async fn renew(&self, lease: &LeaseRef) -> Answer {
        self.json(PATH_RENEW, &renew_request(&self.worker_id, lease))
            .await
    }

    async fn decline(&self, lease: &LeaseRef) -> Answer {
        self.json(PATH_DECLINE, &decline_request(&self.worker_id, lease))
            .await
    }

    async fn submit(
        &self,
        lease: &LeaseRef,
        result: EdgeResult,
        files: &[(&str, &[u8])],
    ) -> Answer {
        let body = form(&submission(&self.worker_id, lease, result), files);
        self.send(PATH_SUBMIT_RESULT, &form_type(), body).await
    }

    /// Announce a large certificate and bring one chunk of it, or only ask what is missing.
    async fn chunk(
        &self,
        lease: &LeaseRef,
        kproof: &KproofReport,
        chunk: Option<(u32, &[u8])>,
    ) -> Answer {
        let request = KproofChunkRequest {
            protocol_version: EDGE_PROTOCOL_VERSION,
            worker_id: self.worker_id.clone(),
            lease: lease.clone(),
            kproof: kproof.clone(),
            chunk: chunk.map(|(index, bytes)| ChunkRef {
                index,
                sha256: sha(bytes),
            }),
        };
        let files: Vec<_> = chunk
            .iter()
            .map(|(_, bytes)| (PART_CHUNK, *bytes))
            .collect();
        let body = form(&request, &files);
        self.send(PATH_KPROOF_CHUNK, &form_type(), body).await
    }
}

fn lease_of(assignment: &ClaimAssignment) -> LeaseRef {
    LeaseRef {
        lease_id: assignment.lease.lease_id.clone(),
        request_id: assignment.lease.request_id.clone(),
        epoch: assignment.lease.epoch,
        attempt: assignment.lease.attempt,
    }
}

fn heartbeat(worker_id: &str, profile: bool) -> HeartbeatRequest {
    HeartbeatRequest {
        protocol_version: EDGE_PROTOCOL_VERSION,
        worker_id: worker_id.into(),
        free_ram_mb: 12_000,
        sandbox_slots_free: 1,
        p2p: P2pStatus {
            iroh_node_id: None,
            listen_port: None,
            nat_type: NatType::Cone,
            uplink_kbps: 20_000,
            upload_limit_kbps: 4_000,
        },
        cache: CacheReport::default(),
        profile: profile.then(|| NodeProfile {
            display_name: None,
            client_version: "0.1.0".into(),
            memory_tier: MemoryTier::T1_16G,
            total_ram_mb: 16_384,
            sandbox_cap_ram_mb: 8_192,
            zram_cap_mb: 0,
            cpu_logical_cores: 2,
            isp_region_tag: "test".into(),
        }),
        custody_response: None,
        trust_root_version: None,
    }
}

fn claim_request(worker_id: &str, wait_secs: u8, capability: &str) -> ClaimRequest {
    ClaimRequest {
        protocol_version: EDGE_PROTOCOL_VERSION,
        worker_id: worker_id.into(),
        wait_secs,
        memory_tier: MemoryTier::T1_16G,
        free_ram_mb: 12_000,
        capabilities: [capability.to_owned()].into(),
        toolchains: [TOOLCHAIN.to_owned()].into(),
    }
}

fn renew_request(worker_id: &str, lease: &LeaseRef) -> RenewRequest {
    RenewRequest {
        protocol_version: EDGE_PROTOCOL_VERSION,
        worker_id: worker_id.into(),
        lease: lease.clone(),
        phase: ExecutionPhase::FetchingDeps,
        rss_mb: 100,
        zram_used_mb: 0,
        psi_some_avg10: 0.0,
    }
}

fn decline_request(worker_id: &str, lease: &LeaseRef) -> DeclineRequest {
    DeclineRequest {
        protocol_version: EDGE_PROTOCOL_VERSION,
        worker_id: worker_id.into(),
        lease: lease.clone(),
        reason: DeclineReason::ShuttingDown,
    }
}

fn submission(worker_id: &str, lease: &LeaseRef, result: EdgeResult) -> SubmitResultRequest {
    SubmitResultRequest {
        protocol_version: EDGE_PROTOCOL_VERSION,
        worker_id: worker_id.into(),
        lease: lease.clone(),
        elapsed_ms: 1234,
        result,
    }
}

fn form_type() -> String {
    format!("multipart/form-data; boundary={BOUNDARY}")
}

fn form<T: EdgeMessage>(request: &T, files: &[(&str, &[u8])]) -> Vec<u8> {
    // Without the checks of `encode`, which a hostile node would not make.
    let meta = serde_json::to_vec(request).unwrap();
    let mut out = Vec::new();
    for (name, bytes) in std::iter::once((PART_META, &meta[..])).chain(files.iter().copied()) {
        out.extend_from_slice(
            format!("--{BOUNDARY}\r\ncontent-disposition: form-data; name=\"{name}\"\r\n\r\n")
                .as_bytes(),
        );
        out.extend_from_slice(bytes);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(format!("--{BOUNDARY}--\r\n").as_bytes());
    out
}

fn failed(text: &str) -> EdgeResult {
    EdgeResult::Failed(FailedReport {
        diagnostics: text.into(),
    })
}

/// A well-formed header and filler. The listener does not check proofs.
fn kproof(size: usize) -> Vec<u8> {
    let mut bytes = KPROOF_MAGIC.to_vec();
    bytes.extend_from_slice(&[1, 1, 1]);
    bytes.resize(size, 7);
    bytes
}

fn uploaded(plain: &[u8], sent: &[u8], encoding: BlobEncoding) -> EdgeResult {
    EdgeResult::KproofUploaded(KproofReport {
        kproof_sha256: sha(plain),
        kproof_size_bytes: plain.len() as u64,
        encoding,
        encoded_size_bytes: sent.len() as u64,
    })
}

// ------------------------------------------------------------------- tests

#[tokio::test]
async fn negotiated_capacity_limits_claims_and_legacy_heartbeat_clears_it() {
    let rig = rig().await;
    let node = rig.node(1).await;
    assert!(rig
        .capacity_reports
        .get(&node.worker_id, now_ms())
        .is_none());

    let report = CapacityReport {
        configured_slots: 2,
        effective_slots: 1,
        active_slots: 0,
        available_slots: 1,
        capabilities: ["lean4:l1".to_owned()].into(),
        toolchains: [TOOLCHAIN.to_owned()].into(),
        private_packs: false,
        capacity_reason: "ok".into(),
    };
    let (answer, accepted) = node.heartbeat_report(false, Some(&report)).await;
    assert_eq!(answer.0, 200, "{:?}", code(&answer));
    assert_eq!(accepted.as_deref(), Some(ACCEPT_CAPACITY_REPORT_VALUE));
    let stored = rig.capacity_reports.get(&node.worker_id, now_ms()).unwrap();
    assert_eq!(stored.report, report);
    assert_eq!(stored.effective_kinds, ["L1"]);

    rig.enqueue("capacity-one");
    rig.enqueue("capacity-two");
    assert!(node.claim().await.execution_spec.memory_cap_mb > 0);
    assert_eq!(node.claim_for(1, "lean4:l1").await.0, 204);

    // A heartbeat without the extension is a downgrade signal. The center
    // clears the negotiated ceiling and uses its normal profile CPU limit.
    let (answer, accepted) = node.heartbeat_report(false, None).await;
    assert_eq!(answer.0, 200, "{:?}", code(&answer));
    assert_eq!(accepted.as_deref(), Some(ACCEPT_CAPACITY_REPORT_VALUE));
    assert!(rig
        .capacity_reports
        .get(&node.worker_id, now_ms())
        .is_none());
    assert_eq!(node.claim_for(1, "lean4:l1").await.0, 200);
    rig.shutdown().await;
}

#[tokio::test]
async fn quarantined_worker_keeps_center_drain_through_a_stale_ok_heartbeat() {
    let rig = rig().await;
    let node = rig.node(1).await;
    let report = CapacityReport {
        configured_slots: 2,
        effective_slots: 2,
        active_slots: 0,
        available_slots: 2,
        capabilities: ["lean4:l1".to_owned()].into(),
        toolchains: [TOOLCHAIN.to_owned()].into(),
        private_packs: false,
        capacity_reason: "ok".into(),
    };
    let (answer, _) = node.heartbeat_report(false, Some(&report)).await;
    assert_eq!(answer.0, 200);
    rig.store
        .quarantine_worker(
            pmev_store::QuarantineOrder {
                worker_id: node.worker_id.clone(),
                reason: "adversarial test".into(),
                canary_kind: None,
                sample_request_id: None,
            },
            now_ms(),
        )
        .unwrap();

    // This is an old worker heartbeat carrying an apparently healthy report.
    // The center's quarantine transition must win over it.
    let (answer, _) = node.heartbeat_report(false, Some(&report)).await;
    assert_eq!(answer.0, 200);
    assert!(HeartbeatResponse::decode(&answer.1).unwrap().drain);
    let stored = rig.capacity_reports.get(&node.worker_id, now_ms()).unwrap();
    assert!(stored.center_draining);
    rig.enqueue("quarantined-capacity-job");
    assert_eq!(node.claim_for(1, "lean4:l1").await.0, 403);

    // Only the database is changed by the operator. The next heartbeat
    // must lift the drain and publish its new offer without a manual reset.
    assert!(rig.store.release_quarantine(&node.worker_id).unwrap());
    let recovered = CapacityReport {
        available_slots: 1,
        ..report
    };
    let (answer, _) = node.heartbeat_report(false, Some(&recovered)).await;
    assert_eq!(answer.0, 200);
    assert!(!HeartbeatResponse::decode(&answer.1).unwrap().drain);
    let stored = rig.capacity_reports.get(&node.worker_id, now_ms()).unwrap();
    assert!(!stored.center_draining);
    assert_eq!(stored.report, recovered);
    assert_eq!(node.claim_for(1, "lean4:l1").await.0, 200);
    rig.shutdown().await;
}

#[tokio::test]
async fn a_reported_pass_waits_for_the_central_review() {
    let rig = rig().await;
    let node = rig.node(1).await;
    rig.enqueue("r1");
    let assignment = node.claim().await;
    let spec = &assignment.execution_spec;
    assert_eq!(spec.environment_id, ENVIRONMENT);
    assert_eq!(spec.toolchain, "leanprover/lean4:v4.36.0");
    assert_eq!(spec.delivery_mode, DeliveryMode::KproofUploadUnder16Mb);
    assert!(!spec.allow_sorry);
    // Never more than the node offered, half of its memory or 60 % of what is free.
    assert!(spec.memory_cap_mb <= 7_200, "{}", spec.memory_cap_mb);
    assert_eq!(
        assignment.dependency_plan.base_packs[0].pack_id,
        "mathlib-base"
    );
    assert!(assignment
        .target_payload
        .frozen_type_check_snippet
        .is_some());

    let lease = lease_of(&assignment);
    assert_eq!(node.renew(&lease).await.0, 200);
    assert_eq!(node.start(&lease).await.0, 200);
    let plain = kproof(300_000);
    let packed = zstd::bulk::compress(&plain, 3).unwrap();
    let result = uploaded(&plain, &packed, BlobEncoding::Zstd);
    let files = [(PART_KPROOF, &packed[..])];
    let first = node.submit(&lease, result.clone(), &files).await;
    assert_eq!(first.0, 200, "{:?}", code(&first));
    let answer = SubmitResultResponse::decode(&first.1).unwrap();
    assert_eq!(answer.disposition, SubmitDisposition::VerifyingCentral);
    assert_eq!(rig.state("r1"), InternalJobState::VerifyingCentral);

    // The certificate is stored unpacked, under the hash the job refers to.
    let mut kept = Vec::new();
    std::io::Read::read_to_end(&mut rig.vault.read(&sha(&plain)).unwrap(), &mut kept).unwrap();
    assert!(kept == plain);
    assert_eq!(rig.staged(), 0);

    // The answer was lost: the same content gets the same bytes, other content nothing.
    assert_eq!(node.submit(&lease, result, &files).await, first);
    refused(
        &node.submit(&lease, failed("changed my mind"), &[]).await,
        409,
        "stale_lease",
    );

    // Nobody reviews, so nothing ever says passed.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let view = rig.store.job_status("L1", "r1").unwrap().unwrap().view;
    assert_ne!(view.state, JobState::Completed);
    assert!(view.signed.is_none());
}

#[tokio::test]
async fn a_failure_counts_after_a_second_member_confirms_it() {
    let rig = rig().await;
    let (one, two) = (rig.node(1).await, rig.node(2).await);
    rig.enqueue("r1");
    let lease = one.begin().await;
    let first = one
        .submit(&lease, failed("error: type mismatch"), &[])
        .await;
    assert_eq!(first.0, 200);
    let disposition = SubmitResultResponse::decode(&first.1).unwrap().disposition;
    assert_eq!(disposition, SubmitDisposition::Accepted);
    let view = rig.store.job_status("L1", "r1").unwrap().unwrap().view;
    assert!(view.signed.is_none());
    // The same member cannot confirm itself.
    assert_eq!(one.claim_for(1, "lean4:l1").await.0, 204);

    let lease = two.begin().await;
    let second = two
        .submit(&lease, failed("error: type mismatch"), &[])
        .await;
    assert_eq!(second.0, 200, "{:?}", code(&second));
    rig.until("r1", InternalJobState::Completed).await;
    let view = rig.store.job_status("L1", "r1").unwrap().unwrap().view;
    let signed = serde_json::to_value(view.signed.unwrap()).unwrap();
    assert!(mac_is_valid(RECEIPT, &signed));
    let receipt: Value = serde_json::from_str(signed["payload"].as_str().unwrap()).unwrap();
    assert_eq!(receipt["outcome"], "failed");
    assert_eq!(receipt["trusted"], true);
    assert_eq!(receipt["failure_class"], "proof_rejected");
    assert_eq!(receipt["attempt"], json!(view.attempts));
    // A late repetition still gets its answer.
    assert_eq!(
        two.submit(&lease, failed("error: type mismatch"), &[])
            .await,
        second
    );
}

/// Decision D41: members who agree with each other cannot fail a good proof.
#[tokio::test]
async fn a_failure_is_decided_by_the_center_when_there_is_one() {
    let central = |c: &mut EdgeConfig| c.central_members = ["member-3".to_owned()].into();
    let rig = rig_with(EdgeHooks::default(), central).await;
    let (one, two, center) = (rig.node(1).await, rig.node(2).await, rig.node(3).await);
    // It asked for work, so it is known to be there.
    assert_eq!(center.claim_for(1, "lean4:l1").await.0, 204);
    rig.enqueue("r1");
    for node in [&one, &two] {
        let lease = node.begin().await;
        let answer = node.submit(&lease, failed("error: no"), &[]).await;
        assert_eq!(answer.0, 200, "{:?}", code(&answer));
    }
    assert_eq!(rig.state("r1"), InternalJobState::Queued);
    // Nobody else may have it now.
    let other = rig.node(4).await;
    assert_eq!(other.claim_for(1, "lean4:l1").await.0, 204);
    let lease = center.begin().await;
    assert_eq!(rig.behind(&lease).0, "r1");
    let answer = center.submit(&lease, failed("error: no"), &[]).await;
    assert_eq!(answer.0, 200, "{:?}", code(&answer));
    rig.until("r1", InternalJobState::Completed).await;
    let view = rig.store.job_status("L1", "r1").unwrap().unwrap().view;
    let receipt: Value = serde_json::from_str(&view.signed.unwrap().payload).unwrap();
    assert_eq!(receipt["outcome"], "failed");
}

#[tokio::test]
async fn identity_is_checked_before_the_body_is_read() {
    let rig = rig().await;
    let head = |auth: &str| {
        format!(
            "POST {PATH_SUBMIT_RESULT} HTTP/1.1\r\nhost: x\r\nconnection: close\r\n{auth}content-type: {}\r\ncontent-length: 1000000\r\n\r\n",
            form_type()
        )
    };
    // The announced body never comes. Waiting for it would exceed the limit below.
    for auth in [
        "",
        "authorization: Bearer pmt_unknown\r\n",
        "authorization: Bearer something-else\r\n",
    ] {
        let mut stream = TcpStream::connect(rig.address).await.unwrap();
        stream.write_all(head(auth).as_bytes()).await.unwrap();
        let answer = tokio::time::timeout(Duration::from_secs(1), read_all(&mut stream))
            .await
            .expect("the server waits for the body");
        assert!(answer.starts_with("HTTP/1.1 401"), "{answer}");
        assert!(answer.contains(r#"{"error":"unauthorized"}"#), "{answer}");
    }
    // Members without a verifier role are refused like unknown ones.
    let member = rig.stranger(1, "member");
    refused(&member.heartbeat(true).await, 401, "unauthorized");
    // An unreachable Host is no reason to call a token wrong.
    *rig.members.down.lock().unwrap() = true;
    let node = rig.stranger(2, "trusted_verifier");
    refused(&node.heartbeat(true).await, 503, "server_busy");
}

#[tokio::test]
async fn a_forged_worker_id_is_refused_everywhere() {
    let rig = rig().await;
    let (owner, forger) = (rig.node(1).await, rig.node(2).await);
    rig.enqueue("r1");
    let lease = owner.begin().await;
    let victim = &owner.worker_id;
    let start = StartRequest {
        protocol_version: EDGE_PROTOCOL_VERSION,
        worker_id: victim.clone(),
        lease: lease.clone(),
    };
    let body = form(&submission(victim, &lease, failed("forged")), &[]);
    for answer in [
        forger.json(PATH_HEARTBEAT, &heartbeat(victim, true)).await,
        forger
            .json(PATH_CLAIM, &claim_request(victim, 1, "lean4:l1"))
            .await,
        forger.json(PATH_START, &start).await,
        forger
            .json(PATH_RENEW, &renew_request(victim, &lease))
            .await,
        forger
            .json(PATH_DECLINE, &decline_request(victim, &lease))
            .await,
        forger.send(PATH_SUBMIT_RESULT, &form_type(), body).await,
    ] {
        refused(&answer, 401, "unauthorized");
    }
    // The owner is not affected.
    assert_eq!(owner.renew(&lease).await.0, 200);
}

#[tokio::test]
async fn a_lease_works_only_for_its_holder_and_only_while_it_lives() {
    let rig = rig().await;
    let (owner, other) = (rig.node(1).await, rig.node(2).await);
    rig.enqueue("r1");
    let lease = lease_of(&owner.claim().await);
    let plain = kproof(100);
    let files = [(PART_KPROOF, &plain[..])];
    let pass = uploaded(&plain, &plain, BlobEncoding::Identity);
    for answer in [
        other.start(&lease).await,
        other.renew(&lease).await,
        other.decline(&lease).await,
        other.submit(&lease, pass.clone(), &files).await,
    ] {
        refused(&answer, 409, "stale_lease");
    }
    // A certificate of a refused submission is not kept.
    assert!(rig.vault.read(&sha(&plain)).is_err());
    assert_eq!(rig.staged(), 0);

    for wrong in [
        LeaseRef {
            epoch: lease.epoch + 1,
            ..lease.clone()
        },
        LeaseRef {
            attempt: lease.attempt + 1,
            ..lease.clone()
        },
        LeaseRef {
            request_id: format!("job-{}", "0".repeat(48)),
            ..lease.clone()
        },
        LeaseRef {
            lease_id: "lease-00000000deadbeef".into(),
            ..lease.clone()
        },
    ] {
        refused(&owner.start(&wrong).await, 409, "stale_lease");
        refused(
            &owner.submit(&wrong, pass.clone(), &files).await,
            409,
            "stale_lease",
        );
    }
    refused(
        &owner.submit(&lease, failed("too early"), &[]).await,
        409,
        "not_started",
    );
    assert_eq!(owner.start(&lease).await.0, 200);
    refused(&owner.decline(&lease).await, 409, "already_started");

    // Time is up.
    rig.store.reap_expired(now_ms() + 3_600_000, 10).unwrap();
    refused(&owner.renew(&lease).await, 409, "stale_lease");
    refused(
        &owner.submit(&lease, pass, &files).await,
        409,
        "stale_lease",
    );
    assert_eq!(rig.staged(), 0);
}

#[tokio::test]
async fn a_role_lost_at_the_host_takes_effect_at_once() {
    let rig = rig().await;
    let node = rig.node(1).await;
    rig.enqueue("r1");
    let lease = lease_of(&node.claim().await);
    rig.members.known.lock().unwrap().clear();
    // The cached identity would still be valid for a minute.
    refused(&node.start(&lease).await, 401, "unauthorized");
    refused(
        &node.submit(&lease, failed("x"), &[]).await,
        401,
        "unauthorized",
    );
    let calls = rig.members.calls.load(Ordering::SeqCst);
    let other = rig.node(2).await;
    for _ in 0..5 {
        assert_eq!(other.heartbeat(false).await.0, 200);
    }
    assert_eq!(rig.members.calls.load(Ordering::SeqCst), calls + 1);
}

#[tokio::test]
async fn drafts_are_all_an_untrusted_member_gets() {
    let rig = rig().await;
    let node = rig.stranger(1, "draft_verifier");
    assert_eq!(node.heartbeat(true).await.0, 200);
    rig.enqueue("formal");
    assert_eq!(node.claim_for(1, "lean4:l1").await.0, 204);
    let draft = lean_payload("draft", DRAFT_CAPABILITY, GOOD);
    rig.enqueue_as(draft, JobSchedule::default());
    let answer = node.claim_for(5, DRAFT_CAPABILITY).await;
    assert_eq!(answer.0, 200, "{:?}", code(&answer));
    let assignment = ClaimAssignment::decode(&answer.1).unwrap();
    assert_eq!(
        assignment.execution_spec.delivery_mode,
        DeliveryMode::DraftDiagnostics
    );
    let lease = lease_of(&assignment);
    assert_eq!(node.start(&lease).await.0, 200);
    // A draft has no certificate.
    let plain = kproof(100);
    let pass = uploaded(&plain, &plain, BlobEncoding::Identity);
    let wrong = node.submit(&lease, pass, &[(PART_KPROOF, &plain)]).await;
    refused(&wrong, 400, "invalid_request");
    let pass = EdgeResult::DraftPassed(DraftPassedReport { diagnostics: None });
    let answer = node.submit(&lease, pass, &[]).await;
    let disposition = SubmitResultResponse::decode(&answer.1).unwrap().disposition;
    assert_eq!(disposition, SubmitDisposition::Accepted);
    let view = rig.store.job_status("L1", "draft").unwrap().unwrap().view;
    assert_eq!(view.state, JobState::Completed);
    assert!(view.signed.is_none() && view.draft_result.is_some());
}

#[tokio::test]
async fn bad_uploads_leave_nothing_behind_and_can_be_repeated() {
    let rig = rig().await;
    let node = rig.node(1).await;
    rig.enqueue("r1");
    let lease = node.begin().await;
    let plain = kproof(1000);
    let report = |f: &dyn Fn(&mut KproofReport)| {
        let mut report = KproofReport {
            kproof_sha256: sha(&plain),
            kproof_size_bytes: 1000,
            encoding: BlobEncoding::Identity,
            encoded_size_bytes: 1000,
        };
        f(&mut report);
        EdgeResult::KproofUploaded(report)
    };
    let good = report(&|_| {});
    let wrong_hash = report(&|r| r.kproof_sha256 = sha(b"other"));
    let mut longer = plain.clone();
    longer.push(0);
    let invalid = (400, "invalid_request".to_owned());
    let submit = |result: &EdgeResult, bytes: &[u8]| {
        let (node, lease, result, bytes) = (&node, &lease, result.clone(), bytes.to_vec());
        async move { code(&node.submit(lease, result, &[(PART_KPROOF, &bytes)]).await) }
    };
    assert_eq!(submit(&wrong_hash, &plain).await, invalid);
    assert_eq!(submit(&good, &plain[..999]).await, invalid);
    assert_eq!(submit(&good, &longer).await, invalid);
    assert_eq!(code(&node.submit(&lease, good.clone(), &[]).await), invalid);
    // 64 MiB of zeros in a few KiB, announced as a small file.
    let bomb = zstd::bulk::compress(&vec![0; 64 << 20], 3).unwrap();
    assert!(bomb.len() < 16 * 1024);
    let bomb_report = report(&|r| {
        r.encoding = BlobEncoding::Zstd;
        r.encoded_size_bytes = bomb.len() as u64;
    });
    assert_eq!(submit(&bomb_report, &bomb).await, invalid);
    // Not a certificate at all, though it is what was announced.
    let text = vec![b'x'; 1000];
    let text_report = report(&|r| r.kproof_sha256 = sha(&text));
    assert_eq!(submit(&text_report, &text).await, invalid);
    // More than was announced. The server may close before all of it is sent.
    let huge = vec![0; 20 << 20];
    let response = rig
        .http
        .post(format!("http://{}{PATH_SUBMIT_RESULT}", rig.address))
        .bearer_auth(&node.token)
        .header("content-type", form_type())
        .body(form(
            &submission(&node.worker_id, &lease, good.clone()),
            &[(PART_KPROOF, &huge)],
        ))
        .send()
        .await;
    if let Ok(response) = response {
        assert_eq!(response.status(), 400);
    }
    let oversized = vec![b' '; HeartbeatRequest::MAX_BYTES + 1];
    let answer = node
        .send(PATH_HEARTBEAT, "application/json", oversized)
        .await;
    refused(&answer, 413, "payload_too_large");
    assert_eq!(rig.staged(), 0);
    assert_eq!(rig.state("r1"), InternalJobState::Leased);
    // None of this used up the lease.
    assert_eq!(submit(&good, &plain).await.0, 200);
}

#[tokio::test]
async fn a_broken_connection_leaves_no_file_and_no_result() {
    let rig = rig().await;
    let node = rig.node(1).await;
    rig.enqueue("r1");
    let lease = node.begin().await;
    let plain = kproof(4 << 20);
    let result = uploaded(&plain, &plain, BlobEncoding::Identity);
    let body = form(
        &submission(&node.worker_id, &lease, result.clone()),
        &[(PART_KPROOF, &plain)],
    );
    let head = format!(
        "POST {PATH_SUBMIT_RESULT} HTTP/1.1\r\nhost: x\r\nauthorization: Bearer {}\r\ncontent-type: {}\r\ncontent-length: {}\r\n\r\n",
        node.token,
        form_type(),
        body.len()
    );
    let mut stream = TcpStream::connect(rig.address).await.unwrap();
    stream.write_all(head.as_bytes()).await.unwrap();
    stream.write_all(&body[..body.len() / 2]).await.unwrap();
    let end = Instant::now() + Duration::from_secs(5);
    while rig.staged() == 0 {
        assert!(Instant::now() < end, "the upload never started");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    drop(stream);
    while rig.staged() != 0 {
        assert!(Instant::now() < end, "a partial file remains");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(rig.state("r1"), InternalJobState::Leased);
    let answer = node.submit(&lease, result, &[(PART_KPROOF, &plain)]).await;
    assert_eq!(answer.0, 200, "{:?}", code(&answer));
}

#[tokio::test]
async fn a_long_poll_wakes_up_for_a_new_job() {
    let rig = rig().await;
    let node = rig.node(1).await;
    let begun = Instant::now();
    assert_eq!(node.claim_for(1, "lean4:l1").await.0, 204);
    assert!(begun.elapsed() >= Duration::from_millis(900));
    let (assignment, ()) = tokio::join!(node.claim(), async {
        tokio::time::sleep(Duration::from_millis(200)).await;
        rig.enqueue("r1");
    });
    assert_eq!(rig.behind(&lease_of(&assignment)).0, "r1");
}

#[tokio::test]
async fn a_vanished_poll_does_not_hold_a_job() {
    let rig = rig().await;
    let (gone, node) = (rig.node(1).await, rig.node(2).await);
    let poll = gone.claim_for(20, "lean4:l1");
    assert!(tokio::time::timeout(Duration::from_millis(300), poll)
        .await
        .is_err());
    let begun = Instant::now();
    rig.enqueue("r1");
    let assignment = node.claim().await;
    assert_eq!(rig.behind(&lease_of(&assignment)).0, "r1");
    assert!(begun.elapsed() < Duration::from_secs(5));
    // Coming and going costs no attempt.
    assert_eq!(assignment.lease.attempt, 1);
}

#[tokio::test]
async fn jobs_that_cannot_be_handed_out_reach_an_end() {
    let rig = rig().await;
    let node = rig.node(1).await;
    let mut modules = lean_payload("modules", "lean4:l1", GOOD);
    modules.required_modules = ["Project.Base".to_owned()].into();
    modules.allowed_imports = Some(["Project.Base".to_owned()].into());
    rig.enqueue_as(modules, JobSchedule::default());
    let forbidden = "axiom cheat : False\ntheorem Demo.ok : True := trivial\n";
    rig.enqueue_as(
        lean_payload("axiom", "lean4:l1", forbidden),
        JobSchedule::default(),
    );
    assert_eq!(node.claim_for(2, "lean4:l1").await.0, 204);
    rig.until("axiom", InternalJobState::Completed).await;
    let view = rig.store.job_status("L1", "axiom").unwrap().unwrap().view;
    let receipt: Value = serde_json::from_str(&view.signed.unwrap().payload).unwrap();
    assert_eq!(receipt["outcome"], "failed");
    let end = Instant::now() + Duration::from_secs(10);
    let receipt = loop {
        let view = rig.store.job_status("L1", "modules").unwrap().unwrap().view;
        if let Some(signed) = view.signed {
            break serde_json::from_str::<Value>(&signed.payload).unwrap();
        }
        assert!(Instant::now() < end, "the job has no end: {view:?}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert_eq!(receipt["outcome"], "infra_fault");
    assert_eq!(receipt["failure_class"], "environment");
    assert_eq!(receipt["detail"], "dependency_unavailable");
}

// ---------------------------------------------------------------- canaries

const PROVEN: &str = "theorem Demo.ok (p q : Prop) (h : p ∧ q) : p := h.1\n";

/// Stands in for the central kernel. It accepts the original proof and nothing else.
struct Kernel;

impl TrustedChecker for Kernel {
    fn environment_fingerprint(&self) -> String {
        "snapshot-1".into()
    }

    fn check(&mut self, task: &EdgeTask) -> CheckVerdict {
        if task.source == PROVEN {
            return CheckVerdict::Accepted;
        }
        CheckVerdict::Rejected {
            errors: vec!["type mismatch".into()],
        }
    }
}

/// A job with identifiers of the kind the Host makes.
fn real_job(number: u8) -> LeanPayload {
    let tail = format!("{number:02x}").repeat(15) + "af";
    let mut payload = lean_payload(&format!("pmjob-{tail}"), "lean4:l1", PROVEN);
    payload.request.delivery_id = format!("vj_{tail}");
    payload.request.work_id = format!("work-{number}");
    payload.signatures = vec!["theorem Demo.ok (p q : Prop) (h : p ∧ q) : p".into()];
    payload
}

fn signer(dir: &TempDir) -> ReceiptSigner {
    lane_signer(dir.path(), &config(&vars(dir.path())).lanes[0]).unwrap()
}

/// A state directory in which the center has accepted one proof.
fn with_a_passed_job() -> Arc<TempDir> {
    let dir = TempDir::new().unwrap();
    let store = Store::open(&dir.path().join("store"), StoreOptions::default()).unwrap();
    common::register(&store, "seed");
    let job = NewJob {
        lane_id: "L1".into(),
        payload: real_job(0xee),
        request_envelope: None,
        schedule: JobSchedule::default(),
    };
    store.enqueue(job, now_ms()).unwrap();
    let claimed = common::run_job(&store, "L1", "lean4:l1", "seed");
    let report = WorkerReport::KproofUploaded {
        sha256: sha(b"proof"),
        size_bytes: 5,
    };
    common::submit(&store, &claimed, report);
    let lease = &claimed.lease;
    let receipt = Receipt::from_request_and_lease(
        &claimed.job.request,
        &lease.execution_lease(),
        Outcome::Passed,
        None,
        true,
        None,
    );
    let verdict = Verdict::Signed(signer(&dir).sign(&receipt).unwrap());
    store
        .complete(&lease.lease_ref(), &lease.worker_id, verdict, now_ms())
        .unwrap();
    Arc::new(dir)
}

/// With one canary in stock.
async fn canary_rig() -> Rig {
    let mut hooks = EdgeHooks::default();
    hooks.checkers.insert(ENVIRONMENT.into(), Box::new(Kernel));
    let rig = rig_in(with_a_passed_job(), hooks, |_| {}).await;
    let ready = "pmev_canaries_ready{lane=\"L1\"} 1\n";
    rig.eventually("a canary in stock", |rig| rig.rendered().contains(ready))
        .await;
    rig
}

/// The answer without what names the job or the time, the format of which is checked.
/// The rest has to be equal for a canary and a real job.
fn shape(answer: &Answer) -> (u16, Value) {
    let mut body: Value = serde_json::from_slice(&answer.1).unwrap_or_default();
    if body.get("lease").is_some() {
        let id = body["lease"]["request_id"].as_str().unwrap();
        assert!(is_valid_job_handle(id), "{id}");
        let packed = &body["target_payload"]["assembled_lean_source_zst_b64"];
        let packed = STANDARD.decode(packed.as_str().unwrap()).unwrap();
        let source = zstd::bulk::decompress(&packed, 1 << 20).unwrap();
        assert!(String::from_utf8(source).unwrap().contains("Demo.ok"));
        for name in ["lease_id", "request_id", "expires_at_ms"] {
            assert!(body["lease"][name].is_string() || body["lease"][name].is_u64());
            body["lease"][name] = json!(0);
        }
        assert_eq!(body["lease"]["epoch"], 1);
        assert_eq!(body["lease"]["attempt"], 1);
        body["target_payload"]["assembled_lean_source_zst_b64"] = json!(0);
    }
    if body.get("expires_at_ms").is_some() {
        body["expires_at_ms"] = json!(0);
    }
    (answer.0, body)
}

#[tokio::test]
async fn a_canary_looks_like_any_other_job() {
    let rig = canary_rig().await;
    let node = rig.node(1).await;
    // A job that comes while nothing is queued would be suspicious.
    assert_eq!(node.claim_for(1, "lean4:l1").await.0, 204);
    rig.enqueue_as(real_job(1), JobSchedule::default());
    let mut journeys = Vec::new();
    for canary in [true, false] {
        let claimed = node.claim_for(10, "lean4:l1").await;
        let lease = lease_of(&ClaimAssignment::decode(&claimed.1).unwrap());
        let (id, is_canary) = rig.behind(&lease);
        assert_eq!(is_canary, canary);
        // Nothing the Host could be asked about.
        let text = String::from_utf8(claimed.1.clone()).unwrap();
        let request = rig.store.job("L1", &id).unwrap().unwrap().request;
        for secret in [
            &id,
            &request.delivery_id,
            &request.work_id,
            &request.project_id,
        ] {
            assert!(!text.contains(secret.as_str()), "{secret}");
        }
        assert!(!text.contains("canary"));
        let bad = uploaded(b"KPRF", b"KPRF", BlobEncoding::Identity);
        // Too large for one request, so the whole path of large certificates as well.
        let large = report_of(&large_kproof());
        let first = vec![9; KPROOF_CHUNK_BYTES as usize];
        let answers = [
            claimed,
            node.chunk(&lease, &large, None).await,
            node.renew(&lease).await,
            node.start(&lease).await,
            node.start(&lease).await,
            node.decline(&lease).await,
            node.chunk(&lease, &large, None).await,
            node.chunk(&lease, &large, Some((0, &first))).await,
            node.submit(&lease, EdgeResult::KproofUploaded(large.clone()), &[])
                .await,
            node.submit(&lease, bad, &[(PART_KPROOF, b"XXXX")]).await,
            node.submit(&lease, failed("error: no"), &[]).await,
            node.submit(&lease, failed("error: no"), &[]).await,
            node.submit(&lease, failed("other"), &[]).await,
            node.renew(&lease).await,
            node.chunk(&lease, &large, None).await,
            node.heartbeat(true).await,
        ];
        assert_eq!(answers[7].0, 200, "{:?}", code(&answers[7]));
        assert_eq!(answers[10].0, 200, "{:?}", code(&answers[10]));
        journeys.push(answers.iter().map(shape).collect::<Vec<_>>());
        rig.eventually("a verdict", |rig| rig.metrics.canaries_caught.get() == 1)
            .await;
    }
    assert_eq!(journeys[0], journeys[1]);
    let worker = rig.store.worker(&node.worker_id).unwrap().unwrap();
    assert_eq!((worker.canary_passed, worker.canary_failed), (1, 0));
}

#[tokio::test]
async fn a_false_pass_quarantines_and_takes_the_work_back() {
    let rig = canary_rig().await;
    let node = rig.node(1).await;
    rig.enqueue_as(real_job(1), JobSchedule::default());
    let canary = node.begin().await;
    let (canary_id, is_canary) = rig.behind(&canary);
    assert!(is_canary);
    // The canary runs already, so the same node gets real work beside it.
    let real = node.begin().await;
    let (real_id, is_canary) = rig.behind(&real);
    assert!(!is_canary);

    let plain = kproof(100);
    let pass = uploaded(&plain, &plain, BlobEncoding::Identity);
    let answer = node
        .submit(&canary, pass.clone(), &[(PART_KPROOF, &plain)])
        .await;
    // The same as for a real job.
    let answer = SubmitResultResponse::decode(&answer.1).unwrap();
    assert_eq!(answer.disposition, SubmitDisposition::VerifyingCentral);
    rig.eventually("a quarantine", |rig| {
        rig.metrics.canaries_false_pass.get() == 1
    })
    .await;
    let worker = rig.store.worker(&node.worker_id).unwrap().unwrap();
    assert_eq!(worker.trust_state, TrustState::Quarantined);

    // Its running work is void and goes to someone else.
    assert_eq!(rig.state(&real_id), InternalJobState::Queued);
    let late = node.submit(&real, pass, &[(PART_KPROOF, &plain)]).await;
    refused(&late, 409, "stale_lease");
    refused(
        &node.claim_for(1, "lean4:l1").await,
        403,
        "worker_quarantined",
    );
    assert!(
        HeartbeatResponse::decode(&node.heartbeat(false).await.1)
            .unwrap()
            .drain
    );
    let other = rig.node(2).await;
    assert_eq!(rig.behind(&other.begin().await).0, real_id);

    // The Host is told through the outbox. The canary never gets a receipt.
    let reports = rig.store.due_quarantine_reports(now_ms(), 10).unwrap();
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].member_id, "member-1");
    assert_eq!(reports[0].reason, "CANARY_FALSE_PASS");
    assert_eq!(
        reports[0].sample_request_id.as_deref(),
        Some(&canary_id[..])
    );
    let view = rig.store.job_status("L1", &canary_id).unwrap();
    assert!(view.is_none_or(|status| status.view.signed.is_none()));
}

#[tokio::test]
async fn declining_does_not_get_rid_of_a_canary() {
    let rig = canary_rig().await;
    let node = rig.node(1).await;
    rig.enqueue_as(real_job(1), JobSchedule::default());
    let first = lease_of(&node.claim().await);
    let (canary, is_canary) = rig.behind(&first);
    assert!(is_canary);
    let mut busy = decline_request(&node.worker_id, &first);
    busy.reason = DeclineReason::HostBusy;
    assert_eq!(node.json(PATH_DECLINE, &busy).await.0, 204);
    // Like a real job, it does not come back at once.
    let next = lease_of(&node.claim().await);
    assert!(!rig.behind(&next).1);
    let worker = rig.store.worker(&node.worker_id).unwrap().unwrap();
    assert!(worker.canary_due);
    let waiting = rig
        .store
        .outstanding_canary(&node.worker_id, "L1", "lean4:l1", ENVIRONMENT)
        .unwrap()
        .unwrap();
    assert_eq!(waiting.request_id, canary);
}

#[tokio::test]
async fn without_a_checker_there_are_no_canaries_and_the_metrics_say_so() {
    let rig = rig_in(with_a_passed_job(), EdgeHooks::default(), |_| {}).await;
    let node = rig.node(1).await;
    rig.enqueue_as(real_job(1), JobSchedule::default());
    assert!(!rig.behind(&node.begin().await).1);
    let text = rig.rendered();
    assert!(
        text.contains("pmev_canary_checker_attached{lane=\"L1\"} 0\n"),
        "{text}"
    );
    assert!(
        text.contains("pmev_canaries_ready{lane=\"L1\"} 0\n"),
        "{text}"
    );
    let stock = rig
        .store
        .ready_canaries("L1", "lean4:l1", ENVIRONMENT, 10)
        .unwrap();
    assert!(stock.is_empty());
}

#[tokio::test]
async fn late_attached_canary_checker_forges_dispatches_and_quarantines_false_pass() {
    let rig = rig_in(with_a_passed_job(), EdgeHooks::default(), |_| {}).await;
    let before = rig.rendered();
    assert!(
        before.contains("pmev_canary_checker_attached{lane=\"L1\"} 0\n"),
        "{before}"
    );
    assert!(
        before.contains("pmev_canaries_ready{lane=\"L1\"} 0\n"),
        "{before}"
    );

    // Dynamically attach the trusted checker after startup, just as `central_setup` does.
    rig.canaries.attach(ENVIRONMENT, Box::new(Kernel));
    let attached = rig.rendered();
    assert!(
        attached.contains("pmev_canary_checker_attached{lane=\"L1\"} 1\n"),
        "{attached}"
    );

    // Poking the stock task immediately forges a canary from the completed job.
    let ready = "pmev_canaries_ready{lane=\"L1\"} 1\n";
    rig.eventually("canary forged after late attach", |rig| {
        rig.rendered().contains(ready)
    })
    .await;

    let node = rig.node(1).await;
    rig.enqueue_as(real_job(1), JobSchedule::default());
    let claimed = node.claim_for(10, "lean4:l1").await;
    assert_eq!(claimed.0, 200, "{:?}", code(&claimed));
    let text = String::from_utf8(claimed.1.clone()).unwrap();
    assert!(!text.contains("canary"));
    let assignment = ClaimAssignment::decode(&claimed.1).unwrap();
    assert!(is_valid_job_handle(&assignment.lease.request_id));
    assert_eq!((assignment.lease.epoch, assignment.lease.attempt), (1, 1));
    let lease = lease_of(&assignment);
    let (canary_id, is_canary) = rig.behind(&lease);
    assert!(is_canary);
    assert_eq!(node.start(&lease).await.0, 200);

    // A dishonest worker falsely reports passing on the confirmed-failing canary.
    let plain = kproof(100);
    let pass = uploaded(&plain, &plain, BlobEncoding::Identity);
    let answer = node.submit(&lease, pass, &[(PART_KPROOF, &plain)]).await;
    assert_eq!(answer.0, 200, "{:?}", code(&answer));
    let reply = SubmitResultResponse::decode(&answer.1).unwrap();
    assert_eq!(reply.disposition, SubmitDisposition::VerifyingCentral);

    rig.eventually("false pass quarantined", |rig| {
        rig.metrics.canaries_false_pass.get() == 1
    })
    .await;
    let worker = rig.store.worker(&node.worker_id).unwrap().unwrap();
    assert_eq!(worker.trust_state, TrustState::Quarantined);
    assert!(
        HeartbeatResponse::decode(&node.heartbeat(false).await.1)
            .unwrap()
            .drain
    );

    let reports = rig.store.due_quarantine_reports(now_ms(), 10).unwrap();
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].member_id, "member-1");
    assert_eq!(reports[0].reason, "CANARY_FALSE_PASS");
    assert_eq!(
        reports[0].sample_request_id.as_deref(),
        Some(&canary_id[..])
    );
}

#[tokio::test]
async fn a_running_job_survives_a_restart_of_the_listener() {
    let old = rig().await;
    let node = old.node(1).await;
    old.enqueue("r1");
    let lease = node.begin().await;
    let dir = old.dir.clone();
    old.shutdown().await;
    let new = rig_in(dir, EdgeHooks::default(), |_| {}).await;
    let node = new.node(1).await;
    assert_eq!(node.renew(&lease).await.0, 200);
    assert_eq!(node.submit(&lease, failed("error: no"), &[]).await.0, 200);
}

// ------------------------------------------------------ large certificates

/// Three chunks with different contents.
fn large_kproof() -> Vec<u8> {
    let mut bytes = kproof(20 << 20);
    for (n, block) in bytes[16..].chunks_mut(1 << 16).enumerate() {
        block.fill(n as u8);
    }
    bytes
}

fn report_of(plain: &[u8]) -> KproofReport {
    match uploaded(plain, plain, BlobEncoding::Identity) {
        EdgeResult::KproofUploaded(report) => report,
        _ => unreachable!(),
    }
}

fn piece(plain: &[u8], index: u32) -> Option<(u32, &[u8])> {
    let chunk = plain
        .chunks(KPROOF_CHUNK_BYTES as usize)
        .nth(index as usize);
    Some((index, chunk.unwrap()))
}

fn missing(answer: &Answer) -> Vec<u32> {
    assert_eq!(answer.0, 200, "{:?}", code(answer));
    KproofChunkResponse::decode(&answer.1).unwrap().missing
}

fn chunk_directories(rig: &Rig) -> usize {
    let dir = rig.dir.path().join("edge").join("chunks");
    std::fs::read_dir(dir).unwrap().count()
}

#[tokio::test]
async fn a_large_certificate_arrives_in_any_order_and_across_a_restart() {
    let plain = large_kproof();
    let report = report_of(&plain);
    let result = EdgeResult::KproofUploaded(report.clone());
    let old = rig().await;
    let node = old.node(1).await;
    old.enqueue("r1");
    let lease = node.begin().await;
    assert_eq!(missing(&node.chunk(&lease, &report, None).await), [0, 1, 2]);
    let put = node.chunk(&lease, &report, piece(&plain, 2)).await;
    assert_eq!(missing(&put), [0, 1]);
    for _ in 0..2 {
        let put = node.chunk(&lease, &report, piece(&plain, 0)).await;
        assert_eq!(missing(&put), [1]);
    }
    let early = node.submit(&lease, result.clone(), &[]).await;
    refused(&early, 409, "incomplete_upload");

    let dir = old.dir.clone();
    old.shutdown().await;
    let new = rig_in(dir, EdgeHooks::default(), |_| {}).await;
    let node = new.node(1).await;
    assert_eq!(missing(&node.chunk(&lease, &report, None).await), [1]);
    let put = node.chunk(&lease, &report, piece(&plain, 1)).await;
    assert_eq!(missing(&put), [0u32; 0]);
    let first = node.submit(&lease, result.clone(), &[]).await;
    assert_eq!(first.0, 200, "{:?}", code(&first));
    let answer = SubmitResultResponse::decode(&first.1).unwrap();
    assert_eq!(answer.disposition, SubmitDisposition::VerifyingCentral);
    let mut kept = Vec::new();
    std::io::Read::read_to_end(&mut new.vault.read(&sha(&plain)).unwrap(), &mut kept).unwrap();
    assert!(kept == plain);
    assert_eq!((chunk_directories(&new), new.staged()), (0, 0));
    assert_eq!(node.submit(&lease, result, &[]).await, first);
    let late = node.chunk(&lease, &report, piece(&plain, 1)).await;
    refused(&late, 409, "stale_lease");
}

#[tokio::test]
async fn bad_chunks_are_refused_and_wrong_ones_start_over() {
    let rig = rig().await;
    let (node, other) = (rig.node(1).await, rig.node(2).await);
    rig.enqueue("r1");
    let lease = lease_of(&node.claim().await);
    let plain = large_kproof();
    let report = report_of(&plain);
    refused(&node.chunk(&lease, &report, None).await, 409, "not_started");
    assert_eq!(node.start(&lease).await.0, 200);
    let stranger = other.chunk(&lease, &report, piece(&plain, 0)).await;
    refused(&stranger, 409, "stale_lease");

    // The configured limit, and one byte more: refused by the announcement alone.
    let sized = |size: u64| KproofReport {
        kproof_size_bytes: size,
        encoded_size_bytes: size,
        ..report.clone()
    };
    let largest = node.chunk(&lease, &sized(64 << 20), None).await;
    assert_eq!(missing(&largest).len(), 8);
    let larger = sized((64 << 20) + 1);
    let answer = node.chunk(&lease, &larger, None).await;
    refused(&answer, 413, "payload_too_large");
    let answer = node
        .submit(&lease, EdgeResult::KproofUploaded(larger), &[])
        .await;
    refused(&answer, 413, "payload_too_large");
    // Small ones belong into the result itself.
    let answer = node.chunk(&lease, &sized(1 << 20), None).await;
    refused(&answer, 400, "invalid_request");

    // Another announcement replaces the first. Chunks of a wrong length or beyond the end.
    let short = &plain[..1000];
    let full = &plain[..KPROOF_CHUNK_BYTES as usize];
    for (wrong, status, error) in [
        ((0, short), 400, "invalid_request"),
        ((2, full), 400, "invalid_request"),
        ((3, short), 400, "invalid_request"),
        ((3, full), 400, "invalid_request"),
    ] {
        let answer = node.chunk(&lease, &report, Some(wrong)).await;
        refused(&answer, status, error);
    }
    // A digest that does not fit the bytes.
    let request = KproofChunkRequest {
        protocol_version: EDGE_PROTOCOL_VERSION,
        worker_id: node.worker_id.clone(),
        lease: lease.clone(),
        kproof: report.clone(),
        chunk: Some(ChunkRef {
            index: 2,
            sha256: sha(b"other"),
        }),
    };
    let body = form(&request, &[(PART_CHUNK, piece(&plain, 2).unwrap().1)]);
    let answer = node.send(PATH_KPROOF_CHUNK, &form_type(), body).await;
    refused(&answer, 400, "invalid_request");
    assert_eq!(missing(&node.chunk(&lease, &report, None).await), [0, 1, 2]);

    // Every chunk is what it claims to be, but together they are something else.
    let mut altered = plain.clone();
    altered[KPROOF_CHUNK_BYTES as usize + 5] ^= 1;
    for index in 0..3 {
        node.chunk(&lease, &report, piece(&altered, index)).await;
    }
    let result = EdgeResult::KproofUploaded(report.clone());
    let answer = node.submit(&lease, result.clone(), &[]).await;
    refused(&answer, 400, "invalid_request");
    assert_eq!(rig.staged(), 0);
    assert!(rig.vault.read(&report.kproof_sha256).is_err());
    assert_eq!(rig.state("r1"), InternalJobState::Leased);
    assert_eq!(missing(&node.chunk(&lease, &report, None).await), [0, 1, 2]);
    for index in 0..3 {
        node.chunk(&lease, &report, piece(&plain, index)).await;
    }
    assert_eq!(node.submit(&lease, result, &[]).await.0, 200);
}

/// Latest time the lease can be renewed to. Asking does not change it any more.
fn latest_end(rig: &Rig, node: &Node, lease: &LeaseRef) -> u64 {
    let real = rig.store.find_lease(&lease.lease_id).unwrap().unwrap();
    rig.store
        .extend_for_upload(&real.lease.lease_ref(), &node.worker_id, 0, now_ms())
        .unwrap()
}

/// The timeout of the job, the usual grace, and the size at 128 KiB/s.
fn longest_run(size: usize) -> u64 {
    180_000 + 600_000 + (size as u64 * 1000).div_ceil(128 * 1024)
}

#[tokio::test]
async fn a_slow_upload_lives_as_long_as_new_chunks_arrive() {
    let stall = Duration::from_secs(4);
    let rig = rig_with(EdgeHooks::default(), |c| c.upload_stall = stall).await;
    let node = rig.node(1).await;
    rig.enqueue("r1");
    let before = now_ms();
    let lease = node.begin().await;
    let after = now_ms();
    let plain = large_kproof();
    let report = report_of(&plain);
    let began = Instant::now();
    node.chunk(&lease, &report, None).await;
    let started = latest_end(&rig, &node, &lease) - longest_run(plain.len());
    assert!((before..=after).contains(&started), "{started}");
    for index in 0..3 {
        tokio::time::sleep(stall * 2 / 5).await;
        let answer = node.renew(&lease).await;
        assert_eq!(answer.0, 200, "{:?}", code(&answer));
        let answer = RenewResponse::decode(&answer.1).unwrap();
        // The node need not know what limits its lease, it just goes on.
        assert!(!answer.cancel);
        assert!(answer.expires_at_ms <= now_ms() + stall.as_millis() as u64);
        let put = node.chunk(&lease, &report, piece(&plain, index)).await;
        assert_eq!(missing(&put).len(), 2 - index as usize);
    }
    assert!(began.elapsed() > stall);
    let result = EdgeResult::KproofUploaded(report);
    let answer = node.submit(&lease, result, &[]).await;
    assert_eq!(answer.0, 200, "{:?}", code(&answer));
}

#[tokio::test]
async fn an_upload_without_new_chunks_loses_its_lease() {
    let stall = Duration::from_secs(3);
    let rig = rig_with(EdgeHooks::default(), |c| c.upload_stall = stall).await;
    let (node, other) = (rig.node(1).await, rig.node(2).await);
    rig.enqueue("r1");
    let lease = node.begin().await;
    let plain = large_kproof();
    let report = report_of(&plain);
    let put = node.chunk(&lease, &report, piece(&plain, 2)).await;
    assert_eq!(missing(&put), [0, 1]);
    let end = Instant::now() + stall * 4;
    // Busy, but only with what the center has already.
    let last = loop {
        assert!(Instant::now() < end, "still alive");
        node.renew(&lease).await;
        let answer = node.chunk(&lease, &report, piece(&plain, 2)).await;
        if answer.0 != 200 {
            break answer;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    };
    refused(&last, 409, "stale_lease");
    refused(&node.renew(&lease).await, 409, "stale_lease");
    tokio::time::sleep(Duration::from_millis(50)).await;
    rig.store.reap_expired(now_ms(), 10).unwrap();
    assert_eq!(rig.state("r1"), InternalJobState::Queued);
    let faults = rig.store.member_faults("member-1", 0).unwrap();
    assert_eq!((faults.runs, faults.faults), (1, 1));
    let next = lease_of(&other.claim().await);
    assert_eq!(rig.behind(&next).0, "r1");
}

#[tokio::test]
async fn a_false_size_does_not_keep_a_job() {
    let stall = Duration::from_secs(4);
    let rig = rig_with(EdgeHooks::default(), |c| {
        c.upload_stall = stall;
        c.max_kproof_bytes = 256 << 20;
    })
    .await;
    let node = rig.node(1).await;
    rig.enqueue("r1");
    let lease = node.begin().await;
    let plain = large_kproof();
    let sized = |size: u64| KproofReport {
        kproof_size_bytes: size,
        encoded_size_bytes: size,
        ..report_of(&plain)
    };
    let began = Instant::now();
    // Announced small, then large: the first size decides how long it may take.
    node.chunk(&lease, &sized(17 << 20), None).await;
    let end = latest_end(&rig, &node, &lease);
    assert_eq!(
        missing(&node.chunk(&lease, &sized(256 << 20), None).await).len(),
        32
    );
    assert_eq!(latest_end(&rig, &node, &lease), end);
    // Announcing something else again and again is no progress.
    for size in 18.. {
        assert!(began.elapsed() < stall * 3, "still alive");
        node.renew(&lease).await;
        let answer = node.chunk(&lease, &sized(size << 20), None).await;
        if answer.0 != 200 {
            refused(&answer, 409, "stale_lease");
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(began.elapsed() < stall * 2, "{:?}", began.elapsed());
}

/// Decision D36: all the slow uploads of one member must not stop the others.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_member_cannot_take_all_upload_slots() {
    let stall = Duration::from_secs(8);
    let rig = rig_with(EdgeHooks::default(), |c| {
        c.upload_stall = stall;
        c.upload_timeouts.total = Duration::from_secs(300);
    })
    .await;
    let plain = large_kproof();
    let report = report_of(&plain);
    let mut streams = Vec::new();
    for n in 0..16u8 {
        let slow = rig.stranger(100 + n, "trusted_verifier");
        rig.members.known.lock().unwrap().insert(
            slow.token.clone(),
            ("member-slow".to_owned(), "trusted_verifier".to_owned()),
        );
        assert_eq!(slow.heartbeat(true).await.0, 200);
        rig.enqueue(&format!("e{n}"));
        let (_, bytes) = piece(&plain, 0).unwrap();
        let request = KproofChunkRequest {
            protocol_version: EDGE_PROTOCOL_VERSION,
            worker_id: slow.worker_id.clone(),
            lease: slow.begin().await,
            kproof: report.clone(),
            chunk: Some(ChunkRef {
                index: 0,
                sha256: sha(bytes),
            }),
        };
        let body = form(&request, &[(PART_CHUNK, bytes)]);
        let head = format!(
            "POST {PATH_KPROOF_CHUNK} HTTP/1.1\r\nhost: x\r\nauthorization: Bearer {}\r\n\
             x-forwarded-for: {}\r\ncontent-type: {}\r\ncontent-length: {}\r\n\r\n",
            slow.token,
            slow.address,
            form_type(),
            body.len()
        );
        let mut stream = TcpStream::connect(rig.address).await.unwrap();
        stream.write_all(head.as_bytes()).await.unwrap();
        stream.write_all(&body[..65536]).await.unwrap();
        streams.push(tokio::spawn(async move {
            for part in body[65536..].chunks(1024) {
                tokio::time::sleep(Duration::from_millis(500)).await;
                if stream.write_all(part).await.is_err() {
                    break;
                }
            }
        }));
    }
    // Some of them are being received, but no more than one member may have.
    rig.eventually("four are received", |rig| rig.staged() == 4)
        .await;
    let node = rig.node(1).await;
    rig.enqueue("honest");
    let lease = node.begin().await;
    assert_eq!(rig.behind(&lease).0, "honest");
    let began = Instant::now();
    for index in 0..3 {
        let put = node.chunk(&lease, &report, piece(&plain, index)).await;
        assert_eq!(missing(&put).len(), 2 - index as usize);
    }
    let answer = node
        .submit(&lease, EdgeResult::KproofUploaded(report), &[])
        .await;
    assert_eq!(answer.0, 200, "{:?}", code(&answer));
    assert!(began.elapsed() < stall);
    assert_eq!(rig.store.member_faults("member-1", 0).unwrap().faults, 0);
    assert_eq!(rig.staged(), 4);
    for stream in streams {
        stream.abort();
    }
}

// ------------------------------------------------- toolchains and trouble

#[tokio::test]
async fn jobs_go_only_to_nodes_with_their_toolchain() {
    let nodes = |count| format!("pmev_toolchain_nodes{{toolchain=\"{TOOLCHAIN}\"}} {count}\n");
    let rig = rig().await;
    let node = rig.node(1).await;
    rig.enqueue("r1");
    let mut request = claim_request(&node.worker_id, 1, "lean4:l1");
    request.toolchains = ["leanprover/lean4:v4.37.0".to_owned()].into();
    assert_eq!(node.json(PATH_CLAIM, &request).await.0, 204);
    // Jobs wait for a toolchain no node has, and that can be seen.
    assert!(rig.rendered().contains(&nodes(0)), "{}", rig.rendered());
    request.toolchains.insert(TOOLCHAIN.to_owned());
    assert_eq!(node.json(PATH_CLAIM, &request).await.0, 200);
    assert!(rig.rendered().contains(&nodes(1)), "{}", rig.rendered());
}

fn payload_files(rig: &Rig) -> Vec<PathBuf> {
    let dir = rig.dir.path().join("store").join("blobs").join("payloads");
    let files = std::fs::read_dir(dir).unwrap();
    files.map(|entry| entry.unwrap().path()).collect()
}

/// Make opening the file fail although it is there. Returns how to undo it.
#[cfg(windows)]
fn obstruct(path: &std::path::Path) -> impl FnOnce() {
    use std::os::windows::fs::OpenOptionsExt;
    let mut options = std::fs::OpenOptions::new();
    let lock = options.read(true).share_mode(0).open(path).unwrap();
    move || drop(lock)
}

#[cfg(unix)]
fn obstruct(path: &std::path::Path) -> impl FnOnce() {
    let (path, aside) = (path.to_owned(), path.with_extension("aside"));
    std::fs::rename(&path, &aside).unwrap();
    // The store does not follow links.
    std::os::unix::fs::symlink(&aside, &path).unwrap();
    move || std::fs::rename(&aside, &path).unwrap()
}

#[tokio::test]
async fn a_disk_error_costs_a_job_nothing() {
    let rig = rig().await;
    let node = rig.node(1).await;
    rig.enqueue("r1");
    let files = payload_files(&rig);
    let [file] = &files[..] else {
        panic!("{files:?}")
    };
    let undo = obstruct(file);
    let answer = node.claim_for(1, "lean4:l1").await;
    assert_eq!(answer.0, 503, "{:?}", code(&answer));
    rig.until("r1", InternalJobState::Queued).await;
    assert!(rig
        .store
        .job_status("L1", "r1")
        .unwrap()
        .unwrap()
        .view
        .signed
        .is_none());
    undo();
    // After the pause the same node gets it, and no attempt was counted.
    let assignment = node.claim().await;
    let lease = lease_of(&assignment);
    assert_eq!(rig.behind(&lease).0, "r1");
    let real = rig
        .store
        .find_lease(&lease.lease_id)
        .unwrap()
        .unwrap()
        .lease;
    assert_eq!(real.attempt, 1);
    let history = rig.store.lease_history("L1", "r1").unwrap();
    assert!(history
        .iter()
        .any(|record| record.state == LeaseState::Declined));
    // The node sees nothing of the earlier leases.
    assert!(real.epoch > 1);
    assert_eq!((lease.epoch, lease.attempt), (1, 1));
}

#[tokio::test]
async fn a_job_that_stays_unreadable_is_isolated_and_not_ended() {
    let rig = rig().await;
    let node = rig.node(1).await;
    rig.enqueue("r1");
    let undo = obstruct(&payload_files(&rig)[0]);
    for _ in 0..2 {
        assert_eq!(node.claim_for(10, "lean4:l1").await.0, 503);
    }
    rig.eventually("isolation", |rig| rig.store.isolated_count().unwrap() == 1)
        .await;
    undo();
    // Longer than the pause: the job is out of dispatch, not merely resting.
    assert_eq!(node.claim_for(7, "lean4:l1").await.0, 204);
    assert_eq!(rig.state("r1"), InternalJobState::Queued);
    assert!(rig
        .store
        .job_status("L1", "r1")
        .unwrap()
        .unwrap()
        .view
        .signed
        .is_none());
    assert!(rig.store.release_isolated("L1", "r1", now_ms()).unwrap());
    let lease = lease_of(&node.claim().await);
    let real = rig
        .store
        .find_lease(&lease.lease_id)
        .unwrap()
        .unwrap()
        .lease;
    assert_eq!((real.request_id.as_str(), real.attempt), ("r1", 1));
}

#[tokio::test]
async fn frequent_faults_pause_formal_work_but_not_for_the_center() {
    let faults = |count| format!("pmev_members_without_formal_jobs{{reason=\"faults\"}} {count}\n");
    let central = |c: &mut EdgeConfig| c.central_members = ["member-2".to_owned()].into();
    let rig = rig_with(EdgeHooks::default(), central).await;
    let (node, center) = (rig.node(1).await, rig.node(2).await);
    for (who, member, limited) in [(&node, "member-1", true), (&center, "member-2", false)] {
        let mut runs = 0;
        loop {
            let recent = rig.store.member_faults(member, 0).unwrap();
            assert_eq!((recent.runs, recent.faults), (runs, runs));
            if fault_rate_exceeded(recent.runs, recent.faults) {
                break;
            }
            // A pause that comes early shows up here as a missing job.
            rig.enqueue(&format!("{member}-{runs}"));
            let lease = who.begin().await;
            let fault = EdgeResult::InfraFault(InfraFaultReport {
                failure_class: FailureClass::Environment,
                detail: None,
            });
            assert_eq!(who.submit(&lease, fault, &[]).await.0, 200);
            runs += 1;
        }
        assert!(runs > 1);
        let fresh = format!("{member}-fresh");
        rig.enqueue(&fresh);
        let expected = if limited { 204 } else { 200 };
        let answer = who.claim_for(1, "lean4:l1").await;
        assert_eq!(answer.0, expected, "{member}");
        assert!(rig.rendered().contains(&faults(1)), "{}", rig.rendered());
    }
}

#[tokio::test]
async fn only_configured_members_count_as_the_center() {
    let central = |c: &mut EdgeConfig| c.central_members = ["member-2".to_owned()].into();
    let rig = rig_with(EdgeHooks::default(), central).await;
    assert!(rig.rendered().contains("pmev_central_members 1\n"));
    common::register(&rig.store, "seed");
    let job = NewJob {
        lane_id: "L1".into(),
        payload: lean_payload("r1", "lean4:l1", GOOD),
        request_envelope: None,
        schedule: JobSchedule::default(),
    };
    rig.store.enqueue(job, now_ms()).unwrap();
    let claimed = common::run_job(&rig.store, "L1", "lean4:l1", "seed");
    let report = WorkerReport::OomExceededTier {
        detail: "out of memory".into(),
        next: ResourceDecision::Retry {
            min_tier: MemoryTier::T1_16G,
            min_offer_mb: 0,
            preferred_tier: MemoryTier::T1_16G,
            trusted_only: true,
        },
        exclude_member: true,
        state: "{}".into(),
    };
    common::submit(&rig.store, &claimed, report);
    // Both have the same role at the Host.
    let (node, center) = (rig.node(1).await, rig.node(2).await);
    assert_eq!(node.claim_for(1, "lean4:l1").await.0, 204);
    let lease = lease_of(&center.claim().await);
    assert_eq!(rig.behind(&lease).0, "r1");
}

#[tokio::test]
async fn a_damaged_payload_ends_its_job() {
    let rig = rig().await;
    let node = rig.node(1).await;
    rig.enqueue("r1");
    std::fs::write(&payload_files(&rig)[0], b"not what was stored").unwrap();
    assert_eq!(node.claim_for(1, "lean4:l1").await.0, 204);
    rig.eventually("a receipt", |rig| {
        rig.store
            .job_status("L1", "r1")
            .unwrap()
            .unwrap()
            .view
            .signed
            .is_some()
    })
    .await;
    let view = rig.store.job_status("L1", "r1").unwrap().unwrap().view;
    let receipt: Value = serde_json::from_str(&view.signed.unwrap().payload).unwrap();
    assert_eq!(receipt["outcome"], "infra_fault");
    assert_eq!(receipt["detail"], "payload_unusable");
}

#[tokio::test]
async fn verdicts_left_unsigned_are_signed_before_anything_else() {
    let dir = Arc::new(TempDir::new().unwrap());
    {
        let store = Store::open(&dir.path().join("store"), StoreOptions::default()).unwrap();
        for worker in ["one", "two"] {
            common::register(&store, worker);
        }
        let job = NewJob {
            lane_id: "L1".into(),
            payload: lean_payload("r1", "lean4:l1", GOOD),
            request_envelope: None,
            schedule: JobSchedule::default(),
        };
        store.enqueue(job, now_ms()).unwrap();
        for worker in ["one", "two"] {
            let claimed = common::run_job(&store, "L1", "lean4:l1", worker);
            let report = WorkerReport::Failed {
                detail: "error: no".into(),
                confirmations: 2,
            };
            common::submit(&store, &claimed, report);
        }
        assert_eq!(
            store.job("L1", "r1").unwrap().unwrap().state,
            InternalJobState::VerifyingCentral
        );
    }
    // The process ended before it signed. No request and no timer is needed now.
    let rig = rig_in(dir, EdgeHooks::default(), |_| {}).await;
    assert_eq!(rig.state("r1"), InternalJobState::Completed);
}

#[tokio::test]
async fn repeated_invalid_certificates_pause_formal_work() {
    let limited = |count| {
        format!("pmev_members_without_formal_jobs{{reason=\"invalid_certificates\"}} {count}\n")
    };
    let rig = rig().await;
    let (node, other) = (rig.node(1).await, rig.node(2).await);
    for n in 0..4 {
        rig.enqueue(&format!("r{n}"));
    }
    let plain = kproof(100);
    for _ in 0..3 {
        let lease = node.begin().await;
        let pass = uploaded(&plain, &plain, BlobEncoding::Identity);
        let answer = node.submit(&lease, pass, &[(PART_KPROOF, &plain)]).await;
        assert_eq!(answer.0, 200, "{:?}", code(&answer));
        let real = rig
            .store
            .find_lease(&lease.lease_id)
            .unwrap()
            .unwrap()
            .lease;
        rig.store
            .reject_evidence(&real.lease_ref(), &node.worker_id, "forged", now_ms())
            .unwrap();
    }
    assert!(rig.rendered().contains(&limited(0)));
    // A fourth job waits, but not for this member.
    assert_eq!(node.claim_for(1, "lean4:l1").await.0, 204);
    assert!(rig.rendered().contains(&limited(1)), "{}", rig.rendered());
    assert_eq!(other.claim_for(5, "lean4:l1").await.0, 200);
    // Drafts prove nothing and stay available.
    let draft = lean_payload("draft", DRAFT_CAPABILITY, GOOD);
    rig.enqueue_as(draft, JobSchedule::default());
    assert_eq!(node.claim_for(5, DRAFT_CAPABILITY).await.0, 200);
}

async fn fill_pending_certificates(rig: &Rig, node: &Node<'_>) -> Vec<String> {
    let plain = kproof(100);
    let mut leases = Vec::new();
    for n in 0..4 {
        rig.enqueue(&format!("u{n}"));
        let lease = node.begin().await;
        let pass = uploaded(&plain, &plain, BlobEncoding::Identity);
        let answer = node.submit(&lease, pass, &[(PART_KPROOF, &plain)]).await;
        assert_eq!(answer.0, 200, "{:?}", code(&answer));
        leases.push(lease.lease_id);
    }
    leases
}

async fn release_during_poll(
    node: &Node<'_>,
    request: &ClaimRequest,
    release: impl FnOnce(),
) -> Duration {
    let began = Instant::now();
    assert!(!node.rig.metrics.formal_limited("member-1"));
    let (answer, ()) = tokio::join!(
        tokio::time::timeout(Duration::from_secs(5), node.json(PATH_CLAIM, request)),
        async {
            node.rig
                .eventually("formal limit", |r| r.metrics.formal_limited("member-1"))
                .await;
            release();
        }
    );
    assert_eq!(answer.expect("stuck at the old cap").0, 204);
    assert!(node.rig.metrics.formal_limited("member-1"));
    began.elapsed()
}

#[tokio::test]
async fn pending_certificates_release_only_ends_the_old_poll() {
    for mixed in [false, true] {
        let rig = rig().await;
        let node = rig.node(1).await;
        let leases = fill_pending_certificates(&rig, &node).await;
        rig.enqueue("waiting");
        let mut request = claim_request(&node.worker_id, 25, "lean4:l1");
        if mixed {
            request.capabilities.insert(DRAFT_CAPABILITY.into());
        }
        let elapsed =
            release_during_poll(&node, &request, || settle_passed(&rig, &leases[0])).await;
        assert!(elapsed >= Duration::from_millis(900));
        assert_eq!(rig.state("waiting"), InternalJobState::Queued);
        assert_eq!(rig.behind(&lease_of(&node.claim().await)).0, "waiting");
        assert!(!rig.metrics.formal_limited("member-1"));
    }
}

#[tokio::test]
async fn pending_certificates_release_ignores_draft_only_polls() {
    let rig = rig().await;
    let node = rig.node(1).await;
    let leases = fill_pending_certificates(&rig, &node).await;
    let request = claim_request(&node.worker_id, 2, DRAFT_CAPABILITY);
    let elapsed = release_during_poll(&node, &request, || settle_passed(&rig, &leases[0])).await;
    assert!(elapsed >= Duration::from_millis(1900));
}

#[tokio::test]
async fn pending_certificates_mixed_poll_still_replaces_and_takes_drafts() {
    let rig = rig().await;
    let node = rig.node(1).await;
    fill_pending_certificates(&rig, &node).await;
    rig.enqueue("waiting");
    let mut request = claim_request(&node.worker_id, 25, "lean4:l1");
    request.capabilities.insert(DRAFT_CAPABILITY.into());
    let (old, new) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(
            async {
                let old = node.json(PATH_CLAIM, &request).await;
                // The replacement must remain in the queue across its first recheck.
                tokio::time::sleep(Duration::from_millis(1500)).await;
                let draft = lean_payload("draft", DRAFT_CAPABILITY, GOOD);
                rig.enqueue_as(draft, JobSchedule::default());
                old
            },
            async {
                rig.eventually("formal limit", |r| r.metrics.formal_limited("member-1"))
                    .await;
                node.json(PATH_CLAIM, &request).await
            }
        )
    })
    .await
    .expect("old waiter revived or draft missed");
    assert_eq!(old.0, 204);
    assert_eq!(new.0, 200);
    let assignment = ClaimAssignment::decode(&new.1).unwrap();
    assert_eq!(rig.behind(&lease_of(&assignment)).0, "draft");
    assert_eq!(rig.state("waiting"), InternalJobState::Queued);
    assert_eq!(rig.store.active_leases(&node.worker_id, now_ms()), Ok(1));
}

#[tokio::test]
async fn pending_unverified_certificates_cap_pauses_untrusted_formal_claims_only() {
    let central = |c: &mut EdgeConfig| c.central_members = ["member-2".to_owned()].into();
    let rig = rig_with(EdgeHooks::default(), central).await;
    let (untrusted, trusted_center) = (rig.node(1).await, rig.node(2).await);
    let capacity = CapacityReport {
        configured_slots: 2,
        effective_slots: 2,
        active_slots: 0,
        available_slots: 2,
        capabilities: ["lean4:l1".to_owned(), DRAFT_CAPABILITY.to_owned()].into(),
        toolchains: [TOOLCHAIN.to_owned()].into(),
        private_packs: false,
        capacity_reason: "ok".into(),
    };
    let (heartbeat, accepted) = untrusted.heartbeat_report(false, Some(&capacity)).await;
    assert_eq!(heartbeat.0, 200);
    assert_eq!(accepted.as_deref(), Some(ACCEPT_CAPACITY_REPORT_VALUE));
    let plain = kproof(100);

    // 1. Untrusted member-1 uploads 4 unverified certificates (without center review).
    fill_pending_certificates(&rig, &untrusted).await;
    rig.enqueue("u4");
    assert_eq!(rig.store.pending_certificates("member-1"), Ok(4));

    // 5th formal claim from untrusted member-1 MUST be paused (MAX_PENDING_CERTS_PER_MEMBER = 4).
    assert_eq!(untrusted.claim_for(1, "lean4:l1").await.0, 204);
    assert!(rig.metrics.formal_limited("member-1"));

    // Drafts remain available for member-1.
    let draft = lean_payload("u-draft", DRAFT_CAPABILITY, GOOD);
    rig.enqueue_as(draft, JobSchedule::default());
    assert_eq!(untrusted.claim_for(5, DRAFT_CAPABILITY).await.0, 200);
    assert!(rig.metrics.formal_limited("member-1"));
    let (heartbeat, _) = untrusted.heartbeat_report(false, Some(&capacity)).await;
    assert_eq!(heartbeat.0, 200);
    assert!(rig.metrics.formal_limited("member-1"));

    // 2. Trusted central member-2 is NEVER capped even past 4 pending unverified certs.
    for n in 0..5 {
        rig.enqueue(&format!("c{n}"));
    }
    for _ in 0..5 {
        let lease = trusted_center.begin().await;
        let pass = uploaded(&plain, &plain, BlobEncoding::Identity);
        let answer = trusted_center
            .submit(&lease, pass, &[(PART_KPROOF, &plain)])
            .await;
        assert_eq!(answer.0, 200, "{:?}", code(&answer));
    }
    assert_eq!(rig.store.pending_certificates("member-2"), Ok(5));
}

fn settle_passed(rig: &Rig, lease_id: &str) {
    let real = rig.store.find_lease(lease_id).unwrap().unwrap().lease;
    let job = rig.store.job("L1", &real.request_id).unwrap().unwrap();
    let receipt = Receipt::from_request_and_lease(
        &job.request,
        &real.execution_lease(),
        Outcome::Passed,
        None,
        true,
        None,
    );
    let verdict = Verdict::Signed(signer(&rig.dir).sign(&receipt).unwrap());
    rig.store
        .complete(&real.lease_ref(), &real.worker_id, verdict, now_ms())
        .unwrap();
}

#[tokio::test]
async fn adaptive_donor_pending_cert_cap_4_quadrants_and_first_offense_breaker() {
    async fn register_32core(rig: &Rig, number: u8) -> Node<'_> {
        let node = rig.stranger(number, "trusted_verifier");
        let mut hb = heartbeat(&node.worker_id, true);
        hb.profile.as_mut().unwrap().cpu_logical_cores = 32;
        assert_eq!(node.json(PATH_HEARTBEAT, &hb).await.0, 200);
        node
    }

    let rig = rig().await;
    let plain = kproof(100);

    // Quadrant 1: Brand-new 32-core Sybil (0 verified accepted certs) stays pinned at 4.
    let donor = register_32core(&rig, 1).await;
    for n in 0..5 {
        rig.enqueue(&format!("syb-{n}"));
    }
    let mut syb_leases = Vec::new();
    for _ in 0..4 {
        let lease = donor.begin().await;
        let pass = uploaded(&plain, &plain, BlobEncoding::Identity);
        assert_eq!(
            donor.submit(&lease, pass, &[(PART_KPROOF, &plain)]).await.0,
            200
        );
        syb_leases.push(lease.lease_id);
    }
    assert_eq!(donor.claim_for(1, "lean4:l1").await.0, 204);

    // Quadrant 2: Settle those 4 + 6 more (total = 10 centrally-verified accepted formal certs).
    // Clean 32-core donor (slots = 16) MUST expand cap to `clamp(16 * 2, 4, 16) = 16`.
    for lid in &syb_leases {
        settle_passed(&rig, lid);
    }
    for n in 0..6 {
        rig.enqueue(&format!("warm-{n}"));
        let lease = donor.begin().await;
        let pass = uploaded(&plain, &plain, BlobEncoding::Identity);
        assert_eq!(
            donor.submit(&lease, pass, &[(PART_KPROOF, &plain)]).await.0,
            200
        );
        settle_passed(&rig, &lease.lease_id);
    }
    // Drain the 1 remaining queued job `syb-4` first so the queue is empty and clean.
    let extra = donor.begin().await;
    let pass = uploaded(&plain, &plain, BlobEncoding::Identity);
    assert_eq!(
        donor.submit(&extra, pass, &[(PART_KPROOF, &plain)]).await.0,
        200
    );
    settle_passed(&rig, &extra.lease_id);

    for n in 0..17 {
        rig.enqueue(&format!("burst-{n}"));
    }
    let mut burst_leases = Vec::new();
    for _ in 0..16 {
        let lease = donor.begin().await;
        let pass = uploaded(&plain, &plain, BlobEncoding::Identity);
        assert_eq!(
            donor.submit(&lease, pass, &[(PART_KPROOF, &plain)]).await.0,
            200
        );
        burst_leases.push(lease.lease_id);
    }
    assert_eq!(rig.store.pending_certificates("member-1"), Ok(16));

    // Quadrant 3: First-offense circuit-breaker — rejecting 1 forged cert immediately drops
    // the donor's cap back from 16 to 4 (even after draining pending certs down to 4).
    let bad = rig
        .store
        .find_lease(&burst_leases[0])
        .unwrap()
        .unwrap()
        .lease;
    // Only the 17th poll ends when the count falls to 15. A new claim must apply the new cap.
    let request = claim_request(&donor.worker_id, 25, "lean4:l1");
    release_during_poll(&donor, &request, || {
        rig.store
            .reject_evidence(&bad.lease_ref(), &donor.worker_id, "forged", now_ms())
            .unwrap();
    })
    .await;
    assert_eq!(rig.store.pending_certificates("member-1"), Ok(15));
    assert_eq!(donor.claim_for(1, "lean4:l1").await.0, 204);
    for lid in &burst_leases[1..12] {
        settle_passed(&rig, lid);
    }
    assert_eq!(rig.store.pending_certificates("member-1"), Ok(4));
    assert_eq!(rig.store.invalid_certificates("member-1", 0), Ok(1));
    assert_eq!(
        donor.claim_for(1, "lean4:l1").await.0,
        204,
        "first invalid cert must immediately trip circuit-breaker back to cap = 4"
    );

    // Quadrant 4: Cooldown / slow-lane member (0 invalid certs, 10 accepted certs, 32 cores,
    // but 1 unconfirmed timeout awaiting center adjudication) MUST stay pinned at cap = 4.
    let cooldown = register_32core(&rig, 2).await;
    // Drain the 2 leftover jobs (`burst-16` + rejected `burst-0`) via `cooldown` first.
    for _ in 0..2 {
        let lease = cooldown.begin().await;
        let pass = uploaded(&plain, &plain, BlobEncoding::Identity);
        assert_eq!(
            cooldown
                .submit(&lease, pass, &[(PART_KPROOF, &plain)])
                .await
                .0,
            200
        );
        settle_passed(&rig, &lease.lease_id);
    }
    for n in 0..8 {
        rig.enqueue(&format!("cd-ok-{n}"));
        let lease = cooldown.begin().await;
        let pass = uploaded(&plain, &plain, BlobEncoding::Identity);
        assert_eq!(
            cooldown
                .submit(&lease, pass, &[(PART_KPROOF, &plain)])
                .await
                .0,
            200
        );
        settle_passed(&rig, &lease.lease_id);
    }
    assert_eq!(
        rig.store
            .has_verified_accepted_certificates("member-2", 0, 10),
        Ok(true)
    );
    // Inject 1 wall-clock-elapsed unconfirmed timeout (timeout_secs = 1 -> >= 900 ms elapsed).
    let to_sched = JobSchedule {
        timeout_secs: 1,
        ..JobSchedule::default()
    };
    rig.enqueue_as(lean_payload("cd-to", "lean4:l1", GOOD), to_sched);
    let to_lease = cooldown.begin().await;
    let to_real = rig
        .store
        .find_lease(&to_lease.lease_id)
        .unwrap()
        .unwrap()
        .lease;
    rig.store
        .submit(
            pmev_store::Submission {
                lease: to_real.lease_ref(),
                worker_id: cooldown.worker_id.clone(),
                digest: sha(b"cd-timeout"),
                report: WorkerReport::InfraFault {
                    failure_class: FailureClass::Timeout,
                    detail: Some("timed out".into()),
                },
            },
            now_ms() + 1_000,
        )
        .unwrap();
    assert_eq!(
        rig.store
            .member_fault_status("member-2", 0, 5)
            .unwrap()
            .unconfirmed_timeouts,
        1
    );
    // Cooldown member may upload up to base cap 4, and MUST pause on the 5th.
    for n in 0..5 {
        rig.enqueue(&format!("cd-pend-{n}"));
    }
    for _ in 0..4 {
        let lease = cooldown.begin().await;
        let pass = uploaded(&plain, &plain, BlobEncoding::Identity);
        assert_eq!(
            cooldown
                .submit(&lease, pass, &[(PART_KPROOF, &plain)])
                .await
                .0,
            200
        );
    }
    assert_eq!(rig.store.pending_certificates("member-2"), Ok(4));
    assert_eq!(
        cooldown.claim_for(1, "lean4:l1").await.0,
        204,
        "member in cooldown watch must NOT receive adaptive expansion"
    );
}

#[tokio::test]
async fn floods_are_slowed_down_per_node_and_per_source() {
    let rig = rig_with(EdgeHooks::default(), |c| c.worker_per_minute = 6).await;
    let (one, two) = (rig.stranger(1, "verifier"), rig.stranger(2, "verifier"));
    for _ in 0..3 {
        assert_eq!(one.heartbeat(true).await.0, 200);
    }
    let response = rig
        .http
        .post(format!("http://{}{PATH_HEARTBEAT}", rig.address))
        .bearer_auth(&one.token)
        .body(heartbeat(&one.worker_id, false).encode().unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 503);
    let wait: u64 = response.headers()["retry-after"]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!((1..=11).contains(&wait), "{wait}");
    assert_eq!(two.heartbeat(true).await.0, 200);

    // Guessing tokens is limited before the Host is asked.
    let rig = rig_with(EdgeHooks::default(), |c| c.source_per_minute = 12).await;
    let mut guess = rig.stranger(1, "verifier");
    rig.members.known.lock().unwrap().clear();
    for n in 0..10 {
        guess.token = format!("pmt_guess{n}");
        let expected = if n < 3 { 401 } else { 503 };
        assert_eq!(guess.heartbeat(false).await.0, expected);
    }
    assert_eq!(rig.members.calls.load(Ordering::SeqCst), 3);
}

struct Bell(AtomicUsize);

impl FinalReview for Bell {
    fn notify(&self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

fn allocation_failure() -> EdgeResult {
    EdgeResult::InfraFault(InfraFaultReport {
        failure_class: FailureClass::ResourceLimit,
        detail: Some("Lean reported memory exhaustion".into()),
    })
}

fn memory_max(peak_rss_mb: u32) -> EdgeResult {
    EdgeResult::OomExceededTier(OomReport {
        trigger: OomTrigger::MemoryMax,
        peak_rss_mb,
        peak_zram_mb: 0,
        samples: vec![MemorySample {
            at_ms: 1,
            rss_mb: peak_rss_mb,
        }],
    })
}

async fn resource_rig() -> Rig {
    let rig = rig_with(EdgeHooks::default(), |c| {
        c.central_members = ["member-3".to_owned()].into();
    })
    .await;
    assert_eq!(rig.node(3).await.claim_for(1, "lean4:l1").await.0, 204);
    rig
}

#[tokio::test]
async fn resource_check_cannot_reserve_a_job_for_its_submitter() {
    let rig = resource_rig().await;
    let (edge, other, center) = (rig.node(1).await, rig.node(2).await, rig.node(3).await);
    for (id, report) in [
        ("legacy", memory_max(5000)),
        ("modern", allocation_failure()),
    ] {
        let mut payload = lean_payload(id, "lean4:l1", GOOD);
        payload.submitter_member_id = Some("MEMBER-3".into());
        rig.enqueue_as(payload, JobSchedule::default());
        assert_eq!(edge.submit(&edge.begin().await, report, &[]).await.0, 200);
        assert_eq!(center.claim_for(1, "lean4:l1").await.0, 204);
        let lease = other.begin().await;
        assert_eq!(rig.behind(&lease).0, id);
        let plain = kproof(100);
        let pass = uploaded(&plain, &plain, BlobEncoding::Identity);
        assert_eq!(
            other.submit(&lease, pass, &[(PART_KPROOF, &plain)]).await.0,
            200
        );
        assert_eq!(rig.state(id), InternalJobState::VerifyingCentral);
    }
}

#[tokio::test]
async fn resource_check_leaves_a_second_rejection_vote_to_an_independent_member() {
    let rig = resource_rig().await;
    let (edge, other, center) = (rig.node(1).await, rig.node(2).await, rig.node(3).await);
    for (id, report) in [
        ("legacy", memory_max(5000)),
        ("modern", allocation_failure()),
    ] {
        rig.enqueue(id);
        assert_eq!(edge.submit(&edge.begin().await, report, &[]).await.0, 200);
        let check = center.begin().await;
        assert_eq!(
            center.submit(&check, failed("type mismatch"), &[]).await.0,
            200
        );
        assert_eq!(rig.state(id), InternalJobState::Queued);
        assert_eq!(center.claim_for(1, "lean4:l1").await.0, 204);
        let vote = other.begin().await;
        assert_eq!(rig.behind(&vote).0, id);
        assert_eq!(
            other.submit(&vote, failed("type mismatch"), &[]).await.0,
            200
        );
        rig.until(id, InternalJobState::Completed).await;
        let view = rig.store.job_status("L1", id).unwrap().unwrap().view;
        let receipt: Value = serde_json::from_str(&view.signed.unwrap().payload).unwrap();
        assert_eq!(receipt["failure_class"], "proof_rejected");
    }
}

#[tokio::test]
async fn resource_check_allows_a_t2_edge_after_center_promotion() {
    let rig = resource_rig().await;
    let (edge, center) = (rig.node(1).await, rig.node(3).await);
    let large = rig.stranger(4, "trusted_verifier");
    let mut hello = heartbeat(&large.worker_id, true);
    let profile = hello.profile.as_mut().unwrap();
    profile.memory_tier = MemoryTier::T2_32G;
    profile.total_ram_mb = 32_768;
    profile.sandbox_cap_ram_mb = 16_384;
    assert_eq!(large.json(PATH_HEARTBEAT, &hello).await.0, 200);
    for (id, report, attempts) in [
        ("legacy", memory_max(5000), 0),
        ("modern", allocation_failure(), 1),
    ] {
        rig.enqueue(id);
        assert_eq!(edge.submit(&edge.begin().await, report, &[]).await.0, 200);
        let check = center.begin().await;
        assert_eq!(center.submit(&check, memory_max(7000), &[]).await.0, 200);
        let job = rig.store.job("L1", id).unwrap().unwrap();
        assert_eq!(job.schedule.min_memory_tier, MemoryTier::T2_32G);
        assert_eq!((job.attempts, job.oom_escalations), (attempts, 1));
        let mut request = claim_request(&large.worker_id, 2, "lean4:l1");
        request.memory_tier = MemoryTier::T2_32G;
        request.free_ram_mb = 32_768;
        let reply = large.json(PATH_CLAIM, &request).await;
        assert_eq!(reply.0, 200);
        let lease = lease_of(&ClaimAssignment::decode(&reply.1).unwrap());
        assert_eq!(rig.behind(&lease).0, id);
        assert_eq!(large.start(&lease).await.0, 200);
        let plain = kproof(100);
        let pass = uploaded(&plain, &plain, BlobEncoding::Identity);
        assert_eq!(
            large.submit(&lease, pass, &[(PART_KPROOF, &plain)]).await.0,
            200
        );
    }
}

#[tokio::test]
async fn resource_faults_get_one_center_run_and_separate_signed_receipts() {
    let rig = resource_rig().await;
    let (edge, other, center) = (rig.node(1).await, rig.node(2).await, rig.node(3).await);
    for (id, report, attempts) in [
        ("legacy", memory_max(5000), 1),
        ("modern", allocation_failure(), 2),
    ] {
        rig.enqueue(id);
        let first = edge.begin().await;
        assert_eq!(edge.submit(&first, report, &[]).await.0, 200);
        assert_eq!(rig.state(id), InternalJobState::Queued);
        assert_eq!(other.claim_for(1, "lean4:l1").await.0, 204);
        let confirmation = center.begin().await;
        let reply = center
            .submit(&confirmation, allocation_failure(), &[])
            .await;
        assert_eq!(reply.0, 200);
        assert_eq!(
            SubmitResultResponse::decode(&reply.1).unwrap().disposition,
            SubmitDisposition::Accepted
        );
        rig.until(id, InternalJobState::Completed).await;
        assert_eq!(rig.store.lease_history("L1", id).unwrap().len(), 2);
        let view = rig.store.job_status("L1", id).unwrap().unwrap().view;
        assert_eq!(view.attempts, attempts);
        let signed = serde_json::to_value(view.signed.unwrap()).unwrap();
        assert!(mac_is_valid(RECEIPT, &signed));
        let receipt: Value = serde_json::from_str(signed["payload"].as_str().unwrap()).unwrap();
        assert_eq!(receipt["request_id"], id);
        assert_eq!(receipt["attempt"], attempts);
        assert_eq!(receipt["outcome"], "infra_fault");
        assert_eq!(receipt["failure_class"], "resource_limit");
    }
    rig.enqueue("repeat");
    assert_eq!(center.claim_for(1, "lean4:l1").await.0, 204);
    assert_eq!(edge.claim_for(1, "lean4:l1").await.0, 204);
    let view = rig.store.job_status("L1", "repeat").unwrap().unwrap().view;
    assert_eq!((view.attempts, view.signed), (0, None));
}

#[tokio::test]
async fn faults_and_memory_limits_go_back_to_the_queue() {
    let bell = Arc::new(Bell(AtomicUsize::new(0)));
    let hooks = EdgeHooks {
        review: Some(bell.clone()),
        ..EdgeHooks::default()
    };
    let rig = rig_with(hooks, |_| {}).await;
    let node = rig.node(1).await;
    let disposition =
        |answer: &Answer| SubmitResultResponse::decode(&answer.1).unwrap().disposition;
    rig.enqueue("fault");
    let lease = node.begin().await;
    let fault = EdgeResult::InfraFault(InfraFaultReport {
        failure_class: FailureClass::Environment,
        detail: Some("disk full".into()),
    });
    let answer = node.submit(&lease, fault, &[]).await;
    assert_eq!(disposition(&answer), SubmitDisposition::Requeued);
    let history = rig.store.lease_history("L1", "fault").unwrap();
    assert_eq!(history[0].state, LeaseState::Faulted);
    assert_eq!(history[0].reported_outcome, Some(Outcome::InfraFault));

    rig.enqueue("memory");
    let lease = loop {
        let lease = node.begin().await;
        if rig.behind(&lease).0 == "memory" {
            break lease;
        }
        // The faulted job came first. Get it out of the way.
        let plain = kproof(100);
        let pass = uploaded(&plain, &plain, BlobEncoding::Identity);
        let answer = node.submit(&lease, pass, &[(PART_KPROOF, &plain)]).await;
        assert_eq!(disposition(&answer), SubmitDisposition::VerifyingCentral);
        assert_eq!(bell.0.load(Ordering::SeqCst), 1);
    };
    let oom = EdgeResult::OomExceededTier(OomReport {
        trigger: OomTrigger::MemoryMax,
        peak_rss_mb: 7_000,
        peak_zram_mb: 0,
        samples: vec![MemorySample {
            at_ms: 1,
            rss_mb: 7_000,
        }],
    });
    let answer = node.submit(&lease, oom, &[]).await;
    assert_eq!(answer.0, 200, "{:?}", code(&answer));
    assert_eq!(disposition(&answer), SubmitDisposition::Escalated);
    // The job now needs a larger node.
    assert_eq!(node.claim_for(1, "lean4:l1").await.0, 204);
}

#[tokio::test]
async fn a_job_that_was_tried_before_works_like_a_new_one() {
    let rig = rig().await;
    let (one, two) = (rig.node(1).await, rig.node(2).await);
    rig.enqueue("r1");
    let lease = one.begin().await;
    let fault = EdgeResult::InfraFault(InfraFaultReport {
        failure_class: FailureClass::Environment,
        detail: Some("disk full".into()),
    });
    assert_eq!(one.submit(&lease, fault, &[]).await.0, 200);
    let real = |lease: &LeaseRef| {
        rig.store
            .find_lease(&lease.lease_id)
            .unwrap()
            .unwrap()
            .lease
    };

    let lease = lease_of(&two.claim().await);
    assert_eq!((lease.epoch, lease.attempt), (1, 1));
    let held = real(&lease);
    assert!(held.attempt > 1 && held.epoch > 1, "{held:?}");
    // The real numbers are no secret worth accepting.
    for (epoch, attempt) in [
        (held.epoch, 1),
        (1, held.attempt),
        (held.epoch, held.attempt),
    ] {
        let wrong = LeaseRef {
            epoch,
            attempt,
            ..lease.clone()
        };
        refused(&two.start(&wrong).await, 409, "stale_lease");
        refused(&two.renew(&wrong).await, 409, "stale_lease");
        refused(&two.decline(&wrong).await, 409, "stale_lease");
        let answer = two.submit(&wrong, failed("error: no"), &[]).await;
        refused(&answer, 409, "stale_lease");
    }
    let mut busy = decline_request(&two.worker_id, &lease);
    busy.reason = DeclineReason::HostBusy;
    assert_eq!(two.json(PATH_DECLINE, &busy).await.0, 204);

    let three = rig.node(3).await;
    let lease = lease_of(&three.claim().await);
    assert!(real(&lease).attempt > 1);
    assert_eq!(three.renew(&lease).await.0, 200);
    assert_eq!(three.start(&lease).await.0, 200);
    assert_eq!(three.renew(&lease).await.0, 200);
    let plain = kproof(100);
    let pass = uploaded(&plain, &plain, BlobEncoding::Identity);
    let answer = three.submit(&lease, pass, &[(PART_KPROOF, &plain)]).await;
    assert_eq!(answer.0, 200, "{:?}", code(&answer));
    assert_eq!(rig.state("r1"), InternalJobState::VerifyingCentral);
}

#[tokio::test]
async fn a_node_must_introduce_itself_first() {
    let rig = rig().await;
    let node = rig.stranger(1, "trusted_verifier");
    let answer = HeartbeatResponse::decode(&node.heartbeat(false).await.1).unwrap();
    assert!(answer.need_profile);
    refused(&node.claim_for(1, "lean4:l1").await, 503, "server_busy");
    let answer = HeartbeatResponse::decode(&node.heartbeat(true).await.1).unwrap();
    assert!(!answer.need_profile);
    assert_eq!(answer.prewarm_packs.len(), 1);
    let mut future = serde_json::to_value(heartbeat(&node.worker_id, false)).unwrap();
    future["protocol_version"] = json!(99);
    let answer = node
        .send(
            PATH_HEARTBEAT,
            "application/json",
            future.to_string().into(),
        )
        .await;
    refused(&answer, 426, "unsupported_version");
    refused(
        &node.send("/edge/v2/none", "text/plain", vec![]).await,
        404,
        "invalid_request",
    );
}

#[tokio::test]
async fn heartbeat_prewarm_packs_respects_legacy_32_cap_and_serves_34_to_modern_workers() {
    let rig = rig_with(EdgeHooks::default(), |edge| {
        let env = edge.environments.get_mut(ENVIRONMENT).unwrap();
        env.base_packs = (0..34)
            .map(|i| PackRef {
                pack_id: format!("mathlib-{i:04}"),
                bao_root: format!("{i:064x}"),
                size: 4096,
                r2_url: format!("https://r2.example/mathlib-{i:04}.lcas"),
                manifest_url: format!("https://r2.example/mathlib-{i:04}.ltoc"),
                manifest_size: 256,
                outboard_url: format!("https://r2.example/mathlib-{i:04}.obao"),
                dictionary_url: None,
                p2p_peers: vec![],
            })
            .collect();
    })
    .await;

    // Legacy 0.2.0 worker (profile + no modern User-Agent) must receive <= 32 packs
    // so older binaries never reject the heartbeat response.
    let legacy = rig.stranger(101, "draft_verifier");
    let mut legacy_hb = heartbeat(&legacy.worker_id, true);
    legacy_hb.profile.as_mut().unwrap().client_version = "0.2.0".into();
    let legacy_reply = legacy
        .send(
            PATH_HEARTBEAT,
            "application/json",
            legacy_hb.encode().unwrap(),
        )
        .await;
    assert_eq!(legacy_reply.0, 200);
    let legacy_decoded = HeartbeatResponse::decode(&legacy_reply.1).unwrap();
    assert_eq!(legacy_decoded.prewarm_packs.len(), LEGACY_MAX_PREWARM_PACKS);

    // Both sides of a rolling update must get the complete set.
    for (id, version) in [(102, "0.2.1"), (103, env!("CARGO_PKG_VERSION"))] {
        let modern = rig.stranger(id, "draft_verifier");
        let mut modern_hb = heartbeat(&modern.worker_id, true);
        modern_hb.profile.as_mut().unwrap().client_version = version.into();
        let modern_reply = modern
            .send(
                PATH_HEARTBEAT,
                "application/json",
                modern_hb.encode().unwrap(),
            )
            .await;
        assert_eq!(modern_reply.0, 200);
        let modern_decoded = HeartbeatResponse::decode(&modern_reply.1).unwrap();
        assert_eq!(modern_decoded.prewarm_packs.len(), 34);
        assert_eq!(modern_decoded.prewarm_packs[33].pack_id, "mathlib-0033");
    }
}

#[tokio::test]
async fn heartbeat_announces_trust_root_rotates_and_persists_across_restart() {
    use axum::extract::Path as UrlPath;
    use axum::response::IntoResponse;
    use ed25519_dalek::SigningKey;
    use pmev_cas::packfile::{
        sign_trust_root, TrustRoot, TrustRootSpec, TrustStore, BASE_NAMESPACES,
    };

    let k1 = SigningKey::from_bytes(&[11; 32]);
    let k2 = SigningKey::from_bytes(&[22; 32]);
    let make_root = |version: u64, key: &SigningKey| {
        TrustRoot::new(TrustRootSpec {
            version,
            base_keys: vec![key.verifying_key().to_bytes()],
            base_threshold: 1,
            extension_keys: Vec::new(),
            extension_threshold: 1,
            reserved_namespaces: BASE_NAMESPACES.map(str::to_owned).to_vec(),
        })
        .unwrap()
    };
    let genesis = TrustStore::new(make_root(1, &k1));
    let v2_doc = sign_trust_root(&make_root(2, &k2), &[k1, k2]).unwrap();

    // Local HTTP server serving published `v<N>.pmroot` files.
    #[derive(Default)]
    struct PublishedRoots {
        files: Mutex<HashMap<String, Vec<u8>>>,
        requests: AtomicUsize,
        polling: Notify,
        resume: Notify,
    }
    let published = Arc::new(PublishedRoots::default());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://{}/roots", listener.local_addr().unwrap());
    let app = Router::new()
        .route(
            "/roots/{name}",
            get(
                |State(roots): State<Arc<PublishedRoots>>, UrlPath(name): UrlPath<String>| async move {
                    // Hold the first background fetch past shutdown. It must not keep
                    // the database locked, regardless of network latency or retries.
                    if roots.requests.fetch_add(1, Ordering::SeqCst) == 0 {
                        roots.polling.notify_one();
                        roots.resume.notified().await;
                        return StatusCode::NOT_FOUND.into_response();
                    }
                    match roots.files.lock().unwrap().get(&name).cloned() {
                        Some(bytes) => (StatusCode::OK, bytes).into_response(),
                        None => StatusCode::NOT_FOUND.into_response(),
                    }
                },
            ),
        )
        .with_state(published.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let dir = Arc::new(TempDir::new().unwrap());
    let configure = |trust: TrustStore, url: String| {
        move |c: &mut EdgeConfig| {
            c.pack_trust = Some(trust);
            c.trust_root_base_url = Some(url);
            c.min_trust_root_version = Some(1);
            // Only the local root publisher participates in this test.
            for env in c.environments.values_mut() {
                env.base_packs.clear();
            }
        }
    };

    let old = rig_in(
        dir.clone(),
        EdgeHooks::default(),
        configure(genesis.clone(), base_url.clone()),
    )
    .await;
    tokio::time::timeout(Duration::from_secs(5), published.polling.notified())
        .await
        .expect("the background trust root poll did not start");
    let node = old.stranger(1, "trusted_verifier");

    // First heartbeat without trust_root_version: server announces v1 and base URL,
    // and marks this node as outdated without leaking trust state or setting drain.
    let mut hb = heartbeat(&node.worker_id, true);
    hb.trust_root_version = None;
    let answer = HeartbeatResponse::decode(&node.json(PATH_HEARTBEAT, &hb).await.1).unwrap();
    assert!(!answer.drain);
    assert_eq!(answer.min_trust_root_version, Some(1));
    assert_eq!(
        answer.trust_root_base_url.as_deref(),
        Some(base_url.as_str())
    );
    let metrics_text = old.rendered();
    assert!(
        metrics_text.contains("pmev_outdated_trust_root_nodes 1\n"),
        "{metrics_text}"
    );
    assert!(
        metrics_text.contains("pmev_outdated_trust_root_heartbeats_total 1\n"),
        "{metrics_text}"
    );
    assert!(!metrics_text.contains(&node.worker_id));

    // Reporting trust_root_version = 1 clears the outdated gauge.
    hb.profile = None;
    hb.trust_root_version = Some(1);
    let answer = HeartbeatResponse::decode(&node.json(PATH_HEARTBEAT, &hb).await.1).unwrap();
    assert_eq!(answer.min_trust_root_version, Some(1));
    assert!(old
        .rendered()
        .contains("pmev_outdated_trust_root_nodes 0\n"));

    // Publish v2.pmroot and trigger rotation poll on PackIndex (on a blocking thread, as `load_packs` does).
    published
        .files
        .lock()
        .unwrap()
        .insert("v2.pmroot".into(), v2_doc.clone());
    let packs = old.packs.as_ref().unwrap().clone();
    let rotated = tokio::task::spawn_blocking(move || packs.poll_trust_root())
        .await
        .unwrap();
    assert_eq!(rotated, 1);
    assert_eq!(old.packs.as_ref().unwrap().trust_root_version(), 2);
    assert_eq!(
        std::fs::read(dir.path().join("trust-roots").join("v2.pmroot")).unwrap(),
        v2_doc
    );

    // Heartbeat now announces min_trust_root_version = 2; node still on v1 counts as outdated.
    let answer = HeartbeatResponse::decode(&node.json(PATH_HEARTBEAT, &hb).await.1).unwrap();
    assert!(!answer.drain);
    assert_eq!(answer.min_trust_root_version, Some(2));
    assert_eq!(
        answer.trust_root_base_url.as_deref(),
        Some(base_url.as_str())
    );
    let metrics_text = old.rendered();
    assert!(
        metrics_text.contains("pmev_trust_root_version 2\n"),
        "{metrics_text}"
    );
    assert!(
        metrics_text.contains("pmev_outdated_trust_root_nodes 1\n"),
        "{metrics_text}"
    );

    // Restart server from the SAME genesis v1 trust store, with v2.pmroot removed from HTTP
    // so only the persisted `<state_dir>/trust-roots/v2.pmroot` file can restore v2.
    published.files.lock().unwrap().clear();
    old.shutdown().await;
    let new = rig_in(
        dir,
        EdgeHooks::default(),
        configure(genesis, base_url.clone()),
    )
    .await;
    published.resume.notify_one();
    assert_eq!(new.packs.as_ref().unwrap().trust_root_version(), 2);
    let node = new.stranger(1, "trusted_verifier");
    let mut hb2 = heartbeat(&node.worker_id, false);
    hb2.trust_root_version = Some(2);
    let answer = HeartbeatResponse::decode(&node.json(PATH_HEARTBEAT, &hb2).await.1).unwrap();
    assert_eq!(answer.min_trust_root_version, Some(2));
    assert_eq!(
        answer.trust_root_base_url.as_deref(),
        Some(base_url.as_str())
    );
    assert!(new
        .rendered()
        .contains("pmev_outdated_trust_root_nodes 0\n"));
}

#[tokio::test]
async fn grayhat_40pct_dropper_loses_w8_cap_on_first_fault_and_is_paused_by_d33() {
    async fn register_32core(rig: &Rig, number: u8) -> Node<'_> {
        let node = rig.stranger(number, "trusted_verifier");
        let mut hb = heartbeat(&node.worker_id, true);
        hb.profile.as_mut().unwrap().cpu_logical_cores = 32;
        assert_eq!(node.json(PATH_HEARTBEAT, &hb).await.0, 200);
        node
    }
    fn settle_passed(rig: &Rig, lease_id: &str) {
        let real = rig.store.find_lease(lease_id).unwrap().unwrap().lease;
        let job = rig.store.job("L1", &real.request_id).unwrap().unwrap();
        let receipt = Receipt::from_request_and_lease(
            &job.request,
            &real.execution_lease(),
            Outcome::Passed,
            None,
            true,
            None,
        );
        let verdict = Verdict::Signed(signer(&rig.dir).sign(&receipt).unwrap());
        rig.store
            .complete(&real.lease_ref(), &real.worker_id, verdict, now_ms())
            .unwrap();
    }

    let rig = rig().await;
    let plain = kproof(100);
    let gray = register_32core(&rig, 1).await;
    let honest = rig.node(2).await;

    // 1. Warm gray-hat 32-core donor with 10 clean passes so it initially earns W8 cap = 16.
    for n in 0..10 {
        rig.enqueue(&format!("gh-warm-{n}"));
        let lease = gray.begin().await;
        let pass = uploaded(&plain, &plain, BlobEncoding::Identity);
        assert_eq!(
            gray.submit(&lease, pass, &[(PART_KPROOF, &plain)]).await.0,
            200
        );
        settle_passed(&rig, &lease.lease_id);
    }

    // 2. First countable fault (`faults = 1 < 5`): MUST immediately revoke W8 cap back to 4
    //    without banning formal claims below 4 pending certs.
    rig.enqueue("gh-fault-0");
    let f0 = gray.begin().await;
    let fault = EdgeResult::InfraFault(InfraFaultReport {
        failure_class: FailureClass::Environment,
        detail: None,
    });
    assert_eq!(gray.submit(&f0, fault, &[]).await.0, 200);

    for n in 0..5 {
        rig.enqueue(&format!("gh-pend-{n}"));
    }
    let mut pend_ids = Vec::new();
    for _ in 0..4 {
        let lease = gray.begin().await;
        let pass = uploaded(&plain, &plain, BlobEncoding::Identity);
        assert_eq!(
            gray.submit(&lease, pass, &[(PART_KPROOF, &plain)]).await.0,
            200
        );
        pend_ids.push(lease.lease_id);
    }
    assert_eq!(rig.store.pending_certificates("member-1"), Ok(4));
    assert_eq!(
        gray.claim_for(1, "lean4:l1").await.0,
        204,
        "1st countable fault must immediately strip W8 adaptive cap back to 4"
    );
    for lid in &pend_ids {
        settle_passed(&rig, lid);
    }

    // 3. Push gray-hat from 1/15 to 6/20 (30.0% fault rate: strictly inside the 25%..50% band
    //    that escaped the old >=50% threshold) -> hardened D33 MUST pause formal work!
    for k in 1..=4 {
        rig.enqueue(&format!("gh-fault-{k}"));
        let fk = gray.begin().await;
        let fault = EdgeResult::InfraFault(InfraFaultReport {
            failure_class: FailureClass::Environment,
            detail: None,
        });
        assert_eq!(gray.submit(&fk, fault, &[]).await.0, 200);
    }
    let recent = rig.store.member_faults("member-1", 0).unwrap();
    assert_eq!(recent.faults, 5);
    assert!(
        recent.faults * 4 > recent.runs && recent.faults * 2 < recent.runs,
        "must sit strictly in the 25%..50% gray-hat band: {recent:?}"
    );
    rig.enqueue("gh-after-ban");
    assert_eq!(
        gray.claim_for(1, "lean4:l1").await.0,
        204,
        "gray-hat in 25%..50% fault band MUST be paused by hardened D33"
    );

    // 4. Honest co-located worker (`member-2`) with 1 transient fault (<5) suffers 0 false ban.
    let hf = honest.begin().await;
    let fault = EdgeResult::InfraFault(InfraFaultReport {
        failure_class: FailureClass::Environment,
        detail: None,
    });
    assert_eq!(honest.submit(&hf, fault, &[]).await.0, 200);
    rig.enqueue("honest-still-ok");
    assert_eq!(
        honest.claim_for(1, "lean4:l1").await.0,
        200,
        "honest worker with 1 transient fault must continue receiving formal work"
    );
}

#[tokio::test]
async fn unstarted_submit_has_no_vault_db_or_scheduler_side_effects() {
    let central = |c: &mut EdgeConfig| c.central_members = ["member-9".to_owned()].into();
    let rig = rig_with(EdgeHooks::default(), central).await;
    let attacker = rig.node(1).await;
    let helper = rig.node(2).await;
    let center = rig.node(9).await;
    // Register central worker availability so `scheduler.center_can_run` is true.
    assert_eq!(center.claim_for(1, "lean4:l1").await.0, 204);

    // 1. Unstarted KproofUploaded MUST return 409 not_started WITHOUT writing to Vault.
    rig.enqueue("vault-guard");
    let unstarted = lease_of(&attacker.claim().await);
    let plain = kproof(200_000);
    let pass = uploaded(&plain, &plain, BlobEncoding::Identity);
    refused(
        &attacker
            .submit(&unstarted, pass.clone(), &[(PART_KPROOF, &plain)])
            .await,
        409,
        "not_started",
    );
    assert!(
        rig.vault.read(&sha(&plain)).is_err(),
        "unstarted submit must not persist kproof into Vault"
    );
    assert_eq!(rig.staged(), 0);

    // 2. Unstarted Failed MUST return 409 not_started WITHOUT flipping `center_confirms = 1`.
    refused(
        &attacker
            .submit(&unstarted, failed("unstarted-fail"), &[])
            .await,
        409,
        "not_started",
    );

    // 3. Unstarted OomExceededTier MUST return 409 not_started WITHOUT setting `held_back`.
    let oom = EdgeResult::OomExceededTier(OomReport {
        trigger: OomTrigger::MemoryMax,
        peak_rss_mb: 7_000,
        peak_zram_mb: 0,
        samples: vec![MemorySample {
            at_ms: 1,
            rss_mb: 7_000,
        }],
    });
    refused(
        &attacker.submit(&unstarted, oom, &[]).await,
        409,
        "not_started",
    );
    // Decline unstarted lease (204): job MUST be immediately claimable by `helper` (no 30s held_back).
    assert_eq!(attacker.decline(&unstarted).await.0, 204);
    let helper_lease = lease_of(&helper.claim().await);
    assert_eq!(rig.behind(&helper_lease).0, "vault-guard");

    // Submit two started failures directly to the store (which reads `jobs.center_confirms`
    // without touching HTTP `should_ask_center`): must settle as `NeedsReceipt`, proving
    // the earlier unstarted HTTP `Failed` did NOT flip `jobs.center_confirms = 1`.
    assert_eq!(helper.start(&helper_lease).await.0, 200);
    let real_helper = rig
        .store
        .find_lease(&helper_lease.lease_id)
        .unwrap()
        .unwrap()
        .lease;
    let store_fail = WorkerReport::Failed {
        detail: "real-fail".into(),
        confirmations: 2,
    };
    let s1 = rig
        .store
        .submit(
            pmev_store::Submission {
                lease: real_helper.lease_ref(),
                worker_id: helper.worker_id.clone(),
                digest: sha(b"s1"),
                report: store_fail.clone(),
            },
            now_ms(),
        )
        .unwrap();
    assert_eq!(s1.outcome, pmev_store::SubmitOutcome::AwaitingConfirmation);
    let other = rig.node(3).await;
    let other_lease = other.begin().await;
    let real_other = rig
        .store
        .find_lease(&other_lease.lease_id)
        .unwrap()
        .unwrap()
        .lease;
    let s2 = rig
        .store
        .submit(
            pmev_store::Submission {
                lease: real_other.lease_ref(),
                worker_id: other.worker_id.clone(),
                digest: sha(b"s2"),
                report: store_fail.clone(),
            },
            now_ms(),
        )
        .unwrap();
    assert_eq!(
        s2.outcome,
        pmev_store::SubmitOutcome::NeedsReceipt {
            outcome: Outcome::Failed,
            failure_class: FailureClass::ProofRejected,
        },
        "unstarted HTTP Failed must not flip jobs.center_confirms = 1"
    );

    // 4. Started lease with a malformed/unexpected multipart attachment for `Failed` or
    //    `OomExceededTier` MUST fail in `receive_attachments` WITHOUT mutating
    //    `center_confirms` or `held_back`.
    rig.enqueue("aborted-multipart");
    let started_bad = attacker.begin().await;
    refused(
        &attacker
            .submit(&started_bad, failed("aborted-fail"), &[("extra", b"junk")])
            .await,
        400,
        "invalid_request",
    );
    let oom_aborted = EdgeResult::OomExceededTier(OomReport {
        trigger: OomTrigger::MemoryMax,
        peak_rss_mb: 7_000,
        peak_zram_mb: 0,
        samples: vec![MemorySample {
            at_ms: 1,
            rss_mb: 7_000,
        }],
    });
    refused(
        &attacker
            .submit(&started_bad, oom_aborted, &[("extra", b"junk")])
            .await,
        400,
        "invalid_request",
    );
    // Submit valid `Failed` directly to store for `attacker` then claim with `helper`:
    // immediate claim proves no 30s `held_back` was inserted, and 2nd store failure
    // returning `NeedsReceipt` proves `center_confirms` stayed 0.
    let real_bad = rig
        .store
        .find_lease(&started_bad.lease_id)
        .unwrap()
        .unwrap()
        .lease;
    let b1 = rig
        .store
        .submit(
            pmev_store::Submission {
                lease: real_bad.lease_ref(),
                worker_id: attacker.worker_id.clone(),
                digest: sha(b"b1"),
                report: store_fail.clone(),
            },
            now_ms(),
        )
        .unwrap();
    assert_eq!(b1.outcome, pmev_store::SubmitOutcome::AwaitingConfirmation);
    let helper_lease2 = lease_of(&helper.claim().await);
    assert_eq!(rig.behind(&helper_lease2).0, "aborted-multipart");
    assert_eq!(helper.start(&helper_lease2).await.0, 200);
    let real_helper2 = rig
        .store
        .find_lease(&helper_lease2.lease_id)
        .unwrap()
        .unwrap()
        .lease;
    let b2 = rig
        .store
        .submit(
            pmev_store::Submission {
                lease: real_helper2.lease_ref(),
                worker_id: helper.worker_id.clone(),
                digest: sha(b"b2"),
                report: store_fail,
            },
            now_ms(),
        )
        .unwrap();
    assert_eq!(
        b2.outcome,
        pmev_store::SubmitOutcome::NeedsReceipt {
            outcome: Outcome::Failed,
            failure_class: FailureClass::ProofRejected,
        },
        "aborted multipart Failed must not flip jobs.center_confirms = 1"
    );

    // 5. Started lease whose submit fails as stale MUST leave zero orphan files in Vault.
    rig.enqueue("expire-cleanup");
    let started = attacker.begin().await;
    let orphan = kproof(150_000);
    let orphan_pass = uploaded(&orphan, &orphan, BlobEncoding::Identity);
    rig.store.reap_expired(now_ms() + 3_600_000, 10).unwrap();
    refused(
        &attacker
            .submit(&started, orphan_pass, &[(PART_KPROOF, &orphan)])
            .await,
        409,
        "stale_lease",
    );
    assert!(
        rig.vault.read(&sha(&orphan)).is_err(),
        "stale/failed commit must not leave orphan kproof in Vault"
    );
}

#[tokio::test]
async fn central_member_keeps_formal_claims_past_invalid_certificate_threshold() {
    let central = |c: &mut EdgeConfig| c.central_members = ["member-1".to_owned()].into();
    let rig = rig_with(EdgeHooks::default(), central).await;
    let center = rig.node(1).await;
    for n in 0..4 {
        rig.enqueue(&format!("c{n}"));
    }
    let plain = kproof(100);
    for _ in 0..3 {
        let lease = center.begin().await;
        let pass = uploaded(&plain, &plain, BlobEncoding::Identity);
        let answer = center.submit(&lease, pass, &[(PART_KPROOF, &plain)]).await;
        assert_eq!(answer.0, 200, "{:?}", code(&answer));
        let real = rig
            .store
            .find_lease(&lease.lease_id)
            .unwrap()
            .unwrap()
            .lease;
        rig.store
            .reject_evidence(&real.lease_ref(), &center.worker_id, "bad-file", now_ms())
            .unwrap();
    }
    assert_eq!(rig.store.invalid_certificates("member-1", 0), Ok(3));
    // Central member MUST NOT be locked out of formal claims after 3 invalid certificates.
    assert_eq!(center.claim_for(5, "lean4:l1").await.0, 200);
}
