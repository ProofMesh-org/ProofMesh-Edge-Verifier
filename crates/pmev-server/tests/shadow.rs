//! The shadow relay between a client that behaves like the Host and two verifiers.
//! The previous verifier is always a local fake, the new one a fake or our server.

mod common;

use axum::body::{to_bytes, Body};
use axum::extract::State;
use axum::http::{Request as HttpRequest, Response};
use axum::Router;
use common::*;
use hmac::{Hmac, Mac};
use pmev_contract::pm_v1::{FailureClass, Outcome, Receipt};
use pmev_server::app::lane_signer;
use pmev_server::now_ms;
use pmev_server::shadow::{self, Class, Gate, Report, ShadowConfig, ShadowServer};
use pmev_store::{Verdict, WorkerReport};
use serde_json::{json, Value};
use sha2::Sha256;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;

const OLD_TOKEN: &str = "shadow-old-submit-token-0123456789ab";
const OLD_KEY: &str = "shadow-old-receipt-key-0123456789abc";
const PASSED: (&str, Option<&str>) = ("passed", None);
const REJECTED: (&str, Option<&str>) = ("failed", Some("proof_rejected"));
const TIMEOUT: (&str, Option<&str>) = ("infra_fault", Some("timeout"));

/// What a fake verifier does wrong.
#[derive(Clone, Copy, PartialEq)]
enum Fault {
    None,
    Status(u16),
    Hang,
    Forged,
    LostJobs,
    OtherWorker,
    OtherRequest,
    Oversized,
    Padded(usize),
}

struct FakeState {
    token: &'static str,
    key: &'static str,
    fault: Mutex<Fault>,
    verdict: Mutex<(&'static str, Option<&'static str>)>,
    jobs: Mutex<HashMap<String, Value>>,
    /// Path, all headers and body of every request.
    seen: Mutex<Vec<(String, String, String)>>,
}

struct Fake {
    address: SocketAddr,
    state: Arc<FakeState>,
    task: JoinHandle<()>,
}

impl Fake {
    async fn start(token: &'static str, key: &'static str) -> Self {
        let state = Arc::new(FakeState {
            token,
            key,
            fault: Mutex::new(Fault::None),
            verdict: Mutex::new(PASSED),
            jobs: Mutex::default(),
            seen: Mutex::default(),
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let app = Router::new().fallback(fake).with_state(state.clone());
        let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Self {
            address,
            state,
            task,
        }
    }

    async fn old() -> Self {
        Self::start(OLD_TOKEN, OLD_KEY).await
    }

    async fn new() -> Self {
        Self::start(SUBMIT, RECEIPT).await
    }

    fn fail(&self, fault: Fault) {
        *self.state.fault.lock().unwrap() = fault;
    }

    fn decide(&self, verdict: (&'static str, Option<&'static str>)) {
        *self.state.verdict.lock().unwrap() = verdict;
    }

    fn seen(&self, path: &str) -> usize {
        let seen = self.state.seen.lock().unwrap();
        seen.iter().filter(|(p, _, _)| p == path).count()
    }
}

async fn fake(State(state): State<Arc<FakeState>>, request: HttpRequest<Body>) -> Response<Body> {
    let (head, body) = request.into_parts();
    let path = head.uri.path().to_owned();
    let body = to_bytes(body, usize::MAX).await.unwrap();
    let text = String::from_utf8_lossy(&body).into_owned();
    let headers = format!("{:?}", head.headers);
    state
        .seen
        .lock()
        .unwrap()
        .push((path.clone(), headers, text));
    let fault = *state.fault.lock().unwrap();
    if fault == Fault::Hang {
        std::future::pending::<()>().await;
    }
    let authorized = head
        .headers
        .get("authorization")
        .is_some_and(|value| value == &format!("Bearer {}", state.token));
    let (status, answer) = match (path.as_str(), fault) {
        (_, Fault::Status(status)) => (status, error("scripted")),
        (_, Fault::Oversized) => (200, json!("x".repeat(300_000))),
        ("/healthz", Fault::Padded(_)) => (200, json!({ "ok": true })),
        _ if !authorized => (401, error("unauthorized")),
        ("/v1/enqueue-lean", _) => state.enqueue(&body),
        ("/v1/enqueue", Fault::Padded(_)) => (422, error("lean_payload_required")),
        ("/v1/status", _) => state.status(&body, fault),
        ("/v1/stats", Fault::Padded(_)) => (
            200,
            json!({
                "total_workers": 1, "online_workers": 1, "workers": [{"worker_id": "worker-1"}]
            }),
        ),
        ("/v1/stats", _) => (200, json!({ "queue_depth": 7 })),
        _ => (404, error("not_found")),
    };
    // Odd spacing shows whether the relay passes the bytes on as they are.
    let answer = format!(" {answer}\n");
    let body = if let Fault::Padded(size) = fault {
        // Valid JSON at an exact byte boundary, without a Content-Length hint.
        let padding = " ".repeat(size - answer.len());
        Body::from_stream(futures_util::stream::iter([
            Ok::<_, std::convert::Infallible>(answer),
            Ok(padding),
        ]))
    } else {
        Body::from(answer)
    };
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .header("x-pm-signature-kid", "old-kid")
        .header("x-internal", "1")
        .body(body)
        .unwrap()
}

impl FakeState {
    fn enqueue(&self, body: &[u8]) -> (u16, Value) {
        let body: Value = serde_json::from_slice(body).unwrap();
        let id = body["request"]["request_id"].as_str().unwrap().to_owned();
        let mut jobs = self.jobs.lock().unwrap();
        let status = match jobs.get(&id) {
            Some(known) if *known != body["request"] => return (409, error("request_conflict")),
            Some(_) => "replayed",
            None => "enqueued",
        };
        jobs.insert(id.clone(), body["request"].clone());
        (200, json!({ "status": status, "request_id": id }))
    }

    fn status(&self, body: &[u8], fault: Fault) -> (u16, Value) {
        let body: Value = serde_json::from_slice(body).unwrap();
        let jobs = self.jobs.lock().unwrap();
        let Some(request) = jobs.get(body["request_id"].as_str().unwrap()) else {
            return (404, error("not_found"));
        };
        if fault == Fault::LostJobs {
            return (404, error("not_found"));
        }
        let mut request = request.clone();
        if fault == Fault::OtherRequest {
            request["delivery_id"] = json!("delivery-2");
        }
        let (outcome, failure) = *self.verdict.lock().unwrap();
        let mut receipt = request.clone();
        for (name, value) in [
            ("lease_id", json!("lease-00000000000000a1")),
            (
                "worker_id",
                json!(if fault == Fault::OtherWorker {
                    "stranger"
                } else {
                    "trusted"
                }),
            ),
            ("epoch", json!(1)),
            ("attempt", json!(1)),
            ("outcome", json!(outcome)),
            ("failure_class", json!(failure)),
            ("trusted", json!(true)),
            ("detail", json!("detail-of-the-verdict")),
        ] {
            receipt[name] = value;
        }
        let payload = receipt.to_string();
        let key = if fault == Fault::Forged {
            "another key"
        } else {
            self.key
        };
        let mut mac = Hmac::<Sha256>::new_from_slice(key.as_bytes()).unwrap();
        mac.update(b"pm-verifier-v1\n");
        mac.update(payload.as_bytes());
        let mac = hex::encode(mac.finalize().into_bytes());
        let view = json!({
            "request": request, "state": "completed", "attempts": 1,
            "signed": { "payload": payload, "mac": mac },
        });
        (200, view)
    }
}

fn shadow_vars(state: &Path, old: SocketAddr, new: SocketAddr) -> Vars {
    [
        ("PM_SHADOW_STATE", state.to_str().unwrap().to_owned()),
        ("PM_SHADOW_LANES", "L1".into()),
        ("PM_SHADOW_L1_BIND", "127.0.0.1:0".into()),
        ("PM_SHADOW_L1_PRIMARY_URL", format!("http://{old}")),
        ("PM_SHADOW_L1_CANDIDATE_URL", format!("http://{new}")),
        ("PM_SHADOW_L1_SUBMIT_TOKEN", OLD_TOKEN.into()),
        ("PM_SHADOW_L1_CANDIDATE_TOKEN", SUBMIT.into()),
        ("PM_SHADOW_L1_PRIMARY_RECEIPT_KEYS", OLD_KEY.into()),
        ("PM_SHADOW_L1_CANDIDATE_RECEIPT_KEYS", RECEIPT.into()),
    ]
    .map(|(key, value)| (key.to_owned(), value))
    .into()
}

fn shadow_config(vars: &Vars) -> ShadowConfig {
    let mut config = ShadowConfig::load(&|name| Ok(vars.get(name).cloned())).unwrap();
    config.first_poll = Duration::from_millis(20);
    config
}

struct Shadow {
    server: ShadowServer,
    stop: watch::Sender<bool>,
    host: Host,
}

impl Shadow {
    async fn start(config: ShadowConfig) -> Self {
        let (stop, shutdown) = watch::channel(false);
        let server = shadow::start(config, shutdown).await.unwrap();
        let host = Host::new(server.address("L1").unwrap(), OLD_TOKEN);
        Self { server, stop, host }
    }

    async fn between(state: &Path, old: &Fake, new: &Fake) -> Self {
        Self::start(shadow_config(&shadow_vars(state, old.address, new.address))).await
    }

    /// Submit and read the verdict, as the Host does.
    async fn job(&self, id: &str) -> Value {
        let (status, _) = self.host.enqueue(&payload(id)).await;
        assert_eq!(status, 200);
        let (status, view) = self.host.status(id).await;
        assert_eq!(status, 200);
        view
    }

    async fn stop(self) {
        self.stop.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(20), self.server.wait())
            .await
            .expect("shutdown takes too long");
    }
}

async fn report(state: &Path, done: impl Fn(&Report) -> bool) -> Report {
    let started = Instant::now();
    loop {
        let report = Report::read(state).unwrap();
        if done(&report) {
            return report;
        }
        assert!(started.elapsed() < Duration::from_secs(20), "{report:?}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn cli_report(state: &Path, args: &[&str]) -> (i32, Value) {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_pmev-shadow"))
        .arg("report")
        .arg(state)
        .args(args)
        .output()
        .unwrap();
    let code = output.status.code().expect("report exits with a code");
    let value = serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "report JSON is invalid: {error}: {}",
            String::from_utf8_lossy(&output.stdout)
        )
    });
    (code, value)
}

fn kinds(report: &Report, scope: &str) -> Vec<(String, String, u64)> {
    let tallies = report.tallies.iter().filter(|tally| tally.scope == scope);
    tallies
        .map(|tally| (tally.class.clone(), tally.kind.clone(), tally.count))
        .collect()
}

#[tokio::test]
async fn the_host_gets_the_bytes_of_the_previous_verifier_and_both_sides_agree() {
    let dir = tempfile::tempdir().unwrap();
    let (old, new) = (Fake::old().await, Fake::new().await);
    let shadow = Shadow::between(dir.path(), &old, &new).await;

    let view = shadow.job("req-1").await;
    assert!(mac_is_valid(OLD_KEY, &view["signed"]));
    let direct = Host::new(old.address, OLD_TOKEN);
    let body = json!({ "request_id": "req-1" }).to_string().into_bytes();
    assert_eq!(
        shadow.host.post_bytes("/v1/status", body.clone()).await,
        direct.post_bytes("/v1/status", body).await
    );
    let (status, stats) = shadow.host.get("/v1/stats").await;
    assert_eq!((status, stats.as_str()), (200, " {\"queue_depth\":7}\n"));
    assert_eq!(new.seen("/v1/stats"), 0);

    // Only headers with a meaning to the Host are relayed.
    let raw = raw(
        shadow.server.address("L1").unwrap(),
        format!("GET /v1/stats HTTP/1.1\r\nhost: v\r\nconnection: close\r\nauthorization: Bearer {OLD_TOKEN}\r\n\r\n").as_bytes(),
    )
    .await;
    assert!(raw.contains("x-pm-signature-kid: old-kid"), "{raw}");
    assert!(!raw.contains("x-internal"), "{raw}");

    let (status, reply) = shadow.host.enqueue(&payload("req-1")).await;
    assert_eq!((status, &reply["status"]), (200, &json!("replayed")));
    let mut changed = payload("req-1");
    changed["request"]["work_version"] = json!(2);
    let conflict = shadow.host.enqueue(&changed).await;
    assert_eq!(conflict, (409, error("request_conflict")));

    let report = report(dir.path(), |r| {
        r.compared() == 1 && r.count("submission", Class::Match) == 3
    })
    .await;
    assert_eq!(report.gate(1), Gate::Passed);
    assert_eq!(report.gate(2), Gate::Insufficient);
    assert_eq!(report.not_compared(), 0);
    shadow.stop().await;
}

#[tokio::test]
async fn only_primary_stats_use_the_host_pool_response_limit() {
    let dir = tempfile::tempdir().unwrap();
    let (old, new) = (Fake::old().await, Fake::new().await);
    let shadow = Shadow::between(dir.path(), &old, &new).await;
    let direct = Host::new(old.address, OLD_TOKEN);
    for size in [
        261_667, 262_143, 262_144, 262_145, 262_455, 630_451, 1_048_575, 1_048_576, 1_048_577,
    ] {
        old.fail(Fault::Padded(size));
        // The test client reads the raw reply even beyond the Host's pool limit.
        let (status, expected) = direct.get("/v1/stats").await;
        assert_eq!((status, expected.len()), (200, size));
        let (status, actual) = shadow.host.get("/v1/stats").await;
        if size <= 1_048_576 {
            assert_eq!(status, 200, "{size} bytes");
            assert!(actual == expected, "changed stats at {size} bytes");
        } else {
            assert_eq!(status, 502);
            assert_eq!(
                serde_json::from_str::<Value>(&actual).unwrap(),
                error("verifier_unavailable")
            );
        }
    }
    assert_eq!(new.seen("/v1/stats"), 0);

    let lean = payload("req-1");
    for (path, body, status) in [
        ("/v1/enqueue-lean", lean.clone(), 200),
        ("/v1/enqueue", lean["request"].clone(), 422),
        ("/v1/status", json!({ "request_id": "req-1" }), 200),
    ] {
        old.fail(Fault::Padded(262_143));
        assert_eq!(shadow.host.post(path, &body).await.0, status, "{path}");
        old.fail(Fault::Padded(262_145));
        assert_eq!(
            shadow.host.post(path, &body).await,
            (502, error("verifier_unavailable")),
            "{path}"
        );
    }
    old.fail(Fault::Padded(262_145));
    assert_eq!(shadow.host.get("/healthz").await.0, 502);
    shadow.stop().await;
}

#[tokio::test]
async fn an_absent_new_verifier_changes_nothing_for_the_host() {
    let dir = tempfile::tempdir().unwrap();
    let (old, new) = (Fake::old().await, Fake::new().await);
    new.task.abort();
    let shadow = Shadow::between(dir.path(), &old, &new).await;
    let view = shadow.job("req-1").await;
    assert!(mac_is_valid(OLD_KEY, &view["signed"]));
    let report = report(dir.path(), |r| r.not_compared() == 2).await;
    assert_eq!(
        kinds(&report, "submission"),
        [("inconclusive".into(), "candidate_unavailable".into(), 1)]
    );
    assert_eq!(
        kinds(&report, "job"),
        [("inconclusive".into(), "not_mirrored".into(), 1)]
    );
    // Nothing compared is not agreement.
    assert_eq!(report.gate(1), Gate::Insufficient);
}

#[tokio::test]
async fn a_hanging_new_verifier_fills_a_bounded_queue_only() {
    let dir = tempfile::tempdir().unwrap();
    let (old, new) = (Fake::old().await, Fake::new().await);
    new.fail(Fault::Hang);
    let mut config = shadow_config(&shadow_vars(dir.path(), old.address, new.address));
    config.queue_len = 2;
    let shadow = Shadow::start(config).await;
    let started = Instant::now();
    for n in 0..20 {
        shadow.job(&format!("req-{n}")).await;
    }
    // Far below the 15 seconds one mirrored request may take.
    assert!(started.elapsed() < Duration::from_secs(10));
    let full = |r: &Report| {
        let tally = r.tallies.iter().find(|t| t.kind == "queue_full");
        tally.map_or(0, |t| t.count)
    };
    // One is being sent, two wait.
    let report = report(dir.path(), |r| full(r) >= 17).await;
    assert_eq!(full(&report), 17);
    assert_eq!(new.seen("/v1/enqueue-lean"), 1);
    shadow.stop().await;

    // The bodies are gone after a restart, and the journal says so.
    let shadow = Shadow::between(dir.path(), &old, &new).await;
    let kept = Report::read(dir.path()).unwrap();
    let lost = ("inconclusive".to_owned(), "interrupted".to_owned(), 3);
    assert!(kinds(&kept, "submission").contains(&lost), "{kept:?}");
    shadow.stop().await;
}

#[tokio::test]
async fn large_bodies_count_against_the_memory_of_the_queue() {
    let dir = tempfile::tempdir().unwrap();
    let (old, new) = (Fake::old().await, Fake::new().await);
    let mut config = shadow_config(&shadow_vars(dir.path(), old.address, new.address));
    config.queue_bytes = 8 * 1024;
    let shadow = Shadow::start(config).await;
    let big = payload_for("req-big", "lean4:l1", "env-v1", &"-".repeat(16 * 1024));
    assert_eq!(shadow.host.enqueue(&big).await.0, 200);
    shadow.job("req-small").await;
    let report = report(dir.path(), |r| r.compared() == 1).await;
    assert!(kinds(&report, "submission").contains(&(
        "inconclusive".into(),
        "queue_full".into(),
        1
    )));
}

#[tokio::test]
async fn a_changed_verdict_is_kept_across_restarts() {
    let dir = tempfile::tempdir().unwrap();
    let (old, new) = (Fake::old().await, Fake::new().await);
    old.decide(REJECTED);
    let shadow = Shadow::between(dir.path(), &old, &new).await;
    let view = shadow.job("req-1").await;
    assert!(view["signed"]["payload"]
        .as_str()
        .unwrap()
        .contains("proof_rejected"));
    report(dir.path(), |r| r.compared() == 1).await;
    shadow.stop().await;

    let shadow = Shadow::between(dir.path(), &old, &new).await;
    // Reading the verdict again does not wash the divergence away.
    new.decide(REJECTED);
    shadow.job("req-1").await;
    shadow.stop().await;
    let report = Report::read(dir.path()).unwrap();
    assert_eq!(report.gate(1), Gate::Diverged);
    let (code, cli) = cli_report(
        dir.path(),
        &[
            "--strict",
            "--min-agreements",
            "1",
            "--min-coverage",
            "100",
            "--json",
        ],
    );
    assert_eq!(code, 1);
    assert_eq!(cli["gate"], "diverged");
    assert_eq!(cli["counts"]["divergences"], 1);
    let found = &report.divergences[0];
    assert_eq!(
        (found.request_id.as_str(), found.kind.as_str()),
        ("req-1", "candidate_accepts")
    );
    assert_eq!(
        (found.primary.as_str(), found.candidate.as_str()),
        ("rejected", "passed")
    );
}

#[tokio::test]
async fn machine_faults_of_the_previous_verifier_are_expected() {
    let dir = tempfile::tempdir().unwrap();
    let (old, new) = (Fake::old().await, Fake::new().await);
    old.decide(TIMEOUT);
    let shadow = Shadow::between(dir.path(), &old, &new).await;
    shadow.job("req-1").await;
    let report = report(dir.path(), |r| r.compared() == 1).await;
    assert_eq!(
        kinds(&report, "job"),
        [("expected".into(), "primary_undecided".into(), 1)]
    );
    assert_eq!(report.gate(1), Gate::Passed);
    let (code, cli) = cli_report(
        dir.path(),
        &[
            "--strict",
            "--min-agreements",
            "1",
            "--min-coverage",
            "100",
            "--json",
        ],
    );
    assert_eq!(code, 3);
    assert_eq!(cli["gate"], "insufficient_agreements");
    assert_eq!(cli["counts"]["compared_jobs_legacy"], 1);
    assert_eq!(cli["counts"]["one_sided_undecided_jobs"], 1);
    assert_eq!(cli["coverage"]["denominator_all_jobs"], 1);
}

#[tokio::test]
async fn receipts_the_host_would_refuse_are_divergences() {
    for (fault, kind) in [
        (Fault::Forged, "candidate_receipt_signature"),
        (Fault::LostJobs, "candidate_lost_job"),
        (Fault::OtherWorker, "candidate_receipt_worker"),
        (Fault::OtherRequest, "candidate_request_binding"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let (old, new) = (Fake::old().await, Fake::new().await);
        new.fail(fault);
        let mut vars = shadow_vars(dir.path(), old.address, new.address);
        vars.insert("PM_SHADOW_L1_WORKER_ID".into(), "trusted".into());
        let shadow = Shadow::start(shadow_config(&vars)).await;
        shadow.job("req-1").await;
        let report = report(dir.path(), |r| r.compared() == 1).await;
        assert_eq!(
            kinds(&report, "job"),
            [("divergence".into(), kind.into(), 1)]
        );
        assert_eq!(report.gate(1), Gate::Diverged);
    }
}

#[tokio::test]
async fn a_failing_previous_verifier_is_not_replaced_by_the_new_one() {
    let dir = tempfile::tempdir().unwrap();
    let (old, new) = (Fake::old().await, Fake::new().await);
    let shadow = Shadow::between(dir.path(), &old, &new).await;
    // Its own 404 is passed on, and only its own.
    assert_eq!(
        shadow.host.status("unknown").await,
        (404, error("not_found"))
    );
    old.fail(Fault::Status(503));
    assert_eq!(
        shadow.host.enqueue(&payload("req-1")).await,
        (503, error("scripted"))
    );
    old.fail(Fault::Oversized);
    assert_eq!(
        shadow.host.status("req-1").await,
        (502, error("verifier_unavailable"))
    );
    old.task.abort();
    let _ = old.task.await;
    assert_eq!(
        shadow.host.enqueue(&payload("req-1")).await,
        (502, error("verifier_unavailable"))
    );
    assert_eq!(shadow.host.status("req-1").await.0, 502);
    let report = report(dir.path(), |r| {
        r.count("submission", Class::Inconclusive) == 2
    })
    .await;
    assert_eq!(kinds(&report, "submission")[0].1, "primary_unavailable");
    assert_eq!(new.seen("/v1/enqueue-lean"), 0);
}

#[tokio::test]
async fn strangers_reach_neither_verifier() {
    let dir = tempfile::tempdir().unwrap();
    let (old, new) = (Fake::old().await, Fake::new().await);
    let shadow = Shadow::between(dir.path(), &old, &new).await;
    // The token of the new verifier is no key to the old one.
    let stranger = Host::new(shadow.server.address("L1").unwrap(), SUBMIT);
    assert_eq!(
        stranger.enqueue(&payload("req-1")).await,
        (401, error("unauthorized"))
    );
    assert_eq!(stranger.get("/v1/stats").await.0, 401);
    assert_eq!(
        shadow
            .host
            .post("/v1/workers/unquarantine", &json!({}))
            .await
            .0,
        404
    );
    assert_eq!(shadow.host.get("/v1/status").await.0, 405);
    let huge = vec![b' '; 2_621_441];
    assert_eq!(
        shadow.host.post_bytes("/v1/enqueue-lean", huge).await.0,
        413
    );
    assert!(old.state.seen.lock().unwrap().is_empty());
    assert!(new.state.seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn credentials_and_sources_stay_where_they_belong() {
    let dir = tempfile::tempdir().unwrap();
    let (old, new) = (Fake::old().await, Fake::new().await);
    let shadow = Shadow::between(dir.path(), &old, &new).await;
    shadow.job("req-1").await;
    report(dir.path(), |r| r.compared() == 1).await;
    let seen = format!("{:?}", new.state.seen.lock().unwrap());
    assert!(seen.contains(SUBMIT) && !seen.contains(OLD_TOKEN) && !seen.contains(OLD_KEY));
    let seen = format!("{:?}", old.state.seen.lock().unwrap());
    assert!(seen.contains(OLD_TOKEN) && !seen.contains(SUBMIT) && !seen.contains(RECEIPT));
    let mut files = 0;
    for entry in std::fs::read_dir(dir.path()).unwrap() {
        let bytes = std::fs::read(entry.unwrap().path()).unwrap();
        files += 1;
        for secret in [
            OLD_TOKEN,
            OLD_KEY,
            SUBMIT,
            RECEIPT,
            "theorem Demo",
            "detail-of-the-verdict",
        ] {
            let found = bytes
                .windows(secret.len())
                .any(|part| part == secret.as_bytes());
            assert!(!found, "{secret} is in the journal");
        }
    }
    assert!(files > 0);
    shadow.stop().await;
}

#[tokio::test]
async fn a_host_that_hangs_up_is_still_mirrored() {
    let dir = tempfile::tempdir().unwrap();
    let (old, new) = (Fake::old().await, Fake::new().await);
    let shadow = Shadow::between(dir.path(), &old, &new).await;
    let body = payload("req-1").to_string();
    let mut stream = tokio::net::TcpStream::connect(shadow.server.address("L1").unwrap())
        .await
        .unwrap();
    let head = format!(
        "POST /v1/enqueue-lean HTTP/1.1\r\nhost: v\r\nauthorization: Bearer {OLD_TOKEN}\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    );
    tokio::io::AsyncWriteExt::write_all(&mut stream, head.as_bytes())
        .await
        .unwrap();
    while old.seen("/v1/enqueue-lean") == 0 {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    drop(stream);
    report(dir.path(), |r| r.count("submission", Class::Match) == 1).await;
    assert_eq!(new.seen("/v1/enqueue-lean"), 1);
}

#[tokio::test]
async fn without_a_journal_the_relay_still_works() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("shadow.db")).unwrap();
    let (old, new) = (Fake::old().await, Fake::new().await);
    let shadow = Shadow::between(dir.path(), &old, &new).await;
    let view = shadow.job("req-1").await;
    assert!(mac_is_valid(OLD_KEY, &view["signed"]));
    assert_eq!(new.seen("/v1/enqueue-lean"), 0);
    shadow.stop().await;
}

/// Our own server as the new verifier.
#[tokio::test]
async fn the_new_server_agrees_with_a_scripted_previous_one() {
    let (dir, state) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let old = Fake::old().await;
    old.decide(REJECTED);
    let server_config = config(&vars(state.path()));
    let running = Running::start(server_config.clone()).await;
    let new = running.address("L1");
    let shadow = Shadow::start(shadow_config(&shadow_vars(dir.path(), old.address, new))).await;
    shadow.job("req-1").await;
    report(dir.path(), |r| r.count("submission", Class::Match) == 1).await;

    let store = running.store();
    register(store, "edge-1");
    let job = run_job(store, "L1", "lean4:l1", "edge-1");
    let failed = WorkerReport::Failed {
        detail: "type mismatch".into(),
        confirmations: 1,
    };
    submit(store, &job, failed);
    let lane = &server_config.lanes[0];
    let mut lease = job.lease.execution_lease();
    if let Some(canonical) = &lane.canonical_worker_id {
        lease.worker_id = canonical.clone();
    }
    let receipt = Receipt::from_request_and_lease(
        &job.job.request,
        &lease,
        Outcome::Failed,
        Some(FailureClass::ProofRejected),
        true,
        Some("type mismatch".into()),
    );
    let signer = lane_signer(&server_config.state_dir, lane).unwrap();
    let verdict = Verdict::Signed(signer.issue(&receipt).unwrap());
    let lease = job.lease.lease_ref();
    store
        .complete(&lease, &job.lease.worker_id, verdict, now_ms())
        .unwrap();

    let report = report(dir.path(), |r| r.compared() == 1).await;
    assert_eq!(
        kinds(&report, "job"),
        [("match".into(), "verdict".into(), 1)]
    );
    assert_eq!(report.gate(1), Gate::Passed);
    assert_eq!(report.jobs.effective_agreements, 1);
    let (code, cli) = cli_report(
        dir.path(),
        &[
            "--strict",
            "--min-agreements",
            "1",
            "--min-coverage",
            "100",
            "--json",
        ],
    );
    assert_eq!(code, 0);
    assert_eq!(cli["gate"], "passed");
    assert_eq!(cli["counts"]["effective_agreements"], 1);
    assert_eq!(cli["coverage"]["numerator_decisive_pairs"], 1);
    shadow.stop().await;
    running.stop().await;
}

#[test]
fn configuration_mistakes_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let [old, new] = ["127.0.0.1:1", "127.0.0.1:2"].map(|a| a.parse().unwrap());
    let good = shadow_vars(dir.path(), old, new);
    let load = |vars: &Vars| ShadowConfig::load(&|name| Ok(vars.get(name).cloned()));
    let debug = format!("{:?}", load(&good).unwrap());
    for secret in [OLD_TOKEN, OLD_KEY, SUBMIT, RECEIPT] {
        assert!(!debug.contains(secret));
    }
    for name in good.keys() {
        let mut vars = good.clone();
        vars.remove(name);
        assert!(load(&vars).is_err(), "without {name}");
    }
    for (name, value) in [
        ("PM_SHADOW_LANES", "L1,L1"),
        ("PM_SHADOW_LANES", "l1"),
        ("PM_SHADOW_L1_BIND", "0.0.0.0:8791"),
        ("PM_SHADOW_L1_CANDIDATE_URL", "http://127.0.0.1:1"),
        ("PM_SHADOW_L1_CANDIDATE_URL", "http://127.0.0.1:2/path"),
        ("PM_SHADOW_L1_WORKER_ID", "no spaces"),
        ("PM_SHADOW_FOLLOW_SECS", "1"),
    ] {
        let mut vars = good.clone();
        vars.insert(name.into(), value.into());
        let error = load(&vars).map(|_| ()).expect_err(value).to_string();
        assert!(!error.contains(OLD_TOKEN), "{error}");
    }
}
