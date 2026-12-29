//! End-to-end tests of the Host-facing listeners over real sockets.

mod common;

use common::*;
use pmev_contract::edge_v2::{CapacityReport, TrustState};
use pmev_contract::pm_v1::{FailureClass, Outcome, Receipt, Request};
use pmev_server::app::lane_signer;
use pmev_server::config::ServerConfig;
use pmev_server::internal_api::{router as internal_router, LaneState, StatusWaiters, StoreGates};
use pmev_server::metrics::Metrics;
use pmev_server::now_ms;
use pmev_store::{
    ClaimFilter, ClaimedJob, JobSchedule, NewJob, Store, StoreOptions, Verdict, WorkerReport,
    PRIORITY_FAST, PRIORITY_GLUE, PRIORITY_NORMAL,
};
use serde_json::{json, Value};
use std::io::Write;
use std::sync::{Arc, Mutex, Once};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::net::TcpStream;
use tokio::sync::{watch, Notify};

fn request_head(path: &str, token: Option<&str>, length: usize) -> String {
    let auth = token.map_or(String::new(), |t| format!("authorization: Bearer {t}\r\n"));
    format!(
        "POST {path} HTTP/1.1\r\nhost: v\r\n{auth}content-type: application/json\r\n\
         content-length: {length}\r\n\r\n"
    )
}

/// Settle a job as rejected, with a receipt from the signer of the lane.
fn reject(config: &ServerConfig, store: &Store, lane: &str, job: &ClaimedJob, detail: &str) {
    let report = WorkerReport::Failed {
        detail: detail.into(),
        confirmations: 1,
    };
    submit(store, job, report);
    let lane = config.lanes.iter().find(|l| l.id == lane).unwrap();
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
        Some(detail.into()),
    );
    let signed = lane_signer(&config.state_dir, lane)
        .unwrap()
        .issue(&receipt)
        .unwrap();
    store
        .complete(
            &job.lease.lease_ref(),
            &job.lease.worker_id,
            Verdict::Signed(signed),
            now_ms(),
        )
        .unwrap();
}

#[tokio::test]
async fn a_job_is_accepted_replayed_and_reported() {
    let dir = tempfile::tempdir().unwrap();
    let running = Running::start(config(&vars(dir.path()))).await;
    let host = running.host("L1");
    let body = payload("req-1");

    let (status, reply) = host.enqueue(&body).await;
    assert_eq!(status, 200);
    assert_eq!(
        (&reply["status"], &reply["request_id"]),
        (&json!("enqueued"), &json!("req-1"))
    );
    let (status, reply) = host.enqueue(&body).await;
    assert_eq!(status, 200);
    assert_eq!(
        (&reply["status"], &reply["request_id"]),
        (&json!("replayed"), &json!("req-1"))
    );

    let (status, view) = host.status("req-1").await;
    assert_eq!(status, 200);
    assert_eq!(view["request"], body["request"]);
    assert_eq!(view["state"], "queued");
    assert_eq!(view["attempts"], 0);
    assert!(view.as_object().unwrap().contains_key("signed") && view["signed"].is_null());

    assert_eq!(host.status("req-unknown").await, (404, error("not_found")));
    running.stop().await;
}

#[tokio::test]
async fn plain_leaves_fit_a_busy_eight_gib_node_but_glue_keeps_its_budget() {
    let dir = tempfile::tempdir().unwrap();
    let running = Running::start(config(&vars(dir.path()))).await;
    let host = running.host("L1");
    for (id, capability, bench, estimate, priority) in [
        ("leaf", "lean4:l1", "lean4", 2_048, PRIORITY_NORMAL),
        ("draft", "lean4:l1-draft", "lean4", 2_048, PRIORITY_FAST),
        ("glue", "lean4:l1", "lean4-glue", 4_096, PRIORITY_GLUE),
    ] {
        let mut body = payload(id);
        body["request"]["capability"] = json!(capability);
        body["request"]["bench_id"] = json!(bench);
        assert_eq!(host.enqueue(&body).await.0, 200);
        let job = running.store().job("L1", id).unwrap().unwrap();
        assert_eq!(job.schedule.est_peak_ram_mb, estimate);
        assert_eq!(job.schedule.priority, priority);
        assert_eq!(job.schedule.escalation_allowed, bench != "lean4-glue");
    }
    running.stop().await;
}

#[tokio::test]
async fn small_leaves_need_explicit_narrow_imports_and_no_project_dependencies() {
    let dir = tempfile::tempdir().unwrap();
    let running = Running::start(config(&vars(dir.path()))).await;
    let host = running.host("L1");
    for (id, imports, estimate) in [
        (
            "modules",
            Some(json!(["Mathlib.Data.Nat.Basic", "Mathlib.Tactic"])),
            2_048,
        ),
        ("missing", None, 3_072),
        ("null", Some(Value::Null), 3_072),
        ("umbrella", Some(json!(["Mathlib"])), 3_072),
        (
            "mixed",
            Some(json!(["Mathlib.Tactic", "Project.Module"])),
            3_072,
        ),
        ("prefix", Some(json!(["MathlibExtra.Tactic"])), 3_072),
        ("other", Some(json!(["Std"])), 3_072),
    ] {
        for capability in ["lean4:l1", "lean4:l1-draft"] {
            let id = format!("{id}-{capability}");
            let mut body = payload(&id);
            body["request"]["capability"] = json!(capability);
            if let Some(imports) = &imports {
                body["allowed_imports"] = imports.clone();
            } else {
                body.as_object_mut().unwrap().remove("allowed_imports");
            }
            assert_eq!(host.enqueue(&body).await.0, 200, "{id}");
            let job = running.store().job("L1", &id).unwrap().unwrap();
            assert_eq!(job.schedule.est_peak_ram_mb, estimate, "{id}");
        }
    }
    for (field, value) in [
        ("target_module", json!("Project.Target")),
        ("required_modules", json!(["Mathlib.Tactic"])),
    ] {
        let mut body = payload(field);
        body["allowed_imports"] = json!(["Mathlib.Tactic"]);
        body[field] = value;
        assert_eq!(host.enqueue(&body).await.0, 200, "{field}");
        let job = running.store().job("L1", field).unwrap().unwrap();
        assert_eq!(job.schedule.est_peak_ram_mb, 4_096, "{field}");
    }
    running.stop().await;
}

#[tokio::test]
async fn small_leaf_estimate_checks_the_actual_guard_header() {
    let dir = tempfile::tempdir().unwrap();
    let running = Running::start(config(&vars(dir.path()))).await;
    let host = running.host("L1");
    let basic = "Mathlib.Data.Nat.Basic";
    let ring = "Mathlib.Tactic.Ring";
    for (case, header, allowed, estimate) in [
        ("empty-umbrella", "import Mathlib", &[][..], 4_096),
        (
            "hidden-umbrella",
            "import/- note -/Mathlib",
            &[basic],
            4_096,
        ),
        ("empty-module", "import Mathlib.Data.Nat.Basic", &[], 3_072),
        ("baseline", "import Lib.A", &[], 3_072),
        (
            "tactic-bundle",
            "import Mathlib.Tactic",
            &["Mathlib.Tactic"],
            3_072,
        ),
        (
            "submodule",
            "import Mathlib.Tactic.Ring.Basic",
            &[ring],
            3_072,
        ),
        (
            "extra-import",
            "import Mathlib.Data.Nat.Basic\nimport Mathlib.Tactic.Ring",
            &[basic],
            3_072,
        ),
        (
            "listed",
            "/- outer /- import Mathlib -/ end -/\r\n\timport\tMathlib.Tactic.Ring -- note\r\n\
             import Mathlib.Data.Nat.Basic",
            &[basic, ring],
            2_048,
        ),
        ("comment-only", "-- import Mathlib", &[], 2_048),
        ("unbalanced", "/- unclosed", &[], 3_072),
        ("ambiguous", "/-/- x -/\nimport Mathlib\n-- -/", &[], 3_072),
        ("quoted", "import «Mathlib»", &[], 3_072),
        ("late-import", "def x := 1\nimport Mathlib", &[], 3_072),
    ] {
        let source = format!("{header}\ntheorem Demo.ok : True := trivial\n");
        for capability in ["lean4:l1", "lean4:l1-draft"] {
            let id = format!("{case}-{capability}");
            let mut body = payload_for(&id, capability, "env-v1", &source);
            body["allowed_imports"] = json!(allowed);
            // Placement does not turn a guard rejection into an enqueue error.
            assert_eq!(host.enqueue(&body).await.0, 200, "{id}");
            let job = running.store().job("L1", &id).unwrap().unwrap();
            assert_eq!(job.schedule.est_peak_ram_mb, estimate, "{id}");
            if case == "unbalanced" && capability == "lean4:l1-draft" {
                // The synchronous guard settles malformed drafts without any edge lease.
                let (status, view) = host.status(&id).await;
                assert_eq!(status, 200);
                assert_eq!(view["state"], "completed");
                assert_eq!(view["draft_result"]["failure_class"], "proof_rejected");
                assert_eq!(view.get("signed"), Some(&Value::Null));
                assert_eq!(host.enqueue(&body).await.1["status"], "replayed");
            }
        }
    }
    running.stop().await;
}

#[tokio::test]
async fn larger_timeout_is_opt_in_and_only_applies_to_large_standalone_formal_leaves() {
    let dir = tempfile::tempdir().unwrap();
    let mut env = vars(dir.path());
    let key = "PM_VERIFY_LARGE_LEAF_TIMEOUT_SECS";
    assert_eq!(config(&env).lanes[0].large_leaf_timeout_secs, 180);
    for invalid in ["179", "1201", "-1", "many"] {
        env.insert(key.into(), invalid.into());
        assert!(ServerConfig::load(&|name| Ok(env.get(name).cloned())).is_err());
    }
    env.insert(key.into(), "1200".into());
    let running = Running::start(config(&env)).await;
    let host = running.host("L1");
    const N: usize = 256 * 1024;
    for (id, size, cap, bench, timeout, estimate) in [
        ("below", N - 1, "lean4:l1", "lean4", 180, 2_048),
        ("draft-below", N - 1, "lean4:l1-draft", "lean4", 180, 2_048),
        ("large", N, "lean4:l1", "lean4", 1200, 3_072),
        ("above", N + 1, "lean4:l1", "lean4", 1200, 3_072),
        ("draft", N, "lean4:l1-draft", "lean4", 180, 3_072),
        ("glue", N, "lean4:l1", "lean4-glue", 180, 4_096),
    ] {
        // The threshold counts UTF-8 bytes in the source, not chars or JSON bytes.
        let mut source = "-- 测试\ntheorem Demo.ok : True := trivial\n".to_owned();
        source.push_str(&" ".repeat(size - source.len()));
        let mut body = payload_for(id, cap, "env-v1", &source);
        body["request"]["bench_id"] = json!(bench);
        assert_eq!(host.enqueue(&body).await.0, 200);
        let job = running.store().job("L1", id).unwrap().unwrap();
        assert_eq!(job.schedule.timeout_secs, timeout);
        assert_eq!(job.schedule.est_peak_ram_mb, estimate, "{id}");
        if timeout == 1200 {
            assert_eq!(job.schedule.priority, PRIORITY_NORMAL);
            assert_eq!(job.schedule.run_budget_ms, Some(1_500_000));
        }
    }
    running.stop().await;
}

#[tokio::test]
async fn every_changed_request_field_is_a_conflict() {
    let dir = tempfile::tempdir().unwrap();
    let running = Running::start(config(&vars(dir.path()))).await;
    let host = running.host("L1");
    assert_eq!(host.enqueue(&payload("req-1")).await.0, 200);

    for (field, value) in [
        ("project_id", json!("project-2")),
        ("bench_id", json!("lean4-glue")),
        ("manifest_version", json!("m2")),
        ("work_id", json!("work-2")),
        ("work_version", json!(2)),
        ("delivery_id", json!("delivery-2")),
    ] {
        let mut changed = payload("req-1");
        changed["request"][field] = value;
        assert_eq!(
            host.enqueue(&changed).await,
            (409, error("request_conflict")),
            "{field}"
        );
    }
    // Another source changes content_sha256.
    let other = payload_for(
        "req-1",
        "lean4:l1",
        "env-v1",
        "theorem Demo.ok : True := by trivial\n",
    );
    assert_eq!(host.enqueue(&other).await, (409, error("request_conflict")));
    // The stored job is untouched.
    assert_eq!(
        host.status("req-1").await.1["request"],
        payload("req-1")["request"]
    );
    running.stop().await;
}

#[tokio::test]
async fn invalid_requests_get_the_codes_of_the_previous_verifier() {
    let dir = tempfile::tempdir().unwrap();
    let running = Running::start(config(&vars(dir.path()))).await;
    let host = running.host("L1");
    let lean = "/v1/enqueue-lean";

    let trailing = format!("{}}}", payload("req-1"));
    for bytes in [&b""[..], b"{", b"\xff\xfe", trailing.as_bytes()] {
        assert_eq!(
            host.post_bytes(lean, bytes.to_vec()).await.0,
            400,
            "{bytes:?}"
        );
    }
    // Well-formed JSON of the wrong shape.
    let mut unknown = payload("req-1");
    unknown["directory"] = json!("/srv/lean");
    let mut missing = payload("req-1");
    missing["request"]
        .as_object_mut()
        .unwrap()
        .remove("work_id");
    for body in [json!([]), json!({}), unknown, missing] {
        assert_eq!(host.post(lean, &body).await.0, 422, "{body}");
    }
    // Right shape, invalid content.
    let mut digest = payload("req-1");
    digest["source"] = json!("theorem Demo.ok : True := sorry\n");
    let mut id = payload("req-1");
    id["request"]["request_id"] = json!("../../etc/passwd");
    let mut version = payload("req-1");
    version["request"]["work_version"] = json!(0);
    let mut sorry = payload("req-1");
    sorry["allow_sorry"] = json!(true);
    for body in [digest, id, version, sorry] {
        assert_eq!(
            host.post(lean, &body).await,
            (400, error("invalid_request")),
            "{body}"
        );
    }
    assert_eq!(host.status("../x").await, (400, error("invalid_request")));
    assert_eq!(
        host.post("/v1/status", &json!({"request_id": 7})).await.0,
        422
    );
    // Without same-host plans, `/v1/enqueue` points to the data-only endpoint.
    let request = payload("req-1")["request"].clone();
    assert_eq!(
        host.post("/v1/enqueue", &request).await,
        (422, error("lean_payload_required"))
    );
    assert_eq!(host.post("/v1/nothing", &json!({})).await.0, 404);
    assert_eq!(host.get("/v1/status").await.0, 405);
    assert_eq!(host.status("req-1").await.0, 404, "nothing was stored");
    running.stop().await;
}

#[tokio::test]
async fn authentication_comes_before_the_body() {
    let dir = tempfile::tempdir().unwrap();
    let running = Running::start(config(&vars(dir.path()))).await;
    let address = running.address("L1");

    for path in ["/v1/enqueue-lean", "/v1/enqueue", "/v1/status"] {
        for token in [None, Some("wrong"), Some(AX_SUBMIT), Some(RECEIPT)] {
            // The announced body never arrives, so only a server that does not wait
            // for it can answer.
            let started = Instant::now();
            let answer = raw(address, request_head(path, token, 1_000_000).as_bytes()).await;
            assert!(answer.starts_with("HTTP/1.1 401 "), "{path}: {answer}");
            assert!(answer.ends_with("{\"error\":\"unauthorized\"}"), "{answer}");
            assert!(started.elapsed() < Duration::from_secs(3));
        }
        // Malformed and oversized bodies change nothing.
        let mut bytes = request_head(path, Some("wrong"), 3).into_bytes();
        bytes.extend_from_slice(b"{{{");
        assert!(raw(address, &bytes).await.starts_with("HTTP/1.1 401 "));
        let huge = raw(address, request_head(path, None, 1 << 40).as_bytes()).await;
        assert!(huge.starts_with("HTTP/1.1 401 "), "{huge}");
    }
    let two = format!(
        "GET /v1/stats HTTP/1.1\r\nhost: v\r\nauthorization: Bearer {SUBMIT}\r\n\
         authorization: Bearer {SUBMIT}\r\n\r\n"
    );
    assert!(raw(address, two.as_bytes())
        .await
        .starts_with("HTTP/1.1 401 "));
    // Only liveness is open.
    let health = raw(address, b"GET /healthz HTTP/1.1\r\nhost: v\r\n\r\n").await;
    assert!(health.ends_with("{\"ok\":true}"), "{health}");
    running.stop().await;
}

#[tokio::test]
async fn oversized_bodies_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let running = Running::start(config(&vars(dir.path()))).await;
    let host = running.host("L1");
    let too_large = (413, b"{\"error\":\"payload_too_large\"}".to_vec());
    assert_eq!(
        host.post_bytes("/v1/enqueue-lean", vec![b' '; 2_621_441])
            .await,
        too_large
    );
    assert_eq!(
        host.post_bytes("/v1/status", vec![b' '; 65_537]).await,
        too_large
    );
    // At the limit the content decides: only blanks are not JSON.
    assert_eq!(
        host.post_bytes("/v1/enqueue-lean", vec![b' '; 2_621_440])
            .await
            .0,
        400
    );

    // Chunked, without an announced length.
    let mut bytes = format!(
        "POST /v1/status HTTP/1.1\r\nhost: v\r\nauthorization: Bearer {SUBMIT}\r\n\
         transfer-encoding: chunked\r\n\r\n11000\r\n"
    )
    .into_bytes();
    bytes.extend(std::iter::repeat_n(b' ', 0x11000));
    bytes.extend_from_slice(b"\r\n0\r\n\r\n");
    let answer = raw(running.address("L1"), &bytes).await;
    assert!(answer.starts_with("HTTP/1.1 413 "), "{answer}");
    running.stop().await;
}

#[tokio::test]
async fn slow_clients_neither_block_others_nor_stay_connected() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = config(&vars(dir.path()));
    config.limits.max_connections = 2;
    config.limits.header_timeout = Duration::from_millis(700);
    config.limits.body_timeout = Duration::from_millis(700);
    let running = Running::start(config).await;
    let address = running.address("L1");

    // One never finishes its headers, the other never sends its body.
    let mut headers = TcpStream::connect(address).await.unwrap();
    headers
        .write_all(b"POST /v1/status HTTP/1.1\r\nhost:")
        .await
        .unwrap();
    let mut body = TcpStream::connect(address).await.unwrap();
    let head = request_head("/v1/status", Some(SUBMIT), 20);
    body.write_all(head.as_bytes()).await.unwrap();
    body.write_all(b"{").await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;

    // Both slots are taken, so this waits until the server drops one of them.
    let started = Instant::now();
    assert_eq!(running.host("L1").status("req-1").await.0, 404);
    let waited = started.elapsed();
    assert!(
        waited > Duration::from_millis(200),
        "the limit was not applied"
    );
    assert!(waited < Duration::from_secs(5), "{waited:?}");
    // The other lane has its own limit.
    assert_eq!(running.host("AXIOMS").status("req-1").await.0, 404);

    let answer = read_all(&mut body).await;
    assert!(answer.starts_with("HTTP/1.1 503 "), "{answer}");
    let answer = read_all(&mut headers).await;
    assert!(
        answer.is_empty() || answer.starts_with("HTTP/1.1 408 "),
        "{answer}"
    );
    running.stop().await;
}

#[tokio::test]
async fn shutdown_lets_a_running_request_finish() {
    let dir = tempfile::tempdir().unwrap();
    let running = Running::start(config(&vars(dir.path()))).await;
    let address = running.address("L1");
    let body = payload("req-1").to_string();
    let mut stream = TcpStream::connect(address).await.unwrap();
    let head = request_head("/v1/enqueue-lean", Some(SUBMIT), body.len());
    stream.write_all(head.as_bytes()).await.unwrap();
    stream.write_all(&body.as_bytes()[..10]).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;

    running.request_stop();
    tokio::time::sleep(Duration::from_millis(200)).await;
    stream.write_all(&body.as_bytes()[10..]).await.unwrap();
    let answer = read_all(&mut stream).await;
    assert!(
        answer.starts_with("HTTP/1.1 200 ") && answer.contains("enqueued"),
        "{answer}"
    );
    running.wait().await;
    // WSL lets connections to a port that was just closed succeed, so look for an
    // answer instead of a refusal.
    if let Ok(mut stream) = TcpStream::connect(address).await {
        let _ = stream
            .write_all(b"GET /healthz HTTP/1.1\r\nhost: v\r\n\r\n")
            .await;
        let mut answer = [0; 16];
        let read = tokio::time::timeout(Duration::from_secs(1), stream.read(&mut answer)).await;
        assert!(!matches!(read, Ok(Ok(1..))), "still serving");
    }
}

#[tokio::test]
async fn verdicts_survive_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let config = config(&vars(dir.path()));
    let running = Running::start(config.clone()).await;
    let detail = "error: unsolved goals";
    for id in ["req-done", "req-waiting"] {
        assert_eq!(running.host("L1").enqueue(&payload(id)).await.0, 200);
    }
    register(running.store(), "edge-1");
    let job = run_job(running.store(), "L1", "lean4:l1", "edge-1");
    assert_eq!(job.job.request.request_id, "req-done");
    let (_, leased) = running.host("L1").status("req-done").await;
    assert_eq!(
        (&leased["state"], &leased["signed"]),
        (&json!("leased"), &Value::Null)
    );
    reject(&config, running.store(), "L1", &job, detail);
    let before = running.host("L1").status("req-done").await;
    running.stop().await;

    let running = Running::start(config).await;
    let host = running.host("L1");
    let after = host.status("req-done").await;
    assert_eq!(after, before);
    let (status, view) = after;
    assert_eq!((status, &view["state"]), (200, &json!("completed")));
    assert!(mac_is_valid(RECEIPT, &view["signed"]));
    assert!(!mac_is_valid(AX_RECEIPT, &view["signed"]));
    assert_eq!(view["signed"]["kid"], "k1");
    let receipt: Value = serde_json::from_str(view["signed"]["payload"].as_str().unwrap()).unwrap();
    assert_eq!(receipt.as_object().unwrap().len(), 19);
    assert_eq!(receipt["attempt"], view["attempts"]);
    assert_eq!(receipt["worker_id"], "edge-1");
    assert_eq!(receipt["detail"], detail);

    assert_eq!(host.status("req-waiting").await.1["state"], "queued");
    assert_eq!(
        host.enqueue(&payload("req-done")).await.1["status"],
        "replayed"
    );
    let mut changed = payload("req-done");
    changed["request"]["work_version"] = json!(9);
    assert_eq!(host.enqueue(&changed).await.0, 409);
    running.stop().await;
}

#[tokio::test]
async fn settled_jobs_are_forgotten_only_after_the_retention_period() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = config(&vars(dir.path()));
    let running = Running::start(config.clone()).await;
    for id in ["req-done", "req-waiting"] {
        assert_eq!(running.host("L1").enqueue(&payload(id)).await.0, 200);
    }
    register(running.store(), "edge-1");
    let job = run_job(running.store(), "L1", "lean4:l1", "edge-1");
    reject(&config, running.store(), "L1", &job, "no");
    let receipts = || {
        std::fs::read_dir(dir.path().join("lanes/L1/signed_receipts"))
            .unwrap()
            .count()
    };
    let kept = receipts();
    assert_eq!(kept, 1);
    running.stop().await;

    // By default a restart removes nothing.
    let running = Running::start(config.clone()).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(running.host("L1").status("req-done").await.0, 200);
    assert_eq!(receipts(), kept);
    running.stop().await;

    config.retention = Some(Duration::ZERO);
    let running = Running::start(config).await;
    let started = Instant::now();
    while running.host("L1").status("req-done").await.0 != 404 || receipts() == kept {
        assert!(started.elapsed() < Duration::from_secs(10), "not pruned");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    // A job without a verdict never expires.
    assert_eq!(running.host("L1").status("req-waiting").await.0, 200);
    running.stop().await;
}

#[tokio::test]
async fn lanes_do_not_share_tokens_scopes_or_jobs() {
    let dir = tempfile::tempdir().unwrap();
    let config = config(&vars(dir.path()));
    let running = Running::start(config.clone()).await;
    let (l1, axioms) = (running.host("L1"), running.host("AXIOMS"));

    // Tokens.
    let crossed = Host::new(running.address("AXIOMS"), SUBMIT);
    assert_eq!(crossed.enqueue(&axioms_payload("req-1")).await.0, 401);
    assert_eq!(crossed.get("/v1/stats").await.0, 401);
    // Scopes: capability, then environment.
    let scope = (422, error("scope_mismatch"));
    assert_eq!(l1.enqueue(&axioms_payload("req-1")).await, scope);
    assert_eq!(axioms.enqueue(&payload("req-1")).await, scope);
    let source = "theorem Demo.ok : True := trivial\n";
    let other_env = payload_for("req-1", "lean4:l1", "env-ax", source);
    assert_eq!(l1.enqueue(&other_env).await, scope);
    // Drafts belong to the L1 pool only.
    let draft = payload_for("req-draft", "lean4:l1-draft", "env-ax", source);
    assert_eq!(axioms.enqueue(&draft).await, scope);

    // The same id names different jobs in different lanes.
    assert_eq!(l1.enqueue(&payload("req-1")).await.0, 200);
    assert_eq!(axioms.status("req-1").await.0, 404);
    assert_eq!(
        axioms.enqueue(&axioms_payload("req-1")).await.1["status"],
        "enqueued"
    );
    assert_eq!(
        l1.status("req-1").await.1["request"]["capability"],
        "lean4:l1"
    );

    // Receipts of a specialized lane carry its key and its canonical worker.
    register(running.store(), "edge-1");
    let job = run_job(running.store(), "AXIOMS", "lean4:axioms", "edge-1");
    reject(&config, running.store(), "AXIOMS", &job, "forbidden axiom");
    let (_, view) = axioms.status("req-1").await;
    assert!(mac_is_valid(AX_RECEIPT, &view["signed"]));
    assert!(view["signed"].get("kid").is_none());
    let receipt: Value = serde_json::from_str(view["signed"]["payload"].as_str().unwrap()).unwrap();
    assert_eq!(receipt["worker_id"], "axioms-worker");
    assert_eq!(l1.status("req-1").await.1["state"], "queued");
    running.stop().await;
}

#[tokio::test]
async fn drafts_are_never_signed() {
    let dir = tempfile::tempdir().unwrap();
    let running = Running::start(config(&vars(dir.path()))).await;
    let host = running.host("L1");
    let source = "theorem Demo.ok : True := sorry\n";
    let mut draft = payload_for("req-draft", "lean4:l1-draft", "env-v1", source);
    draft["allow_sorry"] = json!(true);
    assert_eq!(host.enqueue(&draft).await.0, 200);

    register(running.store(), "edge-1");
    let job = run_job(running.store(), "L1", "lean4:l1-draft", "edge-1");
    let report = WorkerReport::DraftPassed {
        detail: Some("uses sorry".into()),
    };
    submit(running.store(), &job, report);
    let (status, view) = host.status("req-draft").await;
    assert_eq!((status, &view["state"]), (200, &json!("completed")));
    assert!(view.as_object().unwrap().contains_key("signed") && view["signed"].is_null());
    assert_eq!(
        view["draft_result"],
        json!({
            "outcome": "passed", "failure_class": null,
            "detail": "uses sorry", "worker_id": "edge-1",
        })
    );
    running.stop().await;
}

#[tokio::test]
async fn glue_checks_run_first() {
    let dir = tempfile::tempdir().unwrap();
    let running = Running::start(config(&vars(dir.path()))).await;
    let host = running.host("L1");
    assert_eq!(host.enqueue(&payload("req-leaf")).await.0, 200);
    let mut glue = payload("req-glue");
    glue["request"]["bench_id"] = json!("lean4-glue");
    assert_eq!(host.enqueue(&glue).await.0, 200);
    register(running.store(), "edge-1");
    let job = run_job(running.store(), "L1", "lean4:l1", "edge-1");
    assert_eq!(job.job.request.request_id, "req-glue");
    assert!(!job.job.schedule.escalation_allowed);
    assert_eq!(job.job.schedule.run_budget_ms, Some(18_000));
    register(running.store(), "edge-2");
    let job = run_job(running.store(), "L1", "lean4:l1", "edge-2");
    assert_eq!(job.job.request.request_id, "req-leaf");
    assert!(job.job.schedule.escalation_allowed);
    assert_eq!(job.job.schedule.run_budget_ms, Some(1_500_000));
    running.stop().await;
}

#[tokio::test]
async fn stats_describe_queue_and_workers() {
    let dir = tempfile::tempdir().unwrap();
    let running = Running::start(config(&vars(dir.path()))).await;
    let host = running.host("L1");
    for id in ["req-1", "req-2"] {
        host.enqueue(&payload(id)).await;
    }
    register(running.store(), "edge-1");
    run_job(running.store(), "L1", "lean4:l1", "edge-1");
    let (status, text) = host.get("/v1/stats").await;
    assert_eq!(status, 200);
    let stats: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(
        (&stats["queued_jobs"], &stats["leased_jobs"]),
        (&json!(1), &json!(1))
    );
    let lane_queued: u64 = stats["lanes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|lane| {
            lane["formal_queued"].as_u64().unwrap() + lane["draft_queued"].as_u64().unwrap()
        })
        .sum();
    let lane_leased: u64 = stats["lanes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|lane| {
            lane["formal_leased"].as_u64().unwrap() + lane["draft_leased"].as_u64().unwrap()
        })
        .sum();
    assert_eq!(stats["queued_jobs"].as_u64().unwrap(), lane_queued);
    assert_eq!(stats["leased_jobs"].as_u64().unwrap(), lane_leased);
    assert_eq!(stats["workers"][0]["worker_id"], "edge-1");
    assert_eq!(stats["workers"][0]["status"], "PROBING");
    assert!(stats["workers"][0].get("worker_version").is_none());
    // Recording a client_version updates `/v1/stats` immediately, even within the
    // 30 s heartbeat touch throttle window (e.g. right after self-upgrade).
    let now = now_ms();
    running
        .store()
        .touch_worker_with_version("edge-1", Some("0.1.0"), now, 30_000)
        .unwrap();
    let stats = read_stats(&host).await;
    assert_eq!(stats["workers"][0]["worker_version"], "pmev-0.1.0");
    running
        .store()
        .touch_worker_with_version("edge-1", Some("0.2.0"), now + 1_000, 30_000)
        .unwrap();
    let stats = read_stats(&host).await;
    assert_eq!(stats["workers"][0]["worker_version"], "pmev-0.2.0");
    // A new node is not trusted, so it adds no capacity yet.
    assert_eq!(stats["online_workers"], 0);

    // Hundreds of nodes still fit into an answer the Host accepts.
    for n in 0..900 {
        register(running.store(), &format!("edge-{n:04}-{}", "x".repeat(100)));
    }
    let (status, text) = host.get("/v1/stats").await;
    assert_eq!(status, 200);
    assert!(text.len() < 262_144);
    let stats: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(stats["total_workers"], 901);
    assert!(stats["workers"].as_array().unwrap().len() < 901);
    running.stop().await;
}

async fn read_stats(host: &Host) -> Value {
    let (status, text) = host.get("/v1/stats").await;
    assert_eq!(status, 200);
    assert!(text.len() < 262_144);
    serde_json::from_str(&text).unwrap()
}

#[tokio::test]
async fn reported_capacity_tracks_center_leases_through_stats_route() {
    let dir = tempfile::tempdir().unwrap();
    let server_config = config(&vars(dir.path()));
    let lane_config = server_config
        .lanes
        .iter()
        .find(|lane| lane.id == "L1")
        .unwrap();
    let store = Store::open(&dir.path().join("store"), StoreOptions::default()).unwrap();
    register(&store, "capacity-worker");
    store
        .update_trust("capacity-worker", |trust| trust.state = TrustState::Active)
        .unwrap();
    let gates = StoreGates::default();
    let metrics = Arc::new(Metrics::default());
    let report = CapacityReport {
        configured_slots: 4,
        effective_slots: 4,
        active_slots: 0,
        available_slots: 4,
        capabilities: ["lean4:l1".to_owned(), "lean4:l1-draft".to_owned()].into(),
        toolchains: ["leanprover/lean4:v4.36.0".to_owned()].into(),
        private_packs: false,
        capacity_reason: "ok".into(),
    };
    report.validate().unwrap();
    let capacity_reports = metrics.capacity_reports();
    capacity_reports.report(
        "capacity-worker",
        report.clone(),
        vec!["L1".into(), "L1_MATHLIB".into()],
        true,
        now_ms(),
    );
    let lane = LaneState::for_pool(
        lane_config,
        &server_config.lanes,
        store.clone(),
        gates,
        server_config.limits.body_timeout,
        metrics.clone(),
        Arc::new(Notify::new()),
        None,
        StatusWaiters::new(),
        watch::channel(false).1,
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        axum::serve(listener, internal_router(lane)).await.unwrap();
    });
    let host = Host::new(address, SUBMIT);
    let assert_capacity = |stats: &Value, busy: u64, shared: u64, trusted: u64, draft: u64| {
        assert_eq!(stats["busy_slots"], busy);
        assert_eq!(stats["total_slots"], 4);
        assert_eq!(stats["max_concurrency"], 4);
        assert_eq!(stats["available_slots"], shared);
        assert_eq!(stats["available_trusted_slots"], trusted);
        assert_eq!(stats["available_draft_slots"], draft);
        assert_eq!(stats["capacity_partial"], false);
        assert_eq!(stats["jobs_reported"], false);
        let worker = &stats["workers"][0];
        assert_eq!(worker["active_jobs"], busy);
        assert_eq!(worker["max_concurrency"], 4);
        assert_eq!(worker["available_slots"], shared);
        assert_eq!(worker["available_trusted_slots"], trusted);
        assert_eq!(worker["available_draft_slots"], draft);
        assert_eq!(worker["effective_kinds"], json!(["L1", "L1_MATHLIB"]));
        assert_eq!(worker["mathlib"], false);
        assert_eq!(worker["jobs_reported"], false);
    };
    assert_capacity(&read_stats(&host).await, 0, 4, 4, 4);
    metrics.formal_limit(
        pmev_server::metrics::FormalLimit::Certificates,
        "member-capacity-worker",
        true,
    );
    assert_capacity(&read_stats(&host).await, 0, 4, 0, 4);
    metrics.formal_limit(
        pmev_server::metrics::FormalLimit::Certificates,
        "member-capacity-worker",
        false,
    );

    // The same four-slot worker has one active lease in each lane. The pool
    // snapshot must count both leases once, regardless of the stats listener.
    for (lane_id, body) in [
        ("L1", payload("cross-l1")),
        ("AXIOMS", axioms_payload("cross-axioms")),
    ] {
        store
            .enqueue(
                NewJob {
                    lane_id: lane_id.into(),
                    payload: serde_json::from_value(body).unwrap(),
                    request_envelope: None,
                    schedule: JobSchedule::default(),
                },
                now_ms(),
            )
            .unwrap();
    }
    let cross_l1 = store
        .claim(
            ClaimFilter {
                lane_id: "L1".into(),
                worker_id: "capacity-worker".into(),
                capabilities: vec!["lean4:l1".into()],
                ip_prefix_16: "203.0".into(),
                environment_ids: vec!["env-v1".into()],
                start_ttl_ms: 30_000,
                trusted: true,
                memory_cap_mb: 8_192,
                request_id: None,
            },
            now_ms(),
        )
        .unwrap()
        .unwrap();
    let cross_axioms = store
        .claim(
            ClaimFilter {
                lane_id: "AXIOMS".into(),
                worker_id: "capacity-worker".into(),
                capabilities: vec!["lean4:axioms".into()],
                ip_prefix_16: "203.0".into(),
                environment_ids: vec!["env-ax".into()],
                start_ttl_ms: 30_000,
                trusted: true,
                memory_cap_mb: 8_192,
                request_id: None,
            },
            now_ms(),
        )
        .unwrap()
        .unwrap();
    let cross_stats = read_stats(&host).await;
    assert_eq!(cross_stats["busy_slots"], 2);
    assert_eq!(cross_stats["available_slots"], 2);
    assert_eq!(cross_stats["total_slots"], 4);
    store
        .decline(
            &cross_l1.lease.lease_ref(),
            "capacity-worker",
            None,
            now_ms(),
        )
        .unwrap();
    store
        .decline(
            &cross_axioms.lease.lease_ref(),
            "capacity-worker",
            None,
            now_ms(),
        )
        .unwrap();
    metrics.formal_limit(
        pmev_server::metrics::FormalLimit::Certificates,
        "member-capacity-worker",
        true,
    );

    for index in 0..8 {
        let id = format!("capacity-{index}");
        let payload = serde_json::from_value(payload(&id)).unwrap();
        store
            .enqueue(
                NewJob {
                    lane_id: "L1".into(),
                    payload,
                    request_envelope: None,
                    schedule: JobSchedule::default(),
                },
                now_ms(),
            )
            .unwrap();
    }
    let mut leases = Vec::new();
    for expected_busy in 1..=4 {
        let job = store
            .claim(
                ClaimFilter {
                    lane_id: "L1".into(),
                    worker_id: "capacity-worker".into(),
                    capabilities: vec!["lean4:l1".into()],
                    ip_prefix_16: "203.0".into(),
                    environment_ids: vec!["env-v1".into()],
                    start_ttl_ms: 30_000,
                    trusted: true,
                    memory_cap_mb: 8_192,
                    request_id: None,
                },
                now_ms(),
            )
            .unwrap()
            .unwrap();
        leases.push(job);
        let stats = read_stats(&host).await;
        if expected_busy == 1 {
            assert_capacity(&stats, 1, 3, 0, 3);
            let worker = &stats["workers"][0];
            let sample = json!({
                "busy_slots": stats["busy_slots"],
                "total_slots": stats["total_slots"],
                "max_concurrency": stats["max_concurrency"],
                "available_slots": stats["available_slots"],
                "available_trusted_slots": stats["available_trusted_slots"],
                "available_draft_slots": stats["available_draft_slots"],
                "capacity_partial": stats["capacity_partial"],
                "jobs_reported": stats["jobs_reported"],
                "worker": {
                    "worker_id": worker["worker_id"],
                    "member_id": worker["member_id"],
                    "status": worker["status"],
                    "ready": worker["ready"],
                    "trusted": worker["trusted"],
                    "participant_shared_drafts": worker["participant_shared_drafts"],
                    "configured_slots": worker["configured_slots"],
                    "max_concurrency": worker["max_concurrency"],
                    "available_slots": worker["available_slots"],
                    "available_trusted_slots": worker["available_trusted_slots"],
                    "available_draft_slots": worker["available_draft_slots"],
                    "effective_kinds": worker["effective_kinds"],
                    "capacity_reason": worker["capacity_reason"],
                    "mathlib": worker["mathlib"],
                    "jobs_reported": worker["jobs_reported"]
                }
            });
            let expected: Value =
                serde_json::from_str(include_str!("fixtures/worker-capacity-v1.json")).unwrap();
            assert_eq!(sample, expected);
            metrics.formal_limit(
                pmev_server::metrics::FormalLimit::Certificates,
                "member-capacity-worker",
                false,
            );
        } else {
            let free = 4 - expected_busy;
            assert_capacity(&stats, expected_busy, free, free, free);
        }
    }
    for job in leases {
        store
            .decline(&job.lease.lease_ref(), "capacity-worker", None, now_ms())
            .unwrap();
    }
    assert_capacity(&read_stats(&host).await, 0, 4, 4, 4);

    capacity_reports.report(
        "capacity-worker",
        report.clone(),
        vec!["L1".into(), "L1_MATHLIB".into()],
        true,
        now_ms().saturating_sub(31_000),
    );
    let expired = read_stats(&host).await;
    assert_eq!(expired["available_slots"], 0);
    assert_eq!(expired["available_trusted_slots"], 0);
    assert_eq!(expired["available_draft_slots"], 0);
    assert_eq!(expired["capacity_partial"], true);
    assert_eq!(
        expired["workers"][0]["capacity_reason"],
        "heartbeat_expired"
    );
    capacity_reports.report(
        "capacity-worker",
        report.clone(),
        vec!["L1".into(), "L1_MATHLIB".into()],
        true,
        now_ms(),
    );
    assert_capacity(&read_stats(&host).await, 0, 4, 4, 4);

    capacity_reports.set_center_draining("capacity-worker", true);
    let center_draining = read_stats(&host).await;
    assert_eq!(center_draining["available_slots"], 0);
    assert_eq!(center_draining["workers"][0]["capacity_reason"], "draining");
    capacity_reports.set_center_draining("capacity-worker", false);
    assert_capacity(&read_stats(&host).await, 0, 4, 4, 4);

    // A worker that explicitly reports a local admission block contributes no
    // available slots, and restoring the same report restores exactly the
    // original four-slot total.
    for reason in ["paused", "draining", "insufficient_memory"] {
        let mut blocked = small_capacity_report(4, 4, 0, 0, reason);
        blocked.capabilities = ["lean4:l1".to_owned(), "lean4:l1-draft".to_owned()].into();
        capacity_reports.report(
            "capacity-worker",
            blocked,
            vec!["L1".into(), "L1_MATHLIB".into()],
            true,
            now_ms(),
        );
        let blocked_stats = read_stats(&host).await;
        assert_eq!(blocked_stats["available_slots"], 0, "{reason}");
        assert_eq!(blocked_stats["available_trusted_slots"], 0, "{reason}");
        assert_eq!(blocked_stats["available_draft_slots"], 0, "{reason}");
        assert_eq!(blocked_stats["workers"][0]["capacity_reason"], reason);
        capacity_reports.report(
            "capacity-worker",
            report.clone(),
            vec!["L1".into(), "L1_MATHLIB".into()],
            true,
            now_ms(),
        );
        assert_capacity(&read_stats(&host).await, 0, 4, 4, 4);
    }

    // The pool summary counts the complete owner set, even after both the
    // SQL detail sample and the response byte limit trim worker rows.
    let now = now_ms();
    let db = rusqlite::Connection::open(dir.path().join("store/pmev.sqlite3")).unwrap();
    let tx = db.unchecked_transaction().unwrap();
    {
        let mut insert = tx
            .prepare(
                "INSERT INTO workers (worker_id, member_id, memory_tier, total_ram_mb,
                     sandbox_cap_ram_mb, zram_cap_mb, cpu_logical_cores, nat_type, uplink_kbps,
                     isp_region_tag, trust_state, last_seen_at_ms)
                 VALUES (?1, ?1, 1, 16384, 8192, 0, 1, 'cone', 20000, 'test', 'active', ?2)",
            )
            .unwrap();
        for index in 0..2_001 {
            insert
                .execute(rusqlite::params![
                    format!("capacity-pool-{index}"),
                    now as i64
                ])
                .unwrap();
        }
    }
    tx.commit().unwrap();
    let small_report = CapacityReport {
        configured_slots: 1,
        effective_slots: 1,
        active_slots: 0,
        available_slots: 1,
        capabilities: ["lean4:l1".to_owned()].into(),
        toolchains: ["leanprover/lean4:v4.36.0".to_owned()].into(),
        private_packs: false,
        capacity_reason: "ok".into(),
    };
    for index in 0..2_001 {
        capacity_reports.report(
            &format!("capacity-pool-{index}"),
            small_report.clone(),
            vec!["L1".into()],
            true,
            now,
        );
    }
    let stats = read_stats(&host).await;
    assert_eq!(stats["total_workers"], 2_002);
    assert_eq!(stats["max_concurrency"], 2_005);
    assert_eq!(stats["total_slots"], 2_005);
    assert_eq!(stats["available_slots"], 2_005);
    assert_eq!(stats["trusted_workers"], 2_002);
    assert_eq!(stats["capacity_partial"], false);
    assert_eq!(stats["workers_truncated"], true);
    assert_eq!(stats["worker_details_truncated"], true);
    assert_eq!(stats["worker_details_total"], 2_002);
    assert!(stats["worker_details_returned"].as_u64().unwrap() < 2_002);
    assert!(matches!(
        stats["worker_details_truncation_reason"].as_str(),
        Some("row_limit") | Some("byte_limit")
    ));
    assert!(stats["workers"].as_array().unwrap().len() < 2_002);
    task.abort();
}

fn small_capacity_report(
    configured_slots: u16,
    effective_slots: u16,
    active_slots: u16,
    available_slots: u16,
    capacity_reason: &str,
) -> CapacityReport {
    CapacityReport {
        configured_slots,
        effective_slots,
        active_slots,
        available_slots,
        capabilities: ["lean4:l1".to_owned()].into(),
        toolchains: ["leanprover/lean4:v4.36.0".to_owned()].into(),
        private_packs: false,
        capacity_reason: capacity_reason.into(),
    }
}

#[test]
fn stats_contract_sample_is_checked_in_and_has_the_v1_shape() {
    let sample: Value = serde_json::from_str(include_str!("../../../docs/stats-v1.json")).unwrap();
    let object = sample.as_object().unwrap();
    for key in [
        "max_concurrency",
        "available_slots",
        "available_trusted_slots",
        "available_draft_slots",
        "capacity_partial",
        "historical_counters",
        "worker_details_total",
        "worker_details_returned",
        "worker_details_truncated",
        "lanes",
        "workers",
    ] {
        assert!(object.contains_key(key), "sample is missing {key}");
    }
    assert_eq!(sample["historical_counters"], "uncollected");
    assert!(sample
        .get("lanes")
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .all(|lane| {
            lane.get("lane_id").is_some()
                && lane.get("formal_queued").is_some()
                && lane.get("formal_leased").is_some()
                && lane.get("draft_queued").is_some()
                && lane.get("draft_leased").is_some()
        }));
}

#[test]
fn negotiated_capacity_expires_to_unknown() {
    let reports = Metrics::default().capacity_reports();
    let report = CapacityReport {
        configured_slots: 1,
        effective_slots: 1,
        active_slots: 0,
        available_slots: 1,
        capabilities: ["lean4:l1".to_owned()].into(),
        toolchains: ["leanprover/lean4:v4.36.0".to_owned()].into(),
        private_packs: false,
        capacity_reason: "ok".into(),
    };
    reports.report("worker", report, vec!["L1".into()], true, 1_000);
    assert!(reports.get("worker", 30_999).is_some());
    assert!(reports.get("worker", 31_000).is_none());
}

#[tokio::test]
async fn stats_keep_full_totals_beyond_both_detail_limits() {
    let dir = tempfile::tempdir().unwrap();
    let running = Running::start(config(&vars(dir.path()))).await;
    let store = running.store();
    let l1 = running.host("L1");
    let ax = running.host("AXIOMS");
    register(store, "busy");
    store
        .update_trust("busy", |trust| trust.state = TrustState::Active)
        .unwrap();
    assert_eq!(l1.enqueue(&payload("job")).await.0, 200);
    run_job(store, "L1", "lean4:l1", "busy");
    let now = now_ms();
    store.touch_worker("busy", now - 60_000).unwrap();
    register(store, "outside");
    store.touch_worker("outside", now - 86_400_001).unwrap();

    // Bulk-load the synthetic pool in the test database. Each group of five
    // has two ready workers, one probing, one quarantined and one offline.
    // "busy" is worker zero and older than every other ready worker.
    let mut db = rusqlite::Connection::open(dir.path().join("store/pmev.sqlite3")).unwrap();
    let mut previous = 1;
    for (size, online, quarantined) in [
        (1_999, 800, 400),
        (2_000, 800, 400),
        (2_001, 801, 400),
        (10_000, 4_000, 2_000),
    ] {
        let tx = db.transaction().unwrap();
        {
            let mut insert = tx
                .prepare(
                    "INSERT INTO workers (worker_id, member_id, memory_tier, total_ram_mb,
                         sandbox_cap_ram_mb, zram_cap_mb, cpu_logical_cores, nat_type, uplink_kbps,
                         isp_region_tag, trust_state, last_seen_at_ms)
                     VALUES (?1, ?1, 1, 16384, 8192, 0, 8, 'cone', 20000, 'test', ?2, ?3)",
                )
                .unwrap();
            for i in previous..size {
                let (trust, age) = match i % 5 {
                    0 => ("active", 0),
                    1 => ("high_trust", 0),
                    2 => ("probation", 0),
                    3 => ("quarantined", 0),
                    _ => ("active", 180_000),
                };
                let seen_at = i64::try_from(now - age).unwrap();
                insert
                    .execute(rusqlite::params![format!("node-{i}"), trust, seen_at])
                    .unwrap();
            }
        }
        tx.commit().unwrap();
        previous = size;
        let snapshot = store
            .host_stats("L1", "L1", now, now - 86_400_000, now - 120_000, 2_000)
            .unwrap();
        assert_eq!(snapshot.workers.len(), size.min(2_000));
        if size == 10_000 {
            assert!(snapshot
                .workers
                .iter()
                .all(|w| w.record.profile.worker_id != "busy"));
        }
        let stats = read_stats(&l1).await;
        assert_eq!(stats["total_workers"], size);
        assert_eq!(stats["online_workers"], online, "{size} workers");
        assert_eq!(stats["trusted_workers"], 0);
        assert_eq!(stats["draft_workers"], 0);
        assert_eq!(stats["total_slots"], 1);
        assert_eq!(stats["capacity_partial"], true);
        assert_eq!(stats["jobs_reported"], false);
        assert_eq!(stats["quarantined_workers"], quarantined);
        assert_eq!(stats["busy_slots"], 1);
        assert_eq!(stats["leased_jobs"], 1);
        let rows = stats["workers"].as_array().unwrap();
        assert!(!rows.is_empty() && rows.len() < snapshot.workers.len());
        assert!(rows.iter().all(|r| r["worker_id"] != "busy"));
    }

    // The same old node now belongs to AXIOMS, yet it still contributes a
    // busy slot to L1 beyond the detail cutoff. Host sums are order independent.
    assert_eq!(ax.enqueue(&axioms_payload("other")).await.0, 200);
    run_job(store, "AXIOMS", "lean4:axioms", "busy");
    let left = read_stats(&l1).await;
    let right = read_stats(&ax).await;
    assert_eq!(right["workers"][0]["worker_id"], "busy");
    assert_eq!(right["workers"][0]["active_jobs"], 2);
    assert_eq!(right["total_workers"], 1);
    assert_eq!(left["busy_slots"], 2);
    assert_eq!(right["busy_slots"], 2);
    for sources in [[&left, &right], [&right, &left]] {
        let mut ids = std::collections::BTreeSet::new();
        for source in sources {
            for row in source["workers"].as_array().unwrap() {
                assert!(ids.insert(row["worker_id"].as_str().unwrap()));
            }
        }
        let sum = |key: &str| {
            sources
                .iter()
                .map(|s| s[key].as_u64().unwrap())
                .sum::<u64>()
        };
        assert_eq!(sum("total_workers"), 10_000);
        assert_eq!(sum("online_workers"), 4_000);
        assert_eq!(sum("total_slots"), 4);
        assert_eq!(sum("busy_slots"), 4);
        assert_eq!(sum("leased_jobs"), 4);
    }
    running.stop().await;
}

fn assert_shared_worker(l1: &Value, ax: &Value, busy: u64, queued: u64, leased: u64) {
    for sources in [[l1, ax], [ax, l1]] {
        // A duplicate would make pm-service ignore that source's slot totals.
        let mut workers = sources
            .iter()
            .flat_map(|s| s["workers"].as_array().unwrap());
        let worker = workers.next().unwrap();
        assert!(workers.next().is_none());
        assert_eq!(worker["worker_id"], "shared");
        assert_eq!(worker["active_jobs"], busy);
        assert!(worker.get("max_concurrency").is_none());
        assert!(worker.get("available_slots").is_none());
        assert!(worker.get("available_trusted_slots").is_none());
        assert!(worker.get("available_draft_slots").is_none());
        assert_eq!(worker["effective_kinds"], json!([]));
        assert_eq!(worker["jobs_reported"], false);
        assert_eq!(worker["participant_shared_drafts"], true);
        let worker_totals = sources
            .iter()
            .map(|source| source["online_workers"].as_u64().unwrap())
            .sum::<u64>();
        let listed_totals = sources
            .iter()
            .map(|source| source["total_workers"].as_u64().unwrap())
            .sum::<u64>();
        assert_eq!(worker_totals, 1);
        assert_eq!(listed_totals, 1);
        for source in sources {
            assert_eq!(source["total_slots"], busy);
            assert_eq!(source["busy_slots"], busy);
            assert_eq!(source["queued_jobs"], queued);
            assert_eq!(source["leased_jobs"], leased);
            let lane_queued: u64 = source["lanes"]
                .as_array()
                .unwrap()
                .iter()
                .map(|lane| {
                    lane["formal_queued"].as_u64().unwrap() + lane["draft_queued"].as_u64().unwrap()
                })
                .sum();
            let lane_leased: u64 = source["lanes"]
                .as_array()
                .unwrap()
                .iter()
                .map(|lane| {
                    lane["formal_leased"].as_u64().unwrap() + lane["draft_leased"].as_u64().unwrap()
                })
                .sum();
            assert_eq!(lane_queued, queued);
            assert_eq!(lane_leased, leased);
        }
    }
}

#[tokio::test]
async fn ready_legacy_worker_marks_capacity_partial_on_non_owner_lane() {
    let dir = tempfile::tempdir().unwrap();
    let running = Running::start(config(&vars(dir.path()))).await;
    register(running.store(), "legacy");
    running
        .store()
        .update_trust("legacy", |trust| trust.state = TrustState::Active)
        .unwrap();
    let stats = read_stats(&running.host("AXIOMS")).await;
    assert_eq!(stats["workers"], json!([])); // L1 owns the idle worker.
    assert_eq!(stats["capacity_partial"], true);
    running.stop().await;
}

#[tokio::test]
async fn stats_count_shared_worker_once_across_lanes_and_central_review() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(&vars(dir.path()));
    cfg.lanes.reverse();
    let running = Running::start(cfg).await;
    let l1 = running.host("L1");
    let ax = running.host("AXIOMS");
    let store = running.store();
    register(store, "shared");
    store
        .update_trust("shared", |trust| trust.state = TrustState::Active)
        .unwrap();
    let snapshot = async || (read_stats(&l1).await, read_stats(&ax).await);
    let (left, right) = snapshot().await;
    assert_shared_worker(&left, &right, 0, 0, 0);
    assert_eq!(left["total_workers"], 1);

    assert_eq!(l1.enqueue(&payload("l1-job")).await.0, 200);
    assert_eq!(ax.enqueue(&axioms_payload("ax-job")).await.0, 200);
    let ax_job = run_job(store, "AXIOMS", "lean4:axioms", "shared");
    let (left, right) = snapshot().await;
    assert_shared_worker(&left, &right, 1, 1, 1);
    assert_eq!(left["queued_jobs"], 1);
    assert_eq!(right["total_workers"], 1);
    assert_eq!(right["leased_jobs"], 1);

    let l1_job = run_job(store, "L1", "lean4:l1", "shared");
    let (left, right) = snapshot().await;
    assert_shared_worker(&left, &right, 2, 0, 2);
    for source in [&left, &right] {
        assert_eq!(source["leased_jobs"], 2);
        assert_eq!(source["busy_slots"], 2);
        assert_eq!(source["total_slots"], 2);
    }

    let report = || WorkerReport::KproofUploaded {
        sha256: "a".repeat(64),
        size_bytes: 1,
    };
    submit(store, &ax_job, report());
    let (left, right) = snapshot().await;
    assert_shared_worker(&left, &right, 1, 0, 2);
    assert_eq!(left["total_workers"], 1);
    assert_eq!(right["busy_slots"], 1);
    assert_eq!(right["leased_jobs"], 2);
    submit(store, &l1_job, report());
    let (left, right) = snapshot().await;
    assert_shared_worker(&left, &right, 0, 0, 2);
    assert_eq!(store.active_leases("shared", now_ms()).unwrap(), 0);
    running.stop().await;
}

#[tokio::test]
async fn stats_single_specialized_lane_owns_idle_workers() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(&vars(dir.path()));
    cfg.lanes.retain(|lane| lane.id == "AXIOMS");
    let running = Running::start(cfg).await;
    register(running.store(), "solo");
    let stats = read_stats(&running.host("AXIOMS")).await;
    assert_eq!(stats["total_workers"], 1);
    assert_eq!(stats["workers"][0]["worker_id"], "solo");
    assert_eq!(stats["workers"][0]["active_jobs"], 0);
    assert_eq!(stats["total_slots"], 0);
    running.stop().await;
}

#[tokio::test]
async fn admin_port_needs_its_own_token_and_names_no_member() {
    let dir = tempfile::tempdir().unwrap();
    let running = Running::start(config(&vars(dir.path()))).await;
    running.host("L1").enqueue(&payload("req-1")).await;
    register(running.store(), "edge-1");
    let address = running.address("admin");
    for path in ["/metrics", "/admin/workers"] {
        assert_eq!(Host::new(address, SUBMIT).get(path).await.0, 401);
        let (status, text) = Host::new(address, ADMIN).get(path).await;
        assert_eq!(status, 200);
        // The id given by `register`. Metric names may speak of members.
        assert!(!text.contains("member-edge-1"), "{text}");
        assert!(!text.contains("member_id"), "{text}");
        assert!(!text.contains("theorem"), "{text}");
        assert!(SECRETS.iter().all(|secret| !text.contains(secret)));
        // Not reachable through the Host port.
        assert_eq!(running.host("L1").get(path).await.0, 404);
    }
    let (_, metrics) = Host::new(address, ADMIN).get("/metrics").await;
    assert!(metrics.contains("pmev_jobs{"), "{metrics}");
    running.stop().await;
}

/// Log output of all tests in this process.
#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl Write for Captured {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn capture_logs() -> Captured {
    static CAPTURED: Mutex<Option<Captured>> = Mutex::new(None);
    static INSTALL: Once = Once::new();
    INSTALL.call_once(|| {
        let captured = Captured::default();
        let writer = captured.clone();
        // Everything, including what HTTP libraries say at trace level about us.
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(move || writer.clone())
            .init();
        *CAPTURED.lock().unwrap() = Some(captured);
    });
    let captured = CAPTURED.lock().unwrap();
    captured.clone().unwrap()
}

#[tokio::test]
async fn secrets_and_sources_stay_out_of_logs_and_errors() {
    let logs = capture_logs();
    let dir = tempfile::tempdir().unwrap();
    let mut vars = vars(dir.path());
    // Nothing listens there, so every delivery fails and is logged.
    vars.insert("PM_VERIFY_HOST_URL".into(), "http://127.0.0.1:9".into());
    vars.insert("PM_VERIFY_HOST_CALLBACK_TOKEN".into(), CALLBACK.into());
    let config = config(&vars);
    let debug = format!("{config:?}");
    let running = Running::start(config).await;
    let host = running.host("L1");
    register(running.store(), "edge-1");
    let order = pmev_store::QuarantineOrder {
        worker_id: "edge-1".into(),
        reason: "canary failed".into(),
        canary_kind: None,
        sample_request_id: None,
    };
    running.store().quarantine_worker(order, now_ms()).unwrap();

    let marker = "theorem Marker.secret_source : True := trivial\n";
    let mut answers = String::new();
    let mut wrong_type = payload_for("req-1", "lean4:l1", "env-v1", marker);
    wrong_type["signatures"] = json!(SUBMIT);
    let mut unknown = payload_for("req-1", "lean4:l1", "env-v1", marker);
    unknown[SUBMIT] = json!(1);
    for body in [
        wrong_type,
        unknown,
        payload_for("req-1", "lean4:l1", "env-v1", marker),
    ] {
        answers += &host.enqueue(&body).await.1.to_string();
    }
    answers += &host.status(SUBMIT).await.1.to_string();
    let stranger = Host::new(running.address("L1"), CALLBACK);
    answers += &stranger.status("req-1").await.1.to_string();
    let path = format!("/v1/{SUBMIT}");
    answers += &host.post(&path, &json!({})).await.1.to_string();

    let failed = Instant::now();
    loop {
        let text = String::from_utf8_lossy(&logs.0.lock().unwrap()).into_owned();
        if text.contains("quarantine notice not confirmed") {
            break;
        }
        assert!(
            failed.elapsed() < Duration::from_secs(15),
            "no delivery was logged"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    running.stop().await;
    let logged = String::from_utf8_lossy(&logs.0.lock().unwrap()).into_owned();
    assert!(logged.contains("listening"), "the log was not captured");
    for (name, text) in [("log", &logged), ("answers", &answers), ("debug", &debug)] {
        for secret in SECRETS {
            assert!(!text.contains(secret), "{name} contains a secret");
        }
        assert!(
            !text.contains("Marker.secret_source"),
            "{name} contains a source"
        );
    }
}

#[cfg(windows)]
#[test]
fn same_host_plans_are_refused_where_they_cannot_be_checked() {
    let dir = tempfile::tempdir().unwrap();
    let mut vars = vars(dir.path());
    vars.insert(
        "PM_VERIFY_PLANS".into(),
        dir.path().to_str().unwrap().into(),
    );
    assert!(ServerConfig::load(&|name| Ok(vars.get(name).cloned())).is_err());
}

/// The plan the Host writes before `POST /v1/enqueue`.
#[cfg(unix)]
fn write_plan(
    directory: &std::path::Path,
    request_id: &str,
    mode: u32,
) -> (Value, std::path::PathBuf) {
    use std::os::unix::fs::PermissionsExt;
    let body = payload(request_id);
    let plan = json!({
        "request": body["request"], "source": body["source"],
        "signatures": body["signatures"], "allowed_imports": [],
        "lean": "/opt/secret-toolchain/bin/lean", "lake": "/opt/secret-toolchain/bin/lake",
        "directory": "/srv/secret-workspace", "revision": "a".repeat(40),
        "toolchain": "leanprover/lean4:v4.36.0", "manifest_sha256": "b".repeat(64),
        "timeout_secs": 180, "memory_mb": 4096,
    });
    let path = directory.join(pmev_contract::pm_v1::plan_file_name(request_id));
    std::fs::write(&path, plan.to_string()).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
    (body["request"].clone(), path)
}

#[cfg(unix)]
#[tokio::test]
async fn same_host_plan_limits_the_large_leaf_extension() {
    let dir = tempfile::tempdir().unwrap();
    let plans = tempfile::tempdir().unwrap();
    let mut env = vars(dir.path());
    env.insert(
        "PM_VERIFY_PLANS".into(),
        plans.path().to_str().unwrap().into(),
    );
    env.insert("PM_VERIFY_LARGE_LEAF_TIMEOUT_SECS".into(), "1200".into());
    let running = Running::start(config(&env)).await;
    let host = running.host("L1");
    for (id, timeout, expected) in [
        ("plan-default", None, 180),
        ("plan-short", Some(60), 180),
        ("plan-long", Some(600), 600),
    ] {
        let (_, path) = write_plan(plans.path(), id, 0o640);
        let mut plan: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        let source = format!(
            "theorem Demo.ok : True := trivial\n{}",
            " ".repeat(256 * 1024)
        );
        let body = payload_for(id, "lean4:l1", "env-v1", &source);
        plan["request"] = body["request"].clone();
        plan["source"] = body["source"].clone();
        if let Some(secs) = timeout {
            plan["timeout_secs"] = json!(secs);
        } else {
            plan.as_object_mut().unwrap().remove("timeout_secs");
        }
        std::fs::write(&path, plan.to_string()).unwrap();
        assert_eq!(host.post("/v1/enqueue", &body["request"]).await.0, 200);
        let job = running.store().job("L1", id).unwrap().unwrap();
        assert_eq!(job.schedule.timeout_secs, expected);
    }
    running.stop().await;
}

#[cfg(unix)]
#[tokio::test]
async fn same_host_plans_are_read_checked_and_stripped() {
    let dir = tempfile::tempdir().unwrap();
    let plans = tempfile::tempdir().unwrap();
    let mut vars = vars(dir.path());
    vars.insert(
        "PM_VERIFY_PLANS".into(),
        plans.path().to_str().unwrap().into(),
    );
    let running = Running::start(config(&vars)).await;
    let host = running.host("L1");
    let rejected = (422, error("plan_rejected"));

    let (request, path) = write_plan(plans.path(), "req-plan", 0o640);
    assert_eq!(
        host.post("/v1/enqueue", &request).await.1["status"],
        "enqueued"
    );
    assert!(path.exists(), "the Host deletes its plans itself");
    let stored = running.store().load_payload("L1", "req-plan").unwrap();
    assert!(!serde_json::to_string(&stored).unwrap().contains("/secret-"));
    // A repeat needs no plan any more, but it must be the same request.
    std::fs::remove_file(&path).unwrap();
    assert_eq!(
        host.post("/v1/enqueue", &request).await.1["status"],
        "replayed"
    );
    let mut changed = request.clone();
    changed["work_version"] = json!(5);
    assert_eq!(host.post("/v1/enqueue", &changed).await.0, 409);

    // Missing, readable by others, a link, a pipe, and the plan of another request.
    let request: Value = payload("req-missing")["request"].clone();
    assert_eq!(host.post("/v1/enqueue", &request).await, rejected);
    let (request, _) = write_plan(plans.path(), "req-open", 0o644);
    assert_eq!(host.post("/v1/enqueue", &request).await, rejected);
    let (request, path) = write_plan(plans.path(), "req-link", 0o640);
    let target = plans.path().join("elsewhere.json");
    std::fs::rename(&path, &target).unwrap();
    std::os::unix::fs::symlink(&target, &path).unwrap();
    assert_eq!(host.post("/v1/enqueue", &request).await, rejected);
    std::fs::remove_file(&path).unwrap();
    let made = std::process::Command::new("mkfifo")
        .arg("-m")
        .arg("640")
        .arg(&path)
        .status();
    assert!(made.unwrap().success());
    let started = Instant::now();
    assert_eq!(host.post("/v1/enqueue", &request).await, rejected);
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "blocked on a pipe"
    );
    let (_, other) = write_plan(plans.path(), "req-other", 0o640);
    let request = payload("req-swapped")["request"].clone();
    let name = pmev_contract::pm_v1::plan_file_name("req-swapped");
    std::fs::rename(other, plans.path().join(name)).unwrap();
    assert_eq!(host.post("/v1/enqueue", &request).await, rejected);
    running.stop().await;
}

#[test]
fn requests_round_trip_through_the_contract() {
    let request: Request = serde_json::from_value(payload("req-1")["request"].clone()).unwrap();
    assert!(request.validate().is_ok());
}
