use super::*;
use axum::{
    body::Bytes,
    http::{HeaderMap, StatusCode},
    routing::post,
    Json, Router,
};
use pmev_contract::{edge_v2::NatType, tier::MemoryTier};
use pmev_store::{StoreOptions, WorkerProfile, UPTIME_WINDOW_MS};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};

const START: u64 = 1_798_597_800_000;
const END: u64 = START + UPTIME_WINDOW_MS;
const TOKEN: &str = "test-service-credential-only-for-loopback";

fn open(path: &std::path::Path, now: u64) -> Store {
    Store::open(
        path,
        StoreOptions {
            uptime_from_ms: Some(now),
            ..StoreOptions::default()
        },
    )
    .unwrap()
}

fn register(store: &Store, worker: &str, member: &str, slots: u64) {
    store
        .register_worker(
            WorkerProfile {
                worker_id: worker.into(),
                member_id: member.into(),
                display_name: Some("untrusted".into()),
                memory_tier: MemoryTier::T1_16G,
                total_ram_mb: 16384,
                sandbox_cap_ram_mb: 8192,
                zram_cap_mb: 0,
                cpu_logical_cores: 8,
                nat_type: NatType::Cone,
                uplink_kbps: 10000,
                isp_region_tag: "test".into(),
                iroh_node_id: None,
            },
            START,
        )
        .unwrap();
    for i in 0..slots {
        store
            .record_heartbeat(worker, START + i * 15_000, true, Some(member == "alice"))
            .unwrap();
    }
}

#[tokio::test]
async fn points_retry_reopens_exact_roster_and_resumes_at_failed_worker() {
    let dir = tempfile::tempdir().unwrap();
    let store = open(dir.path(), START);
    register(&store, "worker_08", "bob", 60);
    register(&store, "worker_07", "alice", 120);
    let received = Arc::new(Mutex::new(Vec::new()));
    let calls = received.clone();
    let app = Router::new().route(
        "/v1/claims",
        post(move |headers: HeaderMap, body: Bytes| {
            let calls = calls.clone();
            async move {
                assert_eq!(headers["authorization"], format!("Bearer {TOKEN}"));
                assert_eq!(headers["content-type"], "application/json");
                let request: Value = serde_json::from_slice(&body).unwrap();
                let mut calls = calls.lock().unwrap();
                calls.push(body);
                let mut decision = json!({
                    "idempotency_key": request["idempotency_key"], "user_id": request["user_id"],
                    "granted": false, "decision_code": "REJECTED_VERIFIER_HEALTH",
                });
                match calls.len() {
                    1 => {
                        decision["granted"] = json!(true);
                        decision["decision_code"] = json!("GRANTED_REALTIME");
                    }
                    2 => {
                        return (
                            StatusCode::SERVICE_UNAVAILABLE,
                            Json(json!({"detail": TOKEN})),
                        )
                    }
                    3 => return (StatusCode::CONFLICT, Json(json!({}))),
                    4 => decision["idempotency_key"] = json!("unrelated"),
                    _ => {}
                }
                (StatusCode::OK, Json(decision))
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = Pusher::new(&CallbackConfig {
        origin: format!("http://{}", listener.local_addr().unwrap()),
        token: Secret::new(TOKEN).unwrap(),
    })
    .unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    assert_eq!(client.pass(&store, END - 1).await, Ok(false));
    let error = client.pass(&store, END).await.unwrap_err();
    assert_eq!(error, Failure::Status(503));
    assert!(!format!("{error:?}").contains(TOKEN));
    assert_eq!(error.delay(0), Duration::from_secs(5));
    assert_eq!(error.delay(1), Duration::from_secs(10));
    assert_eq!(error.delay(100), MAX_BACKOFF);
    drop(store);

    let store = open(dir.path(), END);
    register(&store, "worker_09", "eve", 1);
    store
        .record_heartbeat("worker_08", END - 1, false, Some(false))
        .unwrap();
    assert_eq!(client.pass(&store, END).await, Err(Failure::Status(409)));
    assert_eq!(client.pass(&store, END).await, Err(Failure::InvalidReply));
    assert_eq!(client.pass(&store, END).await, Ok(true));
    assert_eq!(client.pass(&store, END).await, Ok(false));
    server.abort();
    let calls = received.lock().unwrap();
    assert_eq!(calls.len(), 5);
    let first: Value = serde_json::from_slice(&calls[0]).unwrap();
    let expected: Value = serde_json::from_str(include_str!("claim.json")).unwrap();
    assert_eq!(first, expected);
    let second: Value = serde_json::from_slice(&calls[1]).unwrap();
    assert_eq!(second["evidence"]["workers"], first["evidence"]["workers"]);
    assert_eq!(
        second["idempotency_key"],
        "pmev:win:20261230T0230:worker_08"
    );
    assert_eq!(second["user_id"], "bob");
    assert_eq!(second["member_login"], "bob");
    assert_eq!(second["evidence"]["worker_id"], "worker_08");
    assert!(calls[2..].iter().all(|body| body == &calls[1]));
}
