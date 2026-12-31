//! Exercise the center's authenticated Host route during a draft renewal.
use super::*;
use crate::config::ServerConfig;
use crate::http_util::BlockingGate;
use crate::internal_api::{router, LaneState, StatusWaiters, StoreGates};
use axum::{body::Body, http::Request, Router};
use pmev_contract::edge_v2::CapacityReport;
use serde_json::{json, Value};
use std::time::Duration;
use tokio::sync::{watch, Notify};
use tokio::time::timeout;
use tower::ServiceExt;

const LIMIT: Duration = Duration::from_secs(3);
const TOKEN: &str = "test-submit-admission-0123456789abcdef";

struct Review(Notify);
impl FinalReview for Review {
    fn notify(&self) {}
    fn decisions_healthy(&self) -> bool {
        true
    }
    fn formal_ready(&self, env: &str) -> bool {
        self.0.notify_one();
        env == ENV
    }
}

async fn post(app: &Router, bytes: &[u8]) -> (u16, Value) {
    let request = Request::post("/v1/admit-lean")
        .header("authorization", format!("Bearer {TOKEN}"))
        .header("x-proofmesh-pool-id", "test")
        .header("x-proofmesh-public-l1", "1")
        .body(Body::from(bytes.to_vec()))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status().as_u16();
    let body = response.into_body();
    let body = axum::body::to_bytes(body, 4096).await.unwrap();
    (status, serde_json::from_slice(&body).unwrap())
}

#[tokio::test]
async fn original_request_waits_for_renewal_then_replays_once() {
    exercise(Scenario::Recover).await;
}

#[tokio::test]
async fn shutdown_while_waiting_does_not_seal_a_refusal() {
    exercise(Scenario::Shutdown).await;
}

#[tokio::test]
async fn missed_renewal_deadline_replays_the_same_sealed_refusal_after_recovery() {
    exercise(Scenario::Expire).await;
}

#[tokio::test]
async fn a_submitted_probe_can_wait_but_a_second_order_cannot_fill_another_wait_slot() {
    exercise(Scenario::Pending).await;
}

#[tokio::test]
async fn a_concurrent_retry_can_decide_first_and_the_waiter_replays_that_decision() {
    exercise(Scenario::ConcurrentRetry).await;
}

enum Scenario {
    Recover,
    ConcurrentRetry,
    Pending,
    Shutdown,
    Expire,
}

async fn exercise(scenario: Scenario) {
    let dir = tempfile::tempdir().unwrap();
    let desk = open(&dir, Some(true));
    let store = &desk.store;
    let permit = qualify_draft(&desk);
    for (negative, report) in [(false, cert()), (true, rejected())] {
        submit(store, &exam(&desk, &permit, negative), report);
        desk.judge_all();
    }
    assert!(store.formal_eligible(&permit, now_ms()).unwrap());
    store.bind_pool("test").unwrap();
    let settings = std::collections::HashMap::from([
        ("PM_VERIFY_STATE", dir.path().to_str().unwrap()),
        ("PM_VERIFY_ENVIRONMENT", ENV),
        ("PM_VERIFY_WORKER_ID", "reviewer"),
        ("PM_VERIFY_SUBMIT_TOKEN", TOKEN),
        ("PM_VERIFY_RECEIPT_KEY", "0123456789abcdef0123456789abcdef"),
    ]);
    let cfg = ServerConfig::load(&|key| Ok(settings.get(key).map(|s| s.to_string()))).unwrap();
    let (stop, rx) = watch::channel(false);
    let writes = BlockingGate::new(1, LIMIT);
    let gates = StoreGates {
        writes: writes.clone(),
        ..Default::default()
    };
    let mut lane = LaneState::for_pool(
        &cfg.lanes[0],
        &cfg.lanes,
        store.clone(),
        gates,
        cfg.limits.body_timeout,
        desk.metrics.clone(),
        Default::default(),
        None,
        StatusWaiters::new(),
        rx,
    );
    let review = Arc::new(Review(Notify::new()));
    Arc::get_mut(&mut lane).unwrap().enable_admission(
        "test",
        &cfg.lanes,
        Some(review.clone()),
        Some("reviewer".into()),
        cfg.limits,
    );
    let app = router(lane);
    let reports = &desk.capacity_reports;
    let ram = Some(16_384);
    let advertise = |id: &str, kind: LeanLane, busy: bool| {
        let cap = CapacityReport {
            configured_slots: 1,
            effective_slots: 1,
            active_slots: u16::from(busy),
            available_slots: u16::from(!busy),
            capabilities: [DRAFT_CAPABILITY.into(), "lean4:l1".into()].into(),
            toolchains: ["leanprover/lean4:v4.36.0".into()].into(),
            private_packs: false,
            capacity_reason: if busy { "slots_busy" } else { "ok" }.into(),
        };
        let mut live = reports.after_trust_check(id, None).unwrap();
        let center = kind == LeanLane::L1;
        let kinds = vec![kind.name().into()];
        live.report_for_worker(
            id,
            cap,
            kinds,
            center,
            center,
            !center,
            !center,
            ram,
            now_ms(),
        );
        if center {
            live.reviewer_offer(id, "Carol".into(), 4096);
        }
    };
    advertise("reviewer", LeanLane::L1, false);
    let task = sample::make_for(ENV, &mut Checker, false, &permit.scope, true).unwrap();
    let mut payload = task.job.payload;
    let id = format!("pmformal-{}", sha256_hex(b"renewal"));
    payload.request.request_id = id.clone();
    payload.submitter_member_id = Some("author".into());
    let bytes = serde_json::to_vec_pretty(&payload).unwrap();
    let db = rusqlite::Connection::open(dir.path().join("pmev.sqlite3")).unwrap();
    let counts = || -> (u32, u32, u32) {
        db.query_row(
            "SELECT (SELECT count(*) FROM admission_orders WHERE request_id=?1),
                (SELECT count(*) FROM jobs WHERE request_id=?1),
                (SELECT count(*) FROM admission_reservations)",
            [&id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap()
    };
    db.execute(
        "UPDATE draft_restrictions SET jobs_remaining=0,retest_due_ms=?1 WHERE worker_id=?2",
        rusqlite::params![i64::try_from(now_ms() - 435).unwrap(), WORKER],
    )
    .unwrap();
    let scope = reports.draft_scope().unwrap();
    let pending = matches!(scenario, Scenario::Pending);
    if pending {
        submit_draft(&desk, WORKER, &scope, true);
        assert!(store.has_pending_draft_probe(WORKER).unwrap());
    }
    advertise(WORKER, LeanLane::L1Draft, pending);
    assert!(!store.formal_eligible(&permit, now_ms()).unwrap());
    assert!(reports.permit(WORKER, now_ms(), 0).is_none());
    let original = post(&app, &bytes);
    tokio::pin!(original);
    tokio::select! {
        result = &mut original => panic!("premature decision: {result:?}"),
        result = timeout(LIMIT, review.0.notified()) => result.unwrap(),
    }
    // The review check runs inside the sole write gate. Wait for its release.
    writes.run(|| Ok(())).await.unwrap();
    assert!(timeout(Duration::from_millis(20), &mut original)
        .await
        .is_err());
    assert_eq!(counts(), (0, 0, 0));
    if matches!(scenario, Scenario::Shutdown) {
        stop.send(true).unwrap();
        let answer = timeout(LIMIT, original).await.unwrap();
        assert_eq!(answer, (503, json!({"error":"queue_busy"})));
        assert_eq!(counts(), (0, 0, 0));
        return;
    }
    let refusal = if matches!(scenario, Scenario::Expire | Scenario::ConcurrentRetry) {
        // A waiting request has no claim on its ID. Even an identical retry
        // can commit the first decision while the sole grace slot is taken.
        let answer = if matches!(scenario, Scenario::ConcurrentRetry) {
            timeout(LIMIT, post(&app, &bytes)).await.unwrap()
        } else {
            timeout(Duration::from_secs(8), &mut original)
                .await
                .unwrap()
        };
        assert_eq!(answer.0, 503);
        assert_eq!(answer.1["error"], "queue_capacity_exceeded");
        assert_eq!(answer.1["request_id"], id);
        assert_eq!(answer.1["pool_id"], "test");
        assert_eq!(answer.1["body_sha256"], sha256_hex(&bytes));
        assert_eq!(answer.1["sealed"], true);
        assert_eq!(counts(), (1, 0, 0));
        Some(answer)
    } else {
        None
    };
    if pending {
        // The first future still holds the lane's sole grace slot. A different
        // order can get a normal decision without waiting for this verdict.
        let mut other = payload.clone();
        other.request.request_id = format!("pmformal-{}", sha256_hex(b"second"));
        let second = serde_json::to_vec(&other).unwrap();
        let (status, answer) = timeout(LIMIT, post(&app, &second)).await.unwrap();
        assert_eq!(status, 503);
        assert_eq!(answer["request_id"], other.request.request_id);
        assert_eq!(answer["sealed"], true);
        assert_eq!(counts(), (0, 0, 0));
        desk.judge_all();
        advertise(WORKER, LeanLane::L1Draft, false);
    } else {
        pass_draft(&desk, WORKER, &scope, true);
    }
    assert!(!store.formal_eligible(&permit, now_ms()).unwrap());
    pass_draft(&desk, WORKER, &scope, false);
    assert!(store.formal_eligible(&permit, now_ms()).unwrap());
    reports.formal_offer(WORKER, Some((permit, 4096)));
    // Draining stops grace waits, not lookups of an existing decision.
    if let Some(refusal) = refusal {
        if matches!(scenario, Scenario::ConcurrentRetry) {
            assert_eq!(timeout(LIMIT, original).await.unwrap(), refusal);
        }
        assert_eq!(post(&app, &bytes).await, refusal);
        stop.send(true).unwrap();
        assert_eq!(post(&app, &bytes).await, refusal);
    } else {
        let (status, ack) = timeout(LIMIT, original).await.unwrap();
        assert_eq!(status, 200);
        assert_eq!(ack["request_id"], id);
        assert_eq!(ack["status"], "enqueued");
        assert!(ack["enqueue_seq"].is_u64());
        stop.send(true).unwrap();
        let (status, replay) = post(&app, &bytes).await;
        assert_eq!(status, 200);
        assert_eq!(replay["status"], "replayed");
        assert_eq!(replay["enqueue_seq"], ack["enqueue_seq"]);
    }
    payload.submitter_member_id = Some("different-author".into());
    assert_eq!(
        post(&app, &serde_json::to_vec(&payload).unwrap()).await.0,
        409
    );
    let accepted = u32::from(matches!(scenario, Scenario::Recover | Scenario::Pending));
    assert_eq!(counts(), (1, accepted, accepted));
}
