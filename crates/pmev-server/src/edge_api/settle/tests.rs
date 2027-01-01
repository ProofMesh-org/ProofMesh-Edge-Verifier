use super::{LaneConfig, Settler, Store, StoreError, BATCH};
use crate::config::ServerConfig;
use crate::now_ms;
use pmev_contract::edge_v2::NatType;
use pmev_contract::pm_v1::{InternalJobState, Receipt};
use pmev_contract::tier::MemoryTier;
use pmev_store::{
    ClaimFilter, JobSchedule, NewJob, StoreOptions, Submission, WorkerProfile, WorkerReport,
};
use serde_json::json;
use std::path::Path;

fn lanes(state: &Path) -> Vec<LaneConfig> {
    let vars = [
        ("PM_VERIFY_STATE", state.to_str().unwrap()),
        ("PM_VERIFY_BIND", "127.0.0.1:0"),
        ("PM_VERIFY_ENVIRONMENT", "env-v1"),
        (
            "PM_VERIFY_SUBMIT_TOKEN",
            "unit-submit-token-0123456789abcdef-01",
        ),
        (
            "PM_VERIFY_RECEIPT_KEY",
            "unit-receipt-key-0123456789abcdef-001",
        ),
        ("PM_VERIFY_RECEIPT_KEY_ID", "k1"),
    ];
    let get = |name: &str| {
        let found = vars.iter().find(|(key, _)| *key == name);
        Ok(found.map(|(_, value)| (*value).to_owned()))
    };
    ServerConfig::load(&get).unwrap().lanes
}

/// A job whose worker reported, waiting for a receipt.
fn reported(store: &Store, id: &str, report: WorkerReport) {
    reported_as("lean4:l1", store, id, report);
}

fn reported_as(capability: &str, store: &Store, id: &str, report: WorkerReport) {
    report_job(capability, store, id, report, None);
}

fn report_job(
    capability: &str,
    store: &Store,
    id: &str,
    report: WorkerReport,
    pilot: Option<&Path>,
) {
    let payload = json!({
        "request": {
            "schema_version": 1, "request_id": id, "project_id": "p", "bench_id": "lean4",
            "manifest_version": "m1", "work_id": "w", "work_version": 1, "delivery_id": "d",
            "capability": capability, "environment_id": "env-v1",
            "content_sha256": super::super::sha256_hex(b"x"),
        },
        "source": "x", "signatures": ["theorem T : True"], "allowed_imports": [],
        "submitter_member_id": "submitter", "target_module": "T",
    });
    let job = NewJob {
        lane_id: "L1".into(),
        payload: serde_json::from_value(payload).unwrap(),
        request_envelope: None,
        schedule: JobSchedule::default(),
    };
    store.enqueue(job, now_ms()).unwrap();
    let filter = ClaimFilter {
        lane_id: "L1".into(),
        worker_id: "worker".into(),
        capabilities: vec![capability.into()],
        ip_prefix_16: "203.0".into(),
        start_ttl_ms: 30_000,
        trusted: true,
        memory_cap_mb: 8_192,
        request_id: None,
        environment_ids: vec!["env-v1".into()],
    };
    let lease = if let Some(path) = pilot {
        // A previously admitted order already returned for a center run.
        // All later transitions use the listener's public writer API.
        store.bind_pool("test-pool").unwrap();
        let db = rusqlite::Connection::open(path.join("store/pmev.sqlite3")).unwrap();
        assert_eq!(
            db.execute(
                "INSERT INTO admission_orders
            (request_id,lane_id,payload_sha256,public_l1,job_id,decided_ms)
            SELECT request_id,lane_id,payload_sha256,1,job_id,1 FROM jobs WHERE request_id=?1",
                [id]
            )
            .unwrap(),
            1
        );
        assert_eq!(
            db.execute("UPDATE jobs SET center_only=1 WHERE request_id=?1", [id])
                .unwrap(),
            1
        );
        let named = ClaimFilter {
            request_id: Some(id.into()),
            ..filter
        };
        store
            .claim_reviewer(named, 1, "worker", now_ms())
            .unwrap()
            .unwrap()
            .lease
    } else {
        store.claim(filter, now_ms()).unwrap().unwrap().lease
    };
    store
        .start(&lease.lease_ref(), "worker", 60_000, now_ms())
        .unwrap();
    let submission = Submission {
        lease: lease.lease_ref(),
        worker_id: "worker".into(),
        digest: super::super::sha256_hex(id.as_bytes()),
        report,
    };
    store.submit(submission, now_ms()).unwrap();
}

fn store_in(dir: &Path) -> Store {
    let store = Store::open(&dir.join("store"), StoreOptions::default()).unwrap();
    let profile = WorkerProfile {
        worker_id: "worker".into(),
        member_id: "member".into(),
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
    store
}

#[tokio::test]
async fn blocked_formal_callback_does_not_hold_recovery_or_legacy_signing() {
    use crate::config::{CallbackConfig, Secret};
    use axum::{routing::post, Json, Router};
    use std::{sync::Arc, time::Duration};
    use tokio::sync::{watch, Notify};
    use tokio::time::timeout;

    const ORDER: &str = "pmformal-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let dir = tempfile::tempdir().unwrap();
    let store = store_in(dir.path());
    let mut lanes = lanes(dir.path());
    lanes[0].canonical_worker_id = Some("signing-center".into());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let callback = CallbackConfig {
        origin: format!("http://{}", listener.local_addr().unwrap()),
        token: Secret::new("t".repeat(40)).unwrap(),
    };
    let requested = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let (seen, go) = (requested.clone(), release.clone());
    let id = "d0b43653-2fad-449a-9120-598fbd3d512c";
    let route = post(move |Json(body): Json<serde_json::Value>| async move {
        assert_eq!(body["request_id"], ORDER);
        assert_eq!(body["worker_id"], "worker");
        assert_eq!(body["member_id"], "member");
        assert_eq!(body["passed"], false);
        assert!(body["permit_id"].is_null() && body["certificate_sha256"].is_null());
        seen.notify_one();
        go.notified().await;
        Json(json!({"decision_id":id,"approved":true,"retired":false}))
    });
    let app = Router::new().route("/api/internal/verifiers/formal/decide", route);
    let host = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let settler = Arc::new(
        Settler::new(store.clone(), dir.path(), &lanes)
            .unwrap()
            .with_formal_callback(Some(callback)),
    );
    let failure = || WorkerReport::Failed {
        detail: "center says no".into(),
        confirmations: 1,
    };
    report_job("lean4:l1", &store, ORDER, failure(), Some(dir.path()));
    let (stop, shutdown) = watch::channel(false);
    // No Host operation is allowed during recovery.
    let deadline = Duration::from_secs(5);
    timeout(deadline, settler.clone().recover(shutdown.clone()))
        .await
        .unwrap();
    assert!(store.next_formal_decision(None).unwrap().is_some());
    let ready = Arc::new(Notify::new());
    let decisions = tokio::spawn(settler.clone().run_decisions(
        ready.clone(),
        None,
        Arc::default(),
        shutdown.clone(),
    ));
    timeout(deadline, requested.notified()).await.unwrap();
    reported(&store, "legacy", failure());
    timeout(deadline, settler.clone().recover(shutdown))
        .await
        .unwrap();
    let status = |id| store.job_status("L1", id).unwrap().unwrap().view;
    assert!(status("legacy").signed.is_some());
    assert!(status(ORDER).signed.is_none());
    release.notify_one();
    timeout(deadline, ready.notified()).await.unwrap();
    assert_eq!(settler.pass(), Ok(0));
    let signed = status(ORDER).signed.unwrap();
    assert!(settler.lanes["L1"].signer.verify(&signed));
    let receipt: Receipt = serde_json::from_str(&signed.payload).unwrap();
    assert_eq!(receipt.worker_id, "signing-center");
    assert_eq!(
        receipt.detail,
        Some(format!("pmev-decision-v1 {id}\ncenter says no"))
    );
    stop.send(true).unwrap();
    decisions.await.unwrap();
    host.abort();
}

#[test]
fn a_stale_settler_page_cannot_replace_the_winning_receipt() {
    let dir = tempfile::tempdir().unwrap();
    let store = store_in(dir.path());
    let settler = Settler::new(store.clone(), dir.path(), &lanes(dir.path())).unwrap();
    let failure = |detail: &str| WorkerReport::Failed {
        detail: detail.into(),
        confirmations: 1,
    };
    reported(&store, "retry", failure("first worker"));
    // Simulate a paused settler between reading its page and signing.
    let old = store.pending_verifications(None, 1).unwrap().pop().unwrap();
    let now = now_ms();
    let mut replacement = store.worker("worker").unwrap().unwrap().profile;
    replacement.worker_id = "other".into();
    replacement.member_id = "member-other".into();
    store.register_worker(replacement, now).unwrap();
    let order = pmev_store::QuarantineOrder {
        worker_id: "worker".into(),
        reason: "failed canary".into(),
        canary_kind: None,
        sample_request_id: None,
    };
    assert_eq!(store.quarantine_worker(order, now), Ok(1));
    let filter = ClaimFilter {
        lane_id: "L1".into(),
        worker_id: "other".into(),
        capabilities: vec!["lean4:l1".into()],
        ip_prefix_16: "204.0".into(),
        start_ttl_ms: 30_000,
        trusted: true,
        memory_cap_mb: 8_192,
        request_id: Some("retry".into()),
        environment_ids: vec!["env-v1".into()],
    };
    let lease = store
        .claim_and_start(filter, 60_000, now)
        .unwrap()
        .unwrap()
        .lease;
    let report = Submission {
        lease: lease.lease_ref(),
        worker_id: "other".into(),
        digest: super::super::sha256_hex(b"second worker"),
        report: failure("second worker"),
    };
    store.submit(report, now).unwrap();
    assert_eq!(settler.pass(), Ok(0));
    let view = store.job_status("L1", "retry").unwrap().unwrap().view;
    let signed = view.signed.unwrap();
    let winner: Receipt = serde_json::from_str(&signed.payload).unwrap();
    assert_eq!(winner.lease_id, lease.lease_id);
    assert_eq!(settler.settle(&old), Err(StoreError::AlreadySettled));
    let saved = settler.lanes["L1"].signer.load(&winner).unwrap();
    assert_eq!(saved, Some(signed));
}

#[test]
fn nothing_is_signed_for_a_module_of_a_dag() {
    let dir = tempfile::tempdir().unwrap();
    let store = store_in(dir.path());
    let failed = WorkerReport::Failed {
        detail: "error: no".into(),
        confirmations: 1,
    };
    let fault = WorkerReport::OomExceededTier {
        detail: "oom ceiling hit".into(),
        next: pmev_store::ResourceDecision::Finish,
        exclude_member: false,
        state: "{}".into(),
    };
    reported_as("lean4:dag-module", &store, "module-failed", failed.clone());
    reported_as("lean4:dag-module", &store, "module-fault", fault);
    reported(&store, "leaf", failed);
    let settler = Settler::new(store.clone(), dir.path(), &lanes(dir.path())).unwrap();
    // `lean4:dag-module` jobs are skipped cleanly without counting as settler errors.
    assert_eq!(settler.pass(), Ok(0));
    // Internal DAG module jobs are hidden from `/v1/status` (D30) and never signed.
    for id in ["module-failed", "module-fault"] {
        assert!(store.job_status("L1", id).unwrap().is_none());
        assert_eq!(
            store.job("L1", id).unwrap().unwrap().state,
            InternalJobState::VerifyingCentral
        );
    }
    assert!(store
        .job_status("L1", "leaf")
        .unwrap()
        .unwrap()
        .view
        .signed
        .is_some());
}

#[test]
fn a_pass_goes_beyond_a_batch_of_waiting_certificates() {
    let dir = tempfile::tempdir().unwrap();
    let store = store_in(dir.path());
    // More than one batch that only the central review can end comes first.
    let waiting = 2 * BATCH + 1;
    for n in 0..waiting {
        let report = WorkerReport::KproofUploaded {
            sha256: super::super::sha256_hex(&n.to_le_bytes()),
            size_bytes: 1,
        };
        reported(&store, &format!("passed-{n}"), report);
    }
    for n in 0..=BATCH {
        let report = WorkerReport::Failed {
            detail: "error: no".into(),
            confirmations: 1,
        };
        reported(&store, &format!("failed-{n}"), report);
    }
    let settler = Settler::new(store.clone(), dir.path(), &lanes(dir.path())).unwrap();
    assert_eq!(settler.pass(), Ok(0));
    let state = |id: String| store.job("L1", &id).unwrap().unwrap().state;
    for n in 0..=BATCH {
        assert_eq!(state(format!("failed-{n}")), InternalJobState::Completed);
    }
    for n in 0..waiting {
        let waits = InternalJobState::VerifyingCentral;
        assert_eq!(state(format!("passed-{n}")), waits);
    }
    // The certificates of all of them are kept, not only those of the first page.
    let needed = super::super::needed_certificates(&store).unwrap();
    assert_eq!(needed.len(), waiting as usize);
}
