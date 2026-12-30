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
    let lease = store.claim(filter, now_ms()).unwrap().unwrap().lease;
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
