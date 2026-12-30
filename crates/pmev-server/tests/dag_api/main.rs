//! `/v1/enqueue-dag` over real sockets and with the real store, and that no other way
//! in accepts its capabilities. The center's reviews are made up by the tests: sealing
//! and the closure review do not exist yet.

#[path = "../common/mod.rs"]
mod common;

use common::*;
use pmev_contract::lane::LeanLane;
use pmev_contract::pm_v1::{FailureClass, Outcome, Receipt};
use pmev_scheduler::dag_l2::{
    module_payload, Certificate, DagOutcome, Plan, Progress, ProgressError, DAG_CAPABILITY,
    MODULE_CAPABILITY,
};
use pmev_server::app::lane_signer;
use pmev_server::config::{ConnectionLimits, LaneConfig, Secret, ServerConfig};
use pmev_server::dag_api::{router, DagLane, MAX_BODY_BYTES};
use pmev_server::http_util::serve;
use pmev_server::internal_api::StoreGates;
use pmev_server::now_ms;
use pmev_store::{Store, StoreError, StoreOptions, Verdict};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::watch;

const TOKEN: &str = "e2e-dag-submit-token-0123456789abcdef";
const LANE: &str = "DAG_L2";

fn sha(text: &str) -> String {
    hex::encode(Sha256::digest(text))
}

fn lane_config(state: &Path) -> LaneConfig {
    let l1 = config(&vars(state)).lanes.remove(0);
    LaneConfig {
        id: LANE.into(),
        lane: LeanLane::DagL2,
        capability: DAG_CAPABILITY.into(),
        environment: "env-dag".into(),
        submit_token: Secret::new(TOKEN).unwrap(),
        canonical_worker_id: Some("dag-center".into()),
        ..l1
    }
}

/// A DAG listener. The store is closed when it is dropped.
struct Rig {
    store: Store,
    host: Host,
    address: SocketAddr,
    _stop: watch::Sender<bool>,
}

async fn rig(state: &Path) -> Rig {
    let store = Store::open(&state.join("store"), StoreOptions::default()).unwrap();
    let lane = DagLane::new(
        &lane_config(state),
        store.clone(),
        StoreGates::default(),
        Duration::from_secs(12),
        Default::default(),
    )
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (stop, shutdown) = watch::channel(false);
    tokio::spawn(serve(
        listener,
        router(lane),
        ConnectionLimits::default(),
        shutdown,
    ));
    Rig {
        store,
        host: Host::new(address, TOKEN),
        address,
        _stop: stop,
    }
}

const DEFS: &str = "def Big.two : Nat := 2\n";

fn module(name: &str, deps: &[&str]) -> (Value, String) {
    let signature = format!("theorem {name}.main : Big.two = 2");
    let source = format!("{signature} := rfl\n");
    let module = json!({
        "module_name": name,
        "role": "proof",
        "source_sha256": sha(&source),
        "deps": deps,
        "imports": ["Init"],
        "signatures": [signature],
    });
    (module, source)
}

/// Root needs A and B, which both need Defs.
fn manifest() -> (Value, Vec<String>) {
    let defs = json!({
        "module_name": "Big.Defs",
        "role": "definitions",
        "source_sha256": sha(DEFS),
        "imports": ["Init"],
    });
    let (mut modules, mut sources) = (vec![defs], vec![DEFS.to_owned()]);
    for (name, deps) in [
        ("Big.A", &["Big.Defs"][..]),
        ("Big.B", &["Big.Defs"]),
        ("Big.Root", &["Big.A", "Big.B"]),
    ] {
        let (module, source) = module(name, deps);
        modules.push(module);
        sources.push(source);
    }
    let manifest = json!({ "schema_version": 1, "root": "Big.Root", "modules": modules });
    (manifest, sources)
}

fn body_of(request_id: &str, manifest: &Value, sources: &[String]) -> Value {
    let manifest = manifest.to_string();
    let payload = payload_for(request_id, DAG_CAPABILITY, "env-dag", &manifest);
    let sources: serde_json::Map<String, Value> =
        sources.iter().map(|s| (sha(s), json!(s))).collect();
    json!({
        "request": payload["request"],
        "manifest": manifest,
        "sources": sources,
        "submitter_member_id": "member-submitter",
    })
}

fn body(request_id: &str) -> Value {
    let (manifest, sources) = manifest();
    body_of(request_id, &manifest, &sources)
}

// Keep the original test names at the crate root.
include!("enqueue.rs");
include!("access.rs");
include!("receipts.rs");
