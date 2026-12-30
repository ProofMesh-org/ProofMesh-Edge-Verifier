//! The shadow relay between a client that behaves like the Host and two verifiers.
//! The previous verifier is always a local fake, the new one a fake or our server.

#[path = "../common/mod.rs"]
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

include!("fake.rs");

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

fn kinds(report: &Report, scope: &str) -> Vec<(String, String, u64)> {
    let tallies = report.tallies.iter().filter(|tally| tally.scope == scope);
    tallies
        .map(|tally| (tally.class.clone(), tally.kind.clone(), tally.count))
        .collect()
}

// Keep the tests at the shadow target root for --exact filters.
include!("relay.rs");
include!("comparison.rs");
include!("access.rs");
