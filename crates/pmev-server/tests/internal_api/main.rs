//! End-to-end tests of the Host-facing listeners over real sockets.

#[path = "../common/mod.rs"]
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

async fn read_stats(host: &Host) -> Value {
    let (status, text) = host.get("/v1/stats").await;
    assert_eq!(status, 200);
    assert!(text.len() < 262_144);
    serde_json::from_str(&text).unwrap()
}

// Keep the original test names at the crate root for libtest filters.
include!("enqueue.rs");
include!("admission.rs");
include!("leaf_limits.rs");
include!("http.rs");
include!("jobs.rs");
include!("stats.rs");
include!("capacity.rs");
include!("shared_workers.rs");
include!("privacy.rs");
include!("plans.rs");
