//! The edge listener over real HTTP, against a stand-in for the Host.

mod canary_inventory;
#[path = "../common/mod.rs"]
mod common;
mod draft_probation;
mod extensions;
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

include!("rig.rs");
include!("node.rs");

// Keep the original test names at the crate root for libtest filters.
include!("access_control.rs");
include!("canaries.rs");
include!("central_review.rs");
include!("claims_and_leases.rs");
include!("heartbeat.rs");
include!("large_certificates.rs");
include!("payloads.rs");
include!("pending_certificates.rs");
include!("reputation.rs");
include!("resource_limits.rs");
include!("submissions.rs");
