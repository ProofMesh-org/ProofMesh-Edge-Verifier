//! Placement, custody and escalation over the edge listener, with real HTTP and SQLite.

#[path = "../common/mod.rs"]
mod common;
#[path = "../common/custody_pack.rs"]
mod custody_pack;

use axum::http::StatusCode;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use common::{config, identity_host, payload_for, vars};
use custody_pack::{pack, Pack, TOOLCHAIN};
use pmev_contract::cache_digest::BaselineFilter;
use pmev_contract::edge_v2::*;
use pmev_contract::pm_v1::InternalJobState;
use pmev_contract::tier::MemoryTier;
use pmev_server::edge_api::{
    self, EdgeConfig, EdgeEnvironment, EdgeHooks, EdgeSetup, UploadTimeouts,
};
use pmev_server::http_util::serve;
use pmev_server::internal_api::{router as internal_router, LaneState, StoreGates};
use pmev_server::metrics::Metrics;
use pmev_server::now_ms;
use pmev_server::scheduling::Scheduler;
use pmev_store::{JobSchedule, NewJob, Store, StoreError, StoreOptions};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::{watch, Notify};

const BOUNDARY: &str = "scheduling-test-boundary";

const T1: MemoryTier = MemoryTier::T1_16G;
const T2: MemoryTier = MemoryTier::T2_32G;
const T4: MemoryTier = MemoryTier::T4_128G;

include!("rig.rs");
include!("node.rs");

// Keep test names at the crate root for exact libtest filters.
include!("placement.rs");
include!("escalation.rs");
include!("custody.rs");
include!("memory.rs");
include!("backfill.rs");
