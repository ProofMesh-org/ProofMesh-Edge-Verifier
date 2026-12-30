//! End-to-end integration tests for `DagDriver` (DAG-L2 center sealing, D39 closure
//! review, crash recovery, D29 overall deadline, and Settler coexistence).

#[path = "../common/mod.rs"]
mod common;
mod doubles;
mod fixtures;

use common::*;
use doubles::{RecordingCompiler, ScriptedReviewer};
use fixtures::*;
use pmev_arbiter::receipt_signer::ReceiptSigner;
use pmev_contract::edge_v2::NatType;
use pmev_contract::lane::LeanLane;
use pmev_contract::pm_v1::{FailureClass, InternalJobState, Outcome, Receipt};
use pmev_contract::tier::MemoryTier;
use pmev_scheduler::dag_l2::{
    module_task_id, Certificate, Plan, Progress, DAG_CAPABILITY, MODULE_CAPABILITY,
};
use pmev_server::app::lane_signer;
use pmev_server::config::{ConnectionLimits, LaneConfig, Secret};
use pmev_server::dag_api::{router, DagLane};
use pmev_server::dag_driver::{
    generate_seal_source, module_relative_base, signature_constant_name, ClosureReviewRequest,
    ClosureVerdict, CompileError, CompiledModule, CompiledSeal, DagClosureReviewer, DagCompiler,
    DagDriver, DagDriverConfig, DefinitionCompileRequest, SealCompileRequest,
    StatementCompileRequest,
};
use pmev_server::http_util::serve;
use pmev_server::internal_api::StoreGates;
use pmev_server::metrics::Metrics;
use pmev_store::{
    ClaimFilter, NewDag, NewJob, Store, StoreOptions, Submission, WorkerProfile, WorkerReport,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::{watch, Notify};

const TOKEN: &str = "e2e-dag-driver-token-0123456789abcdef";
const LANE: &str = "DAG_L2";
const ENV: &str = "env-dag";
const DEFS_SRC: &str = "def Big.two : Nat := 2\n";

fn sha(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

// ---------------------------------------------------------------------------
// Integration Tests
// ---------------------------------------------------------------------------

// Include cases at the crate root to preserve the original libtest names.
include!("end_to_end.rs");
include!("failures.rs");
include!("lifecycle.rs");
include!("recovery.rs");
include!("generation.rs");
include!("closure_review.rs");
include!("upgrade.rs");
