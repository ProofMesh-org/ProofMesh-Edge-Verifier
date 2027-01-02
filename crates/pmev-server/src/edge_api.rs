//! Edge listener: the server side of `pmev-edge-v2`.
//!
//! Everything a node reports is a claim. A pass of a formal job waits in
//! `verifying_central` for the central review, and a failure needs a second member.
//! This module never signs a pass.
//!
//! Canary jobs take the same path as real ones: same handlers, same store calls, same
//! answers. Known differences are listed at [`EdgeHooks::checkers`].

#[cfg(test)]
mod adaptive_cap_tests;
mod admission;
mod assign;
mod attachments;
mod auth;
pub(crate) mod canary;
mod chunks;
mod claim;
pub(crate) use claim::formal_limited;
mod configuration;
pub(crate) mod dispatch;
mod extensions;
pub(crate) mod formal;
mod handle;
mod heartbeat;
mod index_sync;
mod leases;
mod limits;
mod maintenance;
pub mod p2p_directory;
mod packs;
mod prepare;
mod private_r2;
mod progress;
mod protocol;
mod r2_upload;
mod routes;
mod service;
pub(crate) mod settle;
mod setup;
pub mod strategy_b;
mod submission;
mod timing;
mod upload;
mod vault;

pub use assign::EdgeEnvironment;
pub use canary::{CanaryDesk, Checkers};
pub use configuration::EdgeConfig;
pub(crate) use index_sync::sync_module_indexes;
#[cfg(test)]
use maintenance::needed_certificates;
pub use p2p_directory::P2pDirectory;
pub use packs::PackIndex;
pub use private_r2::PrivateR2;
pub use service::{Center, EdgeHooks, EdgeService, EdgeSetup, EdgeSetupError, FinalReview};
pub use setup::build;
pub use strategy_b::{ModuleIndexCatalog, StrategyBIndexDoc};
pub use upload::UploadTimeouts;
pub use vault::Vault;

use crate::http_util::BlockingGate;
use crate::internal_api::StatusWaiters;
use crate::metrics::Metrics;
use crate::scheduling::{Advice, Scheduler};
use attachments::UploadSlot;
use auth::{AccessToken, HostAuth, Identity};
use axum::body::Body;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use chunks::Chunks;
use dispatch::Dispatcher;
use handle::Handles;
use heartbeat::heartbeat_answer;
use leases::may_upload;
use limits::RateLimiter;
use pmev_contract::edge_v2::{LeaseRef, PackRef, SubmitResultRequest};
use pmev_contract::lane::LeanLane;
use pmev_contract::pm_v1::LeanPayload;
use pmev_store::{Store, SubmitOutcome};
use protocol::{message, EdgeError};
use routes::router;
use service::{DagHook, Task};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use submission::{submit_response, Checked};
use tokio::sync::{watch, Notify, Semaphore};
use upload::{PartSpec, StoredPart};

// Keep the listener's original tracing target when moving its handlers.
const LOG_TARGET: &str = module_path!();

/// Nodes see this epoch and attempt for every lease. The real numbers would show that a
/// job was given out before, which canaries never were.
const EDGE_EPOCH: u64 = 1;
const EDGE_ATTEMPT: u32 = 1;
const BODY_WAIT: Duration = Duration::from_secs(15);
const SLOT_WAIT: Duration = Duration::from_secs(2);
/// Before a job is offered again after the store failed on it.
const TROUBLE_PAUSE_MS: u64 = 5_000;

struct EdgeLane {
    id: String,
    kind: LeanLane,
    capability: String,
    environment: String,
    drafts: bool,
    private_packs: bool,
}

struct Edge {
    extensions: extensions::Extensions,
    dag_driver: Option<DagHook>,
    config: EdgeConfig,
    lanes: Vec<EdgeLane>,
    store: Store,
    auth: HostAuth,
    sources: RateLimiter<IpAddr>,
    workers: RateLimiter<String>,
    reads: BlockingGate,
    writes: BlockingGate,
    /// Joining a large certificate keeps the disk and a core busy.
    joins: BlockingGate,
    bodies: Semaphore,
    uploads: Semaphore,
    /// Workers that send a large part, with their members.
    uploading: Mutex<HashMap<String, String>>,
    r2_uploads: Option<r2_upload::Uploads>,
    dispatcher: Arc<Dispatcher>,
    scheduler: Arc<Scheduler>,
    packs: Option<Arc<PackIndex>>,
    module_catalog: Option<Arc<ModuleIndexCatalog>>,
    p2p: Arc<P2pDirectory>,
    vault: Vault,
    chunks: Arc<Chunks>,
    staging: PathBuf,
    prewarm: Vec<PackRef>,
    review: Option<Arc<dyn FinalReview>>,
    settle: Arc<Notify>,
    judge: Arc<Notify>,
    handles: Handles,
    wake: Arc<Notify>,
    status_waiters: Option<Arc<StatusWaiters>>,
    metrics: Arc<Metrics>,
    shutdown: watch::Receiver<bool>,
}

type Shared = Arc<Edge>;

/// Delivered certificates, each named by its SHA-256.
pub(crate) fn certificate_dir(state_dir: &Path) -> PathBuf {
    state_dir.join("edge").join("attachments")
}

/// An authenticated node.
struct Caller {
    token: AccessToken,
    identity: Identity,
    ip_prefix_16: String,
}

async fn blocking<T: Send + 'static>(
    gate: &BlockingGate,
    work: impl FnOnce() -> Result<T, EdgeError> + Send + 'static,
) -> Result<T, EdgeError> {
    gate.run(move || Ok(work())).await?
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

impl Edge {
    /// Tell whoever has to act on a new state.
    fn announce(&self, request_id: &str, outcome: &SubmitOutcome) {
        match outcome {
            SubmitOutcome::DraftCompleted => {
                if let Some(waiters) = &self.status_waiters {
                    waiters.notify_request(request_id);
                }
            }
            SubmitOutcome::NeedsReceipt { .. } => self.settle.notify_one(),
            SubmitOutcome::VerifyingCentral => {
                if let Some(review) = &self.review {
                    review.notify();
                }
            }
            SubmitOutcome::Requeued { .. }
            | SubmitOutcome::Escalated { .. }
            | SubmitOutcome::AwaitingConfirmation => self.wake.notify_waiters(),
        }
    }
}

pub(super) struct PendingSubmission {
    lease: LeaseRef,
    message: SubmitResultRequest,
    digest: String,
    payload: LeanPayload,
    central: bool,
}
