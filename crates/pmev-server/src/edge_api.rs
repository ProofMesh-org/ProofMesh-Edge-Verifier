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
mod assign;
mod attachments;
mod auth;
pub(crate) mod canary;
mod chunks;
mod claim;
mod configuration;
pub(crate) mod dispatch;
mod extensions;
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
mod protocol;
mod r2_upload;
pub(crate) mod settle;
mod setup;
pub mod strategy_b;
mod submission;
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
pub use setup::build;
pub use strategy_b::{ModuleIndexCatalog, StrategyBIndexDoc};
pub use upload::UploadTimeouts;
pub use vault::Vault;

use crate::config::LaneConfig;
use crate::http_util::{read_body, BlockingGate};
use crate::internal_api::StatusWaiters;
use crate::metrics::Metrics;
use crate::scheduling::{Advice, Scheduler};
use attachments::{kproof_chunk, UploadSlot};
use auth::{AccessToken, HostAuth, Identity};
use axum::body::Body;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::{from_fn_with_state, Next};
use axum::response::Response;
use axum::routing::post;
use axum::Router;
use chunks::Chunks;
use claim::claim;
use dispatch::Dispatcher;
use handle::Handles;
use heartbeat::{heartbeat, heartbeat_answer};
use hyper::body::Body as _;
use leases::{decline, may_upload, renew, start};
use limits::{client_address, source_key, RateLimiter};
use pmev_arbiter::receipt_signer::SignerError;
use pmev_cas::packfile::TrustRootLedgerError;
use pmev_contract::edge_v2::{
    EdgeErrorCode, EdgeMessage, LeaseRef, PackRef, SubmitResultRequest, PATH_CLAIM, PATH_DECLINE,
    PATH_HEARTBEAT, PATH_KPROOF_CHUNK, PATH_KPROOF_UPLOAD_COMPLETE, PATH_KPROOF_UPLOAD_TICKET,
    PATH_RENEW, PATH_START, PATH_SUBMIT_RESULT,
};
use pmev_contract::lane::LeanLane;
use pmev_contract::pm_v1::LeanPayload;
use pmev_contract::tier::MemoryTier;
use pmev_store::{Store, SubmitOutcome};
use protocol::{message, EdgeError};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap};
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use submission::{submit_response, submit_result, Checked};
use tokio::sync::{watch, Notify, Semaphore};
use tokio::time::timeout;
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

// ------------------------------------------------------------------- hooks

/// The central review of certificates. It finds its work with
/// `Store::pending_verifications`, reads the certificate from the [`Vault`] and is the
/// only one to complete a job as passed. It must skip canaries. Until one is attached, such jobs stay in
/// `verifying_central`.
pub trait FinalReview: Send + Sync {
    /// Something new is waiting. Must return at once.
    fn notify(&self);

    /// Called once, before any work arrives.
    fn know_center(&self, _center: Center) {}
}

type CanRun = dyn Fn(&str, MemoryTier) -> bool + Send + Sync;

/// The machines of the center among the nodes, see decision D41.
pub struct Center {
    /// Ids of their members, in lower case.
    pub members: BTreeSet<String>,
    /// Whether one of them is there now that can run a job of this environment.
    pub can_run: Box<CanRun>,
}

type DagHook = Arc<std::sync::OnceLock<Arc<crate::dag_driver::DagDriver>>>;

#[derive(Default)]
pub struct EdgeHooks {
    /// Empty until startup has validated the independent DAG lane.
    pub dag_driver: Option<DagHook>,
    pub review: Option<Arc<dyn FinalReview>>,
    /// Optional targeted `/v1/status` long-poll wakeup registry.
    pub status_waiters: Option<Arc<StatusWaiters>>,
    /// Trusted central checkers by environment id. Canaries are confirmed with them
    /// before use, so environments without one get none.
    ///
    /// What a node could still notice: accomplices who saw the original job can compare
    /// the two sources, a new node is always tested early, and a node that is
    /// quarantined knows which result did it.
    pub checkers: Checkers,
    /// Optional Strategy-B verified module source & dependency catalog (D38).
    pub module_catalog: Option<Arc<ModuleIndexCatalog>>,
    /// Optional shared settler notification so enqueue-time guard rejections wake `Settler`.
    pub settle: Option<Arc<Notify>>,
}

// ------------------------------------------------------------------- state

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
type Task = Pin<Box<dyn Future<Output = ()> + Send>>;

pub struct EdgeSetup<'a> {
    pub config: EdgeConfig,
    pub state_dir: &'a Path,
    pub lanes: &'a [LaneConfig],
    /// Validated origin of the Host, which confirms access tokens.
    pub host_origin: &'a str,
    pub store: Store,
    pub metrics: Arc<Metrics>,
    /// Fires after a job became available.
    pub wake: Arc<Notify>,
    pub hooks: EdgeHooks,
    pub shutdown: watch::Receiver<bool>,
}

pub struct EdgeService {
    pub router: Router,
    /// Signs what an earlier process left unsigned. Wait for it before running the
    /// tasks, serving the router or letting leases expire.
    pub recover: Task,
    /// Run these for as long as the router is served.
    pub tasks: Vec<Task>,
    pub vault: Vault,
    /// `None` without a pack trust root.
    pub packs: Option<Arc<PackIndex>>,
    pub scheduler: Arc<Scheduler>,
    pub canaries: Arc<CanaryDesk>,
    pub p2p: Arc<P2pDirectory>,
}

#[derive(Debug)]
pub enum EdgeSetupError {
    Io(std::io::Error),
    Signer(SignerError),
    TrustRoot(TrustRootLedgerError),
    ModuleIndex(String),
    HostClient,
    ObjectClient,
}

impl std::fmt::Display for EdgeSetupError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(f, "state directory: {error}"),
            Self::Signer(error) => write!(f, "receipt keys: {error}"),
            Self::TrustRoot(error) => write!(f, "pack trust root ledger: {error}"),
            Self::ModuleIndex(error) => write!(f, "module index catalog: {error}"),
            Self::HostClient => f.write_str("cannot set up the Host client"),
            Self::ObjectClient => f.write_str("cannot set up private object transport"),
        }
    }
}

impl std::error::Error for EdgeSetupError {}

/// Delivered certificates, each named by its SHA-256.
pub(crate) fn certificate_dir(state_dir: &Path) -> PathBuf {
    state_dir.join("edge").join("attachments")
}

fn router(edge: Shared) -> Router {
    let error =
        |status| move || async move { EdgeError::new(status, EdgeErrorCode::InvalidRequest) };
    let no_method = error(StatusCode::METHOD_NOT_ALLOWED);
    let mut routes = Router::new();
    if edge.r2_uploads.is_some() {
        routes = routes
            .route(
                PATH_KPROOF_UPLOAD_TICKET,
                post(r2_upload::ticket).fallback(no_method),
            )
            .route(
                PATH_KPROOF_UPLOAD_COMPLETE,
                post(r2_upload::complete).fallback(no_method),
            );
    }
    routes
        .route(PATH_HEARTBEAT, post(heartbeat).fallback(no_method))
        .route(PATH_CLAIM, post(claim).fallback(no_method))
        .route(PATH_START, post(start).fallback(no_method))
        .route(PATH_RENEW, post(renew).fallback(no_method))
        .route(PATH_DECLINE, post(decline).fallback(no_method))
        .route(PATH_KPROOF_CHUNK, post(kproof_chunk).fallback(no_method))
        .route(PATH_SUBMIT_RESULT, post(submit_result).fallback(no_method))
        .fallback(error(StatusCode::NOT_FOUND))
        .layer(from_fn_with_state(edge.clone(), count))
        .with_state(edge)
}

async fn count(State(edge): State<Shared>, request: Request, next: Next) -> Response {
    let endpoint = match request.uri().path() {
        PATH_HEARTBEAT => "heartbeat",
        PATH_CLAIM => "claim",
        PATH_START => "start",
        PATH_RENEW => "renew",
        PATH_DECLINE => "decline",
        PATH_KPROOF_CHUNK => "kproof_chunk",
        PATH_KPROOF_UPLOAD_TICKET => "kproof_upload_ticket",
        PATH_KPROOF_UPLOAD_COMPLETE => "kproof_upload_complete",
        PATH_SUBMIT_RESULT => "submit_result",
        _ => "other",
    };
    let response = next.run(request).await;
    if edge.r2_uploads.is_some()
        && matches!(endpoint, "kproof_upload_ticket" | "kproof_upload_complete")
        && !response.status().is_success()
    {
        edge.metrics.r2_upload_errors.add(1);
    }
    edge.metrics
        .request("edge", endpoint, response.status().as_u16());
    response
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

/// Two members in one such network count as one for quorum votes.
fn network_prefix(address: IpAddr) -> String {
    match address {
        IpAddr::V4(v4) => format!("{}.{}", v4.octets()[0], v4.octets()[1]),
        IpAddr::V6(v6) => format!("{:x}:{:x}", v6.segments()[0], v6.segments()[1]),
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

impl Edge {
    /// Rate limits and identity. Runs before anything of the body is read.
    async fn admit(
        &self,
        peer: SocketAddr,
        headers: &HeaderMap,
        max_age: Duration,
    ) -> Result<Caller, EdgeError> {
        let limited = |wait: Duration| EdgeError::busy(wait.as_secs() + 1);
        let now = std::time::Instant::now();
        let address = client_address(peer.ip(), headers, &self.config.trusted_proxies);
        self.sources
            .check(source_key(address), now)
            .map_err(limited)?;
        let token = AccessToken::from_headers(headers).ok_or(EdgeError::UNAUTHORIZED)?;
        let identity = self.auth.verify_within(&token, max_age).await?;
        self.workers
            .check(identity.worker_id.clone(), now)
            .map_err(limited)?;
        Ok(Caller {
            token,
            identity,
            ip_prefix_16: network_prefix(address),
        })
    }

    async fn receive<T: EdgeMessage>(
        &self,
        caller: &Caller,
        body: Body,
        claimed_id: impl Fn(&T) -> &str,
    ) -> Result<T, EdgeError> {
        let expected = body.size_hint().upper().unwrap_or(u64::MAX);
        let kib = (expected.min(T::MAX_BYTES as u64) / 1024 + 1) as u32;
        let _budget = match timeout(SLOT_WAIT, self.bodies.acquire_many(kib)).await {
            Ok(Ok(permit)) => permit,
            _ => return Err(EdgeError::busy(2)),
        };
        let bytes = read_body(body, T::MAX_BYTES, BODY_WAIT).await?;
        let message = T::decode(&bytes)?;
        if claimed_id(&message) != caller.identity.worker_id {
            return Err(EdgeError::UNAUTHORIZED);
        }
        Ok(message)
    }

    /// Whether the node is a machine of the center. A trusted verifier is only a
    /// member allowed to try formal jobs.
    fn is_central(&self, identity: &Identity) -> bool {
        let member = identity.member_id.to_ascii_lowercase();
        self.config.central_members.contains(&member)
    }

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
