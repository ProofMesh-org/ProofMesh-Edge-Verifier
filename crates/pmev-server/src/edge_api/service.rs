//! Listener setup, central review hooks and background tasks.

use super::{CanaryDesk, Checkers, EdgeConfig, ModuleIndexCatalog, P2pDirectory, PackIndex, Vault};
use crate::config::LaneConfig;
use crate::internal_api::StatusWaiters;
use crate::metrics::Metrics;
use crate::scheduling::Scheduler;
use axum::Router;
use pmev_arbiter::receipt_signer::SignerError;
use pmev_cas::packfile::TrustRootLedgerError;
use pmev_contract::tier::MemoryTier;
use pmev_store::Store;
use std::collections::BTreeSet;
use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use tokio::sync::{watch, Notify};

/// The central review of certificates. It finds its work with
/// `Store::pending_verifications`, reads the certificate from the [`Vault`] and is the
/// only one to complete a job as passed. It must skip canaries. Until one is attached, such jobs stay in
/// `verifying_central`.
pub trait FinalReview: Send + Sync {
    /// Required only for new pilot work. A callback outage must not
    /// prevent uploads or a center rerun of an already accepted job.
    fn decisions_healthy(&self) -> bool {
        false
    }

    fn set_decisions_healthy(&self, _healthy: bool) {}

    fn formal_ready(&self, _environment_id: &str) -> bool {
        false
    }

    /// Independent review of a local admission exercise. None leaves the
    /// certificate pending. This path never returns a signed receipt.
    fn review_probe(
        &self,
        _payload: pmev_contract::pm_v1::LeanPayload,
        _worker_id: String,
        _sha256: String,
        _size: u64,
    ) -> Option<bool> {
        None
    }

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

pub(super) type DagHook = Arc<std::sync::OnceLock<Arc<crate::dag_driver::DagDriver>>>;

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

pub(super) type Task = Pin<Box<dyn Future<Output = ()> + Send>>;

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
