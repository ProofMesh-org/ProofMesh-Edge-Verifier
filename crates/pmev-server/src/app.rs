//! Assembles the server: one store, all listeners and the periodic tasks.
//!
//! To add a listener, build its `Router` in [`start`] and call `Server::listen`.

use crate::admin_metrics::{self, AdminState};
use crate::callback::{run_outbox, QuarantineClient};
use crate::central_review::{CentralReview, CentralReviewSetup};
use crate::central_setup::{self, CentralSetup};
use crate::config::{ConfigError, ConnectionLimits, LaneConfig, ServerConfig};
use crate::dag_api::{self, DagLane};
use crate::dag_driver::{DagDriver, DagDriverConfig};
use crate::edge_api::{self, EdgeHooks, EdgeSetup, EdgeSetupError};
use crate::http_util::{serve, stopped, BlockingGate};
use crate::internal_api::{self, store_error, LaneState, StatusWaiters, StoreGates};
use crate::metrics::Metrics;
use crate::now_ms;
use axum::Router;
use pmev_arbiter::receipt_signer::{ReceiptKey, ReceiptSigner, SignerError};
use pmev_contract::lane::LeanLane;
use pmev_scheduler::dag_l2::MODULE_CAPABILITY;
use pmev_store::{Store, StoreOptions};
use std::fmt;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::{watch, Notify};
use tokio::task::JoinSet;

const REAP_INTERVAL: Duration = Duration::from_secs(1);
const REAP_BATCH: u32 = 256;
const PRUNE_INTERVAL: Duration = Duration::from_secs(600);
// 128 rows keeps each prune transaction under ~20 ms p50 on 100k+ row DBs while still
// draining >1,900,000 settled rows/hour under catch-up pacing.
const PRUNE_BATCH: u32 = 128;
const PRUNE_PACE: Duration = Duration::from_millis(15);

#[derive(Debug)]
pub enum StartError {
    Config(ConfigError),
    Store(pmev_store::StoreError),
    Signer(String, SignerError),
    Bind(String, std::io::Error),
    Edge(EdgeSetupError),
    Dag(String),
    Callback,
}

impl fmt::Display for StartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(error) => write!(f, "configuration: {error}"),
            Self::Store(error) => write!(f, "store: {error}"),
            Self::Signer(lane, error) => write!(f, "receipt keys of lane {lane}: {error}"),
            Self::Bind(name, error) => write!(f, "cannot listen for {name}: {error}"),
            Self::Edge(error) => write!(f, "edge listener: {error}"),
            Self::Dag(error) => write!(f, "DAG setup: {error}"),
            Self::Callback => f.write_str("cannot set up the Host callback client"),
        }
    }
}

impl std::error::Error for StartError {}

/// A task ended although nobody asked for shutdown.
#[derive(Debug)]
pub struct TaskStopped;

impl fmt::Display for TaskStopped {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a server task stopped unexpectedly")
    }
}

impl std::error::Error for TaskStopped {}

pub struct Server {
    /// Bound addresses by listener name: the lane ids, and `admin`.
    pub addresses: Vec<(String, SocketAddr)>,
    pub store: Store,
    tasks: JoinSet<()>,
    shutdown: watch::Receiver<bool>,
}

impl Server {
    async fn listen(
        &mut self,
        name: &str,
        address: SocketAddr,
        app: Router,
        limits: ConnectionLimits,
    ) -> Result<(), StartError> {
        let bind_error = |error| StartError::Bind(name.to_owned(), error);
        let listener = TcpListener::bind(address).await.map_err(bind_error)?;
        let address = listener.local_addr().map_err(bind_error)?;
        tracing::info!(listener = name, %address, "listening");
        self.addresses.push((name.to_owned(), address));
        self.tasks
            .spawn(serve(listener, app, limits, self.shutdown.clone()));
        Ok(())
    }

    pub fn address(&self, name: &str) -> Option<SocketAddr> {
        self.addresses
            .iter()
            .find(|(listener, _)| listener == name)
            .map(|(_, address)| *address)
    }

    /// Wait until shutdown was requested and all tasks have finished.
    pub async fn wait(mut self) -> Result<(), TaskStopped> {
        while let Some(ended) = self.tasks.join_next().await {
            if ended.is_err() || !*self.shutdown.borrow() {
                self.tasks.shutdown().await;
                return Err(TaskStopped);
            }
        }
        Ok(())
    }
}

/// Signer of one lane. Each lane has its own keys and directory.
pub fn lane_signer(state_dir: &Path, lane: &LaneConfig) -> Result<ReceiptSigner, SignerError> {
    let keys = &lane.receipt_keys;
    let retired = keys
        .retired
        .iter()
        .map(|(key, kid)| ReceiptKey::new(key.expose(), kid.clone()))
        .collect::<Result<_, _>>()?;
    ReceiptSigner::new(
        &state_dir.join("lanes").join(&lane.id),
        ReceiptKey::new(keys.active.expose(), keys.kid.clone())?,
        retired,
    )
}

// Invalidate conservatively on deployment changes, including a toolchain
// replacement under an unchanged environment ID. Never hash signed URLs.
pub(crate) fn resource_runtime(
    environments: &std::collections::BTreeMap<String, edge_api::EdgeEnvironment>,
) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut digest = Sha256::new();
    for (name, env) in environments {
        for field in [name, &env.toolchain] {
            digest.update((field.len() as u64).to_be_bytes());
            digest.update(field);
        }
        for packs in [&env.base_packs, &env.extension_packs] {
            digest.update((packs.len() as u64).to_be_bytes());
            for pack in packs {
                digest.update((pack.bao_root.len() as u64).to_be_bytes());
                digest.update(&pack.bao_root);
            }
        }
    }
    digest.finalize().into()
}

pub async fn start(
    config: ServerConfig,
    shutdown: watch::Receiver<bool>,
) -> Result<Server, StartError> {
    config.check_dag().map_err(StartError::Config)?;
    let mut signers = Vec::new();
    for lane in config.lanes.iter().chain(&config.dag) {
        // Unusable keys must stop the start, not the first verdict.
        let signer = lane_signer(&config.state_dir, lane)
            .map_err(|error| StartError::Signer(lane.id.clone(), error))?;
        signers.push((lane.id.clone(), signer));
    }
    let points = config
        .points
        .as_ref()
        .map(crate::points::Pusher::new)
        .transpose()
        .map_err(StartError::Config)?;
    let mut options = StoreOptions {
        uptime_from_ms: points.as_ref().map(|_| now_ms()),
        job_limit_ms: u64::try_from(config.job_limit.as_millis()).unwrap_or(u64::MAX),
        resource_backoff_ms: u64::try_from(config.resource_backoff.as_millis()).unwrap_or(u64::MAX),
        ..StoreOptions::default()
    };
    if let Some(edge) = &config.edge {
        options.resource_runtime = resource_runtime(&edge.environments);
        options.max_unstarted_ms =
            u64::try_from(edge.max_unstarted.as_millis()).unwrap_or(options.max_unstarted_ms);
    }
    let store = Store::open(&config.state_dir.join("store"), options).map_err(StartError::Store)?;
    {
        let store = store.clone();
        let active = config.dag.as_ref().map(|lane| lane.id.clone());
        tokio::task::spawn_blocking(move || {
            DagDriver::recover_disabled_lanes(&store, active.as_deref())
        })
        .await
        .map_err(|_| StartError::Dag("DAG lease recovery aborted".into()))?
        .map_err(|err| StartError::Dag(err.to_string()))?;
    }
    let metrics = Arc::new(Metrics::default());
    let wake = Arc::new(Notify::new());
    let settle =
        (config.edge.is_some() && config.callback.is_some()).then(|| Arc::new(Notify::new()));
    let status_waiters = StatusWaiters::new();
    let gates = StoreGates::default();
    let background = BlockingGate::new(2, Duration::from_secs(5));
    let mut server = Server {
        addresses: Vec::new(),
        store: store.clone(),
        tasks: JoinSet::new(),
        shutdown: shutdown.clone(),
    };

    let edge_ready = if let (Some(edge), Some(callback)) = (&config.edge, &config.callback) {
        let central = CentralReview::new(CentralReviewSetup {
            store: store.clone(),
            state_dir: &config.state_dir,
            lanes: &config.lanes,
            metrics: metrics.clone(),
            wake: wake.clone(),
        })
        .map_err(|error| StartError::Signer("of the central review".into(), error))?;
        central.attach_status_waiters(status_waiters.clone());
        // The driver persists internal jobs in its own lane. Offer only the module
        // capability there, never the aggregate or the DAG listener's submission API.
        let mut edge_lanes = config.lanes.clone();
        let dag_slot = config.dag.as_ref().map(|lane| {
            edge_lanes.push(LaneConfig {
                capability: MODULE_CAPABILITY.into(),
                lane: LeanLane::DagModule,
                ..lane.clone()
            });
            Arc::new(OnceLock::new())
        });
        let service = edge_api::build(EdgeSetup {
            config: edge.clone(),
            state_dir: &config.state_dir,
            lanes: &edge_lanes,
            host_origin: &callback.origin,
            store: store.clone(),
            metrics: metrics.clone(),
            wake: wake.clone(),
            hooks: EdgeHooks {
                dag_driver: dag_slot.clone(),
                review: Some(central.clone()),
                settle: settle.clone(),
                status_waiters: Some(status_waiters.clone()),
                ..EdgeHooks::default()
            },
            shutdown: shutdown.clone(),
        })
        .map_err(StartError::Edge)?;
        let mut setup = config.central.as_ref().map(|environments| CentralSetup {
            config: environments.clone(),
            edge: edge.clone(),
            state_dir: config.state_dir.clone(),
            metrics: metrics.clone(),
            central: central.clone(),
            canaries: service.canaries.clone(),
            packs: service.packs.clone(),
        });
        let stop = Arc::new(AtomicBool::new(false));
        // Complete all fallible DAG preparation before binding even the Host listeners.
        if let (Some(lane), Some(slot)) = (&config.dag, &dag_slot) {
            let setup = setup
                .as_mut()
                .ok_or_else(|| StartError::Dag("missing central review".into()))?;
            let review = central_setup::prepare_dag(
                setup,
                &lane.environment,
                stop.clone(),
                shutdown.clone(),
            )
            .await
            .map_err(StartError::Dag)?;
            let signer = lane_signer(&config.state_dir, lane)
                .map_err(|error| StartError::Signer(lane.id.clone(), error))?;
            let mut cfg = DagDriverConfig::new(&lane.id, &lane.environment);
            cfg.canonical_worker_id = lane
                .canonical_worker_id
                .clone()
                .ok_or_else(|| StartError::Dag("missing canonical worker".into()))?;
            cfg.deadline_ms = u64::try_from(config.job_limit.as_millis()).unwrap_or(u64::MAX);
            cfg.central_members = edge.central_members.clone();
            cfg.dispatch_scope = Some(edge.environments[&lane.environment].dag_scope());
            let scheduler = service.scheduler.clone();
            let driver = DagDriver::new(
                cfg,
                store.clone(),
                signer,
                config.state_dir.clone(),
                review.compiler,
                review.reviewer,
                metrics.clone(),
                wake.clone(),
            )
            .map_err(|err| StartError::Dag(err.to_string()))?
            .with_center_can_run(Arc::new(move |env, tier| {
                scheduler.center_can_run(env, tier)
            }));
            let driver = tokio::task::spawn_blocking(move || {
                driver.check_recovery()?;
                Ok::<_, crate::dag_driver::DagDriverError>(Arc::new(driver))
            })
            .await
            .map_err(|_| StartError::Dag("DAG recovery aborted".into()))?
            .map_err(|err| StartError::Dag(err.to_string()))?;
            slot.set(driver)
                .map_err(|_| StartError::Dag("duplicate DAG driver".into()))?;
        }
        Some((edge, service, central, setup, stop, dag_slot))
    } else {
        None
    };

    for lane in &config.lanes {
        let state = LaneState::for_pool(
            lane,
            &config.lanes,
            store.clone(),
            gates.clone(),
            config.limits.body_timeout,
            metrics.clone(),
            wake.clone(),
            settle.clone(),
            status_waiters.clone(),
            shutdown.clone(),
        );
        server
            .listen(
                &lane.id,
                lane.bind,
                internal_api::router(state),
                config.limits,
            )
            .await?;
    }

    if let Some(admin) = &config.admin {
        let state = AdminState::new(
            &admin.token,
            store.clone(),
            config.lanes.iter().map(|lane| lane.id.clone()).collect(),
            background.clone(),
            metrics.clone(),
        );
        let limits = ConnectionLimits {
            max_connections: 8,
            ..config.limits
        };
        server
            .listen("admin", admin.bind, admin_metrics::router(state), limits)
            .await?;
    }

    if let Some((edge, service, central, setup, stop, dag_slot)) = edge_ready {
        // Finish what nodes have already delivered before anything can expire or be
        // handed out again (D32). Meanwhile the Host can submit and ask for its jobs.
        service.recover.await;
        for task in service.tasks {
            server.tasks.spawn(task);
        }
        server.tasks.spawn(central.clone().run(shutdown.clone()));
        match setup {
            Some(setup) => {
                server.tasks.spawn(central_setup::run_with_stop(setup, shutdown.clone(), stop));
            }
            None => tracing::error!(
                "PM_VERIFY_CENTRAL_REVIEW is not set; delivered proofs wait and nothing is signed as passed"
            ),
        }
        if let (Some(lane), Some(slot)) = (&config.dag, dag_slot) {
            let driver = slot
                .get()
                .ok_or_else(|| StartError::Dag("missing DAG driver".into()))?;
            let state = DagLane::new(
                lane,
                store.clone(),
                gates.clone(),
                config.limits.body_timeout,
                metrics.clone(),
            )
            .ok_or_else(|| StartError::Dag("invalid DAG lane".into()))?;
            server.tasks.spawn(driver.clone().run(shutdown.clone()));
            server
                .listen(&lane.id, lane.bind, dag_api::router(state), config.limits)
                .await?;
        }
        server
            .listen("edge", edge.bind, service.router, edge.connection_limits())
            .await?;
    }

    server.tasks.spawn(run_reaper(
        store.clone(),
        background.clone(),
        metrics.clone(),
        wake,
        status_waiters,
        shutdown.clone(),
    ));
    server.tasks.spawn(run_pruner(
        store.clone(),
        signers,
        config.retention,
        background.clone(),
        shutdown.clone(),
    ));
    if let Some(points) = points {
        server
            .tasks
            .spawn(points.run(store.clone(), shutdown.clone()));
    }
    match &config.callback {
        Some(_) if !config.deliver_quarantine => tracing::warn!(
            "PM_VERIFY_HOLD_QUARANTINE_NOTICES is set; quarantine notices are stored but not delivered"
        ),
        Some(callback) => {
            let client = QuarantineClient::new(callback).map_err(|_| StartError::Callback)?;
            server
                .tasks
                .spawn(run_outbox(store, client, background, metrics, shutdown));
        }
        None => tracing::warn!(
            "PM_VERIFY_HOST_URL is not set; quarantine notices are stored but not delivered"
        ),
    }
    Ok(server)
}

/// End expired leases once per second. Also the one place that reports a damaged
/// database: from then on the store refuses every call, while the process stays up so
/// that it is not restarted into the same damage over and over.
async fn run_reaper(
    store: Store,
    gate: BlockingGate,
    metrics: Arc<Metrics>,
    wake: Arc<Notify>,
    status_waiters: Arc<StatusWaiters>,
    mut shutdown: watch::Receiver<bool>,
) {
    loop {
        if store.is_damaged() {
            tracing::error!(
                "the database is damaged; all work has stopped until it is restored from a backup"
            );
            return stopped(&mut shutdown).await;
        }
        let pass = {
            let store = store.clone();
            gate.run(move || {
                store
                    .reap_expired(now_ms(), REAP_BATCH)
                    .map_err(store_error)
            })
            .await
        };
        if let Ok(summary) = pass {
            let ended = summary.requeued.len() + summary.exhausted.len() + summary.timed_out.len();
            metrics.leases_reaped.add(ended as u64);
            if !summary.requeued.is_empty() {
                wake.notify_waiters();
            }
            for (_, request_id) in summary.exhausted.iter().chain(&summary.timed_out) {
                status_waiters.notify_request(request_id);
            }
            if ended >= REAP_BATCH as usize && !*shutdown.borrow() {
                continue;
            }
        }
        tokio::select! {
            () = stopped(&mut shutdown) => return,
            () = tokio::time::sleep(REAP_INTERVAL) => {}
        }
    }
}

/// Delete jobs settled longer ago than `retention`, with their receipt files.
async fn run_pruner(
    store: Store,
    signers: Vec<(String, ReceiptSigner)>,
    retention: Option<Duration>,
    gate: BlockingGate,
    mut shutdown: watch::Receiver<bool>,
) {
    let signers = Arc::new(signers);
    {
        let store = store.clone();
        let _ = gate
            .run(move || store.sweep_payloads().map_err(store_error))
            .await;
    }
    let Some(retention) = retention else {
        stopped(&mut shutdown).await;
        return;
    };
    let retention_ms = u64::try_from(retention.as_millis()).unwrap_or(u64::MAX);
    let mut pruned_this_cycle = false;
    loop {
        let pass = {
            let (store, signers) = (store.clone(), signers.clone());
            gate.run(move || {
                let before = now_ms().saturating_sub(retention_ms);
                let pruned = store
                    .prune_settled(before, PRUNE_BATCH)
                    .map_err(store_error)?;
                for (lane, request_id) in &pruned {
                    let Some((_, signer)) = signers.iter().find(|(id, _)| id == lane) else {
                        continue; // The lane is no longer configured.
                    };
                    if let Err(error) = signer.remove(request_id) {
                        tracing::warn!(lane, %error, "cannot remove an expired receipt");
                    }
                }
                Ok(pruned.len())
            })
            .await
        };
        if let Ok(n) = pass {
            if n > 0 {
                pruned_this_cycle = true;
            }
            if n >= PRUNE_BATCH as usize && !*shutdown.borrow() {
                // Pace catch-up batches so live enqueue/renew traffic keeps the writer
                // responsive during a large retention backlog drain.
                tokio::select! {
                    () = stopped(&mut shutdown) => return,
                    () = tokio::time::sleep(PRUNE_PACE) => {}
                }
                continue;
            }
        }
        if pruned_this_cycle && !*shutdown.borrow() {
            pruned_this_cycle = false;
            let store = store.clone();
            if let Err(error) = gate
                .run(move || store.optimize().map_err(store_error))
                .await
            {
                tracing::warn!(?error, "PRAGMA optimize failed after prune cycle");
            }
        }
        tokio::select! {
            () = stopped(&mut shutdown) => return,
            () = tokio::time::sleep(PRUNE_INTERVAL) => {}
        }
    }
}
