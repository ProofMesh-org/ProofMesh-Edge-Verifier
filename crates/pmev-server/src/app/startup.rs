//! Prepare the store and review services before binding listeners.

use super::maintenance::{run_pruner, run_reaper};
use super::{lane_signer, resource_runtime, Server, StartError, LOG_TARGET};
use crate::admin_metrics::{self, AdminState};
use crate::callback::{run_outbox, QuarantineClient};
use crate::central_review::{CentralReview, CentralReviewSetup};
use crate::central_setup::{self, CentralSetup};
use crate::config::{ConnectionLimits, LaneConfig, ServerConfig};
use crate::dag_api::{self, DagLane};
use crate::dag_driver::{DagDriver, DagDriverConfig};
use crate::edge_api::{self, EdgeHooks, EdgeSetup};
use crate::http_util::BlockingGate;
use crate::internal_api::{self, LaneState, StatusWaiters, StoreGates};
use crate::metrics::Metrics;
use crate::now_ms;
use pmev_contract::lane::LeanLane;
use pmev_scheduler::dag_l2::MODULE_CAPABILITY;
use pmev_store::{Store, StoreOptions};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::sync::{watch, Notify};
use tokio::task::JoinSet;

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
    if let Some(id) = &config.admit_pool_id {
        store.bind_pool(id).map_err(StartError::Store)?;
    }
    if let Some(reviewer) = config
        .edge
        .as_ref()
        .and_then(|edge| edge.formal_reviewer_worker.as_deref())
    {
        store
            .reconcile_reviewer(reviewer, now_ms())
            .map_err(StartError::Store)?;
    }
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
        central.attach_formal_callback(callback.clone());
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
        let mut state = LaneState::for_pool(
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
        if let Some(id) = &config.admit_pool_id {
            let review = edge_ready.as_ref().and_then(|(edge, _, central, ..)| {
                (edge.formal_compute && edge.formal_reviewer_worker.is_some())
                    .then(|| central.clone() as Arc<dyn edge_api::FinalReview>)
            });
            Arc::get_mut(&mut state)
                .expect("new lane")
                .enable_admission(
                    id,
                    &config.lanes,
                    review,
                    config
                        .edge
                        .as_ref()
                        .and_then(|edge| edge.formal_reviewer_worker.clone()),
                    config.limits,
                );
        }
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
                server
                    .tasks
                    .spawn(central_setup::run_with_stop(setup, shutdown.clone(), stop));
            }
            None => tracing::error!(
                target: LOG_TARGET,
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
            target: LOG_TARGET,
            "PM_VERIFY_HOLD_QUARANTINE_NOTICES is set; quarantine notices are stored but not delivered"
        ),
        Some(callback) => {
            let client = QuarantineClient::new(callback).map_err(|_| StartError::Callback)?;
            server
                .tasks
                .spawn(run_outbox(store, client, background, metrics, shutdown));
        }
        None => tracing::warn!(
            target: LOG_TARGET,
            "PM_VERIFY_HOST_URL is not set; quarantine notices are stored but not delivered"
        ),
    }
    Ok(server)
}
