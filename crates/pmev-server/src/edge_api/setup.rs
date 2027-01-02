//! Construct the listener, scheduler and background tasks.

use super::maintenance::{evict_p2p_peers, load_packs, sweep_files};
use super::settle::Settler;
use super::{
    canary, certificate_dir, extensions, r2_upload, router, upload, CanaryDesk, Center, Chunks,
    Dispatcher, Edge, EdgeEnvironment, EdgeLane, EdgeService, EdgeSetup, EdgeSetupError, Handles,
    HostAuth, ModuleIndexCatalog, P2pDirectory, PackIndex, PackRef, PrivateR2, RateLimiter, Task,
    Vault, LOG_TARGET,
};
use crate::http_util::BlockingGate;
use crate::now_ms;
use crate::scheduling::Scheduler;
use pmev_cas::r2_fetcher::{FetchConfig, HttpFetcher};
use pmev_contract::edge_v2::MAX_PREWARM_PACKS;
use pmev_store::Store;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{Notify, Semaphore};

/// Buffered JSON bodies together, in KiB.
const BODY_BUDGET_KIB: usize = 64 * 1024;
const MAX_UPLOADS: usize = 16;
/// Announced sizes of all unfinished uploads in chunks together.
/// Bounded to 1.5 GiB (6 concurrent max-size 256 MiB formal proofs or 400+ typical proofs)
/// so chunked uploads cannot over-subscribe a shared 6 GiB center tmpfs alongside
/// Vault (512 MiB), Custody (1 GiB), header snapshots, and SQLite/payloads.
const CHUNKED_UPLOAD_BYTES: u64 = 1_536 * 1024 * 1024;
const TRACKED_KEYS: usize = 65_536;

/// Build the listener. Call it before serving; it removes leftovers of a crash.
pub fn build(setup: EdgeSetup<'_>) -> Result<EdgeService, EdgeSetupError> {
    let EdgeSetup {
        config,
        state_dir,
        lanes,
        host_origin,
        store,
        metrics,
        wake,
        hooks,
        shutdown,
    } = setup;
    let staging = state_dir.join("edge").join("incoming");
    upload::clean_directory(&staging).map_err(EdgeSetupError::Io)?;
    let chunks = state_dir.join("edge").join("chunks");
    let chunks = Chunks::open(
        chunks,
        CHUNKED_UPLOAD_BYTES,
        config.upload_stall,
        Instant::now(),
    )
    .map(Arc::new)
    .map_err(EdgeSetupError::Io)?;
    let vault = Vault::open(certificate_dir(state_dir)).map_err(EdgeSetupError::Io)?;
    let handles =
        Handles::open(&state_dir.join("edge").join("handle.key")).map_err(EdgeSetupError::Io)?;
    let settler = Settler::new(store.clone(), state_dir, lanes)
        .map(|s| {
            Arc::new(
                s.with_status_waiters(hooks.status_waiters.clone())
                    .with_formal_callback(config.formal_callback.clone()),
            )
        })
        .map_err(EdgeSetupError::Signer)?;
    let mut served: Vec<EdgeLane> = Vec::new();
    let private_pack = |pack: &PackRef| {
        pmev_cas::r2_fetcher::is_presigned_pack(pack)
            || config.r2.as_ref().is_some_and(|r2| r2.is_private(pack))
    };
    for lane in lanes {
        if lane.lane.is_build() || !config.environments.contains_key(&lane.environment) {
            // The guard has no rules for module builds, and an unknown environment has
            // no packs.
            tracing::warn!(target: LOG_TARGET, lane = %lane.id, "jobs of this lane are not offered to edge nodes");
            continue;
        }
        // Strategy B can add extension packs after scheduling. Filter the
        // environment before reserving any lease, including draft/canary work.
        let environment = &config.environments[&lane.environment];
        let private_packs = environment
            .base_packs
            .iter()
            .chain(&environment.extension_packs)
            .any(private_pack);
        served.push(EdgeLane {
            id: lane.id.clone(),
            kind: lane.lane,
            capability: lane.capability.clone(),
            environment: lane.environment.clone(),
            drafts: lane.lane.is_l1_family(),
            private_packs,
        });
    }
    // The Host waits for glue jobs, so they go first.
    served.sort_by_key(|lane| lane.capability != "lean4:l1-glue");
    for lane in &served {
        if let Some(environment) = config.environments.get(&lane.environment) {
            metrics.toolchain(&environment.toolchain);
        }
    }
    let central = config.central_members.len();
    metrics.set_r2_enabled(
        config.r2.as_ref().is_some_and(PrivateR2::serves_packs),
        config.r2.as_ref().is_some_and(|r2| r2.uploads),
    );
    metrics.central_members.add(central as u64);
    tracing::info!(target: LOG_TARGET,
        central,
        "members whose nodes count as machines of the center"
    );
    let mut prewarm: Vec<PackRef> = Vec::new();
    for pack in config.environments.values().flat_map(|e| &e.base_packs) {
        // Presence on the network is not permission to fetch a private pack.
        // Older environment files may already carry a signed artifact URL,
        // even when this server is not set up to issue its own grants.
        if private_pack(pack) {
            continue;
        }
        if prewarm.len() < MAX_PREWARM_PACKS && !prewarm.iter().any(|p| p.pack_id == pack.pack_id) {
            prewarm.push(pack.clone());
        }
    }
    let judge = Arc::new(Notify::new());
    let p2p = Arc::new(P2pDirectory::new());
    let desk = Arc::new(
        CanaryDesk::new(
            store.clone(),
            &served,
            hooks.checkers,
            metrics.clone(),
            metrics.capacity_reports(),
            judge.clone(),
        )
        .with_p2p(p2p.clone())
        .with_review(hooks.review.clone())
        .with_draft_probation(config.draft_probation),
    );
    let packs = config
        .pack_trust
        .clone()
        .map(|trust| {
            PackIndex::with_rotation(
                trust,
                HttpFetcher::new(FetchConfig {
                    allow_loopback_http: config
                        .r2
                        .as_ref()
                        .is_some_and(|r2| r2.serves_packs() && r2.signer.is_loopback()),
                    ..FetchConfig::default()
                }),
                Some(state_dir.join("trust-roots")),
                config.trust_root_base_url.clone(),
                Some(metrics.clone()),
            )
            .map(|mut index| {
                index.set_r2(config.r2.clone().filter(PrivateR2::serves_packs));
                Arc::new(index)
            })
            .map_err(EdgeSetupError::TrustRoot)
        })
        .transpose()?;
    let module_indexes = config.module_indexes.clone();
    let module_catalog = match (hooks.module_catalog, module_indexes.is_empty()) {
        (Some(catalog), true) => Some(catalog),
        (Some(catalog), false) => {
            let mut merged = (*catalog).clone();
            for doc in module_indexes.iter() {
                merged
                    .register_doc(doc)
                    .map_err(|error| EdgeSetupError::ModuleIndex(error.to_string()))?;
            }
            Some(Arc::new(merged))
        }
        (None, true) => None,
        (None, false) => {
            let mut catalog = ModuleIndexCatalog::new();
            for doc in module_indexes.iter() {
                catalog
                    .register_doc(doc)
                    .map_err(|error| EdgeSetupError::ModuleIndex(error.to_string()))?;
            }
            Some(Arc::new(catalog))
        }
    };
    let environments = config.environments.clone();
    // Only files of a pack with a checked manifest can be asked about.
    let references = packs
        .is_some()
        .then(|| state_dir.join("edge").join("custody"));
    let scheduler =
        Arc::new(new_scheduler(&store, &environments, references).with_metrics(metrics.clone()));
    if let Some(review) = &hooks.review {
        let scheduler = scheduler.clone();
        review.know_center(Center {
            members: config.central_members.clone(),
            can_run: Box::new(move |environment, tier| scheduler.center_can_run(environment, tier)),
        });
    }
    let writes = BlockingGate::new(16, Duration::from_secs(5));
    let dispatcher = Arc::new(Dispatcher::new(
        store.clone(),
        writes.clone(),
        scheduler.clone(),
        desk.clone(),
        wake.clone(),
    ));
    let settle = hooks.settle.unwrap_or_else(|| Arc::new(Notify::new()));
    let edge = Arc::new(Edge {
        r2_uploads: r2_upload::Uploads::new(&config, state_dir)?,
        extensions: extensions::Extensions::new(state_dir, &config),
        dag_driver: hooks.dag_driver,
        lanes: served,
        auth: HostAuth::new(host_origin, config.auth_ttl)
            .map_err(|_| EdgeSetupError::HostClient)?,
        sources: RateLimiter::new(
            config.source_per_minute,
            config.source_per_minute / 4,
            TRACKED_KEYS,
        ),
        workers: RateLimiter::new(
            config.worker_per_minute,
            config.worker_per_minute / 2,
            TRACKED_KEYS,
        ),
        reads: BlockingGate::new(8, Duration::from_secs(5)),
        writes,
        joins: BlockingGate::new(2, Duration::from_secs(30)),
        bodies: Semaphore::new(BODY_BUDGET_KIB),
        uploads: Semaphore::new(MAX_UPLOADS),
        uploading: Mutex::default(),
        dispatcher: dispatcher.clone(),
        scheduler: scheduler.clone(),
        packs: packs.clone(),
        module_catalog,
        p2p: p2p.clone(),
        vault: vault.clone(),
        chunks: chunks.clone(),
        staging,
        prewarm,
        review: hooks.review,
        settle: settle.clone(),
        judge: judge.clone(),
        handles,
        wake: wake.clone(),
        status_waiters: hooks.status_waiters,
        metrics,
        shutdown: shutdown.clone(),
        store: store.clone(),
        config,
    });
    let recover = Box::pin(settler.clone().recover(shutdown.clone()));
    let mut tasks: Vec<Task> = vec![
        Box::pin(dispatcher.run(shutdown.clone())),
        Box::pin(settler.clone().run(settle.clone(), shutdown.clone())),
        Box::pin(sweep_files(
            store.clone(),
            vault.clone(),
            chunks,
            edge.r2_uploads.as_ref().map(|r2| r2.expiry.clone()),
            p2p.clone(),
            shutdown.clone(),
        )),
        Box::pin(evict_p2p_peers(p2p.clone(), shutdown.clone())),
        Box::pin(canary::run_judge(desk.clone(), judge, shutdown.clone())),
        Box::pin(canary::run_stock(desk.clone(), shutdown.clone())),
    ];
    if edge.config.formal_callback.is_some() {
        tasks.push(Box::pin(settler.run_decisions(
            settle,
            edge.review.clone(),
            wake.clone(),
            shutdown.clone(),
        )));
    }
    // Every task is supervised as essential. A missing L1 lane must not
    // register a stock task that returns immediately and stops the server.
    if desk.draft_enabled() {
        tasks.push(Box::pin(desk.clone().run_draft_stock(shutdown.clone())));
    } else if edge.config.draft_probation {
        tracing::warn!(target: LOG_TARGET, "draft probation paused: no matching L1 environment");
    }
    if let Some(packs) = &packs {
        tasks.push(Box::pin(load_packs(
            packs.clone(),
            store,
            environments,
            module_indexes,
            wake,
            shutdown.clone(),
        )));
        let references = scheduler.clone().keep_references(packs.clone(), shutdown);
        tasks.push(Box::pin(references));
    }
    Ok(EdgeService {
        router: router(edge),
        recover,
        tasks,
        vault,
        packs,
        scheduler,
        canaries: desk,
        p2p,
    })
}

/// `references` is the directory for files that custody answers are checked against.
fn new_scheduler(
    store: &Store,
    environments: &BTreeMap<String, EdgeEnvironment>,
    references: Option<PathBuf>,
) -> Scheduler {
    let new = || {
        let entropy = |bytes: &mut [u8]| getrandom::fill(bytes).is_ok();
        Scheduler::new(
            store.clone(),
            environments,
            Arc::new(now_ms),
            Arc::new(entropy),
        )
    };
    let Some(directory) = references else {
        return new();
    };
    new().with_references(&directory).unwrap_or_else(|error| {
        tracing::warn!(target: LOG_TARGET, %error, "custody of caches is not checked");
        new()
    })
}
