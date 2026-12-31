//! Host-facing API of one lane. Paths, fields and codes follow the previous
//! verifier, which `pm-service` talks to.
//!
//! Every lane has its own listener, token and router state. Nothing in a request
//! can select another lane.

mod capacity;
mod enqueue;
mod retest;
mod stats;
mod status;

pub(crate) use capacity::CapacityReportsInner;
pub use capacity::ReportedCapacity;
pub(crate) use stats::heartbeat_budget_mb;
pub use status::{StatusSubscription, StatusWaiters};

use crate::config::{ConnectionLimits, LaneConfig, PlansConfig};
use crate::http_util::{raw_json, ApiError, BlockingGate, TokenDigest};
use crate::metrics::Metrics;
use axum::extract::{Request as HttpRequest, State};
use axum::http::StatusCode;
use axum::middleware::{from_fn_with_state, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use enqueue::{admit_lean, enqueue_lean, enqueue_plan};
use pmev_store::{Store, StoreError};
use stats::stats;
use status::status;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{watch, Notify, Semaphore};

// Keep the original tracing target for the lane handlers.
const LOG_TARGET: &str = module_path!();

const SMALL_BODY_BYTES: usize = 64 * 1024;
/// Large bodies held in memory at once, per lane.
const LARGE_BODIES: usize = 16;
pub(crate) const ONLINE_WINDOW_MS: u64 = 120_000;
/// Cap concurrent `/v1/status` long-polls so `/v1/enqueue-lean` is never starved.
const MAX_STATUS_LONG_POLLS: usize = 128;
const WRITE_GATE_WAIT: Duration = Duration::from_secs(5);
const RETEST_WAIT: Duration = Duration::from_millis(pmev_store::admission::RETEST_GRACE_MS);

/// Blocking slots shared by the lanes. Reads have their own, so a burst of durable
/// writes cannot delay `/v1/status` and `/v1/stats`.
#[derive(Clone)]
pub struct StoreGates {
    pub reads: BlockingGate,
    pub writes: BlockingGate,
}

impl Default for StoreGates {
    fn default() -> Self {
        Self {
            reads: BlockingGate::new(8, Duration::from_secs(2)),
            writes: BlockingGate::new(16, WRITE_GATE_WAIT),
        }
    }
}

#[derive(Clone, Default)]
pub struct CapacityReports {
    inner: Arc<Mutex<CapacityReportsInner>>,
}

pub struct LaneState {
    id: String,
    pool: Option<AdmissionPool>,
    idle_lane: String,
    pool_accepts_drafts: bool,
    capability: String,
    environment: String,
    accepts_drafts: bool,
    l1_family: bool,
    plans: Option<PlansConfig>,
    large_leaf_timeout_secs: u32,
    token: TokenDigest,
    store: Store,
    gates: StoreGates,
    large_bodies: Semaphore,
    body_timeout: Duration,
    metrics: Arc<Metrics>,
    /// Wakes edge long polls after a job was committed.
    wake: Arc<Notify>,
    /// Wakes the verdict settler after an enqueue-time guard rejection.
    settle: Option<Arc<Notify>>,
    /// Targeted O(1) wakeup registry for `/v1/status` long-polls.
    status_waiters: Arc<StatusWaiters>,
    /// Bounds concurrent `/v1/status` long-polls per lane.
    long_poll_slots: Semaphore,
    /// Stable pool ordering used by `/v1/stats` to expose every lane's queue
    /// counts without making the lane selected by the URL special.
    lane_ids: Vec<String>,
    /// Interrupts parked status and admission requests on server shutdown.
    shutdown: watch::Receiver<bool>,
}

type Lane = Arc<LaneState>;

struct AdmissionPool {
    id: String,
    l1_environment: Option<String>,
    review: Option<Arc<dyn crate::edge_api::FinalReview>>,
    reviewer_worker: Option<String>,
    retest_slot: Semaphore,
}

impl AdmissionPool {
    fn review_ready(&self) -> bool {
        self.l1_environment.as_deref().is_some_and(|env| {
            self.review
                .as_ref()
                .is_some_and(|review| review.formal_ready(env) && review.decisions_healthy())
        })
    }
}

impl LaneState {
    pub(crate) fn enable_admission(
        &mut self,
        id: &str,
        lanes: &[LaneConfig],
        review: Option<Arc<dyn crate::edge_api::FinalReview>>,
        reviewer_worker: Option<String>,
        limits: ConnectionLimits,
    ) {
        let l1 = lanes
            .iter()
            .find(|lane| lane.id == "L1" && lane.capability == "lean4:l1");
        // The handler's deadline includes the body and the first attempt.
        // Leave another connection free and time for a final write and reply.
        let can_wait = limits.max_connections > 1
            && limits
                .connection_timeout
                .saturating_sub(limits.header_timeout)
                >= RETEST_WAIT + WRITE_GATE_WAIT + Duration::from_secs(1);
        self.pool = Some(AdmissionPool {
            id: id.to_owned(),
            reviewer_worker,
            retest_slot: Semaphore::new(usize::from(can_wait)),
            l1_environment: l1.map(|lane| lane.environment.clone()),
            review: review.filter(|_| l1.is_some_and(|lane| lane.canonical_worker_id.is_some())),
        });
    }

    pub fn new(
        config: &LaneConfig,
        store: Store,
        gates: StoreGates,
        body_timeout: Duration,
        metrics: Arc<Metrics>,
        wake: Arc<Notify>,
    ) -> Lane {
        let (_tx, shutdown) = watch::channel(false);
        Self::for_pool(
            config,
            std::slice::from_ref(config),
            store,
            gates,
            body_timeout,
            metrics,
            wake,
            None,
            StatusWaiters::new(),
            shutdown,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn for_pool(
        config: &LaneConfig,
        lanes: &[LaneConfig],
        store: Store,
        gates: StoreGates,
        body_timeout: Duration,
        metrics: Arc<Metrics>,
        wake: Arc<Notify>,
        settle: Option<Arc<Notify>>,
        status_waiters: Arc<StatusWaiters>,
        shutdown: watch::Receiver<bool>,
    ) -> Lane {
        // Prefer an L1 listener for idle nodes, independently of URL order.
        let idle = lanes
            .iter()
            .min_by_key(|lane| (!lane.lane.is_l1_family(), &lane.id))
            .unwrap_or(config);
        let l1_family = config.lane.is_l1_family();
        Arc::new(Self {
            id: config.id.clone(),
            pool: None,
            idle_lane: idle.id.clone(),
            pool_accepts_drafts: idle.lane.is_l1_family(),
            capability: config.capability.clone(),
            environment: config.environment.clone(),
            accepts_drafts: l1_family,
            l1_family,
            plans: config.plans.clone(),
            large_leaf_timeout_secs: config.large_leaf_timeout_secs,
            token: TokenDigest::new(&config.submit_token),
            store,
            gates,
            large_bodies: Semaphore::new(LARGE_BODIES),
            body_timeout,
            metrics,
            wake,
            settle,
            status_waiters,
            long_poll_slots: Semaphore::new(MAX_STATUS_LONG_POLLS),
            lane_ids: lanes.iter().map(|lane| lane.id.clone()).collect(),
            shutdown,
        })
    }
}

/// Translate a store failure. Details go to the log only by category: messages can
/// contain paths or SQL.
pub fn store_error(error: StoreError) -> ApiError {
    match error {
        StoreError::RequestConflict => ApiError::CONFLICT,
        StoreError::CapacityExceeded => ApiError::CAPACITY,
        StoreError::Busy | StoreError::ReadTimeout | StoreError::Closed => ApiError::BUSY,
        StoreError::Invalid(_) => ApiError::INVALID,
        StoreError::UnknownJob | StoreError::UnknownWorker => ApiError::NOT_FOUND,
        // Reported once by the reaper. The Host asks again later.
        StoreError::DatabaseCorrupt(_) => ApiError::BUSY,
        StoreError::Corrupt(_) | StoreError::BadRecord(_) => {
            tracing::error!("store content is corrupt");
            ApiError::INTERNAL
        }
        StoreError::Io(_) => {
            tracing::error!("store I/O failed");
            ApiError::INTERNAL
        }
        StoreError::Sqlite(_) => {
            tracing::error!("database operation failed");
            ApiError::INTERNAL
        }
        _ => {
            tracing::error!("unexpected store error");
            ApiError::INTERNAL
        }
    }
}

pub fn router(state: Lane) -> Router {
    let no_method = || async { ApiError::METHOD };
    Router::new()
        .route("/v1/enqueue-lean", post(enqueue_lean).fallback(no_method))
        .route("/v1/admit-lean", post(admit_lean).fallback(no_method))
        .route("/v1/enqueue", post(enqueue_plan).fallback(no_method))
        .route("/v1/status", post(status).fallback(no_method))
        .route("/v1/stats", get(stats).fallback(no_method))
        // Runs before any handler, so no body is read without a valid token.
        .route_layer(from_fn_with_state(state.clone(), require_token))
        .route("/healthz", get(healthz).fallback(no_method))
        .fallback(|| async { ApiError::NOT_FOUND })
        .layer(from_fn_with_state(state.clone(), count))
        .with_state(state)
}

async fn require_token(State(lane): State<Lane>, request: HttpRequest, next: Next) -> Response {
    if !lane.token.authorizes(request.headers()) {
        return ApiError::UNAUTHORIZED.into_response();
    }
    next.run(request).await
}

async fn count(State(lane): State<Lane>, request: HttpRequest, next: Next) -> Response {
    let endpoint = match request.uri().path() {
        "/v1/enqueue-lean" => "enqueue_lean",
        "/v1/admit-lean" => "admit_lean",
        "/v1/enqueue" => "enqueue",
        "/v1/status" => "status",
        "/v1/stats" => "stats",
        "/healthz" => "healthz",
        _ => "other",
    };
    let response = next.run(request).await;
    lane.metrics
        .request(&lane.id, endpoint, response.status().as_u16());
    response
}

/// Whether requests can be served. It does not touch the store and reveals nothing.
async fn healthz(State(lane): State<Lane>) -> Response {
    if lane.store.is_damaged() {
        return raw_json(StatusCode::SERVICE_UNAVAILABLE, b"{\"ok\":false}".to_vec());
    }
    raw_json(StatusCode::OK, b"{\"ok\":true}".to_vec())
}

#[cfg(test)]
mod capacity_tests {
    use super::CapacityReports;

    #[test]
    fn stale_trust_check_cannot_lift_a_new_or_reissued_drain() {
        let reports = CapacityReports::default();
        let worker = "worker";
        let healthy = reports.drain_generation(worker);
        reports.set_center_draining(worker, true);
        assert!(reports.after_trust_check(worker, healthy).is_none());

        let first = reports.drain_generation(worker);
        reports.lift_center_draining(worker);
        reports.set_center_draining(worker, true);
        assert!(reports.after_trust_check(worker, first).is_none());
        assert!(reports.for_claim(worker, 0).1);
    }

    #[test]
    fn draft_hint_requires_the_same_live_report_and_scope() {
        use pmev_contract::{edge_v2::CapacityReport, lane::LeanLane, pm_v1::DRAFT_CAPABILITY};

        let reports = CapacityReports::default();
        let worker = "worker";
        let scope = "l1-v1";
        reports.set_draft_scope(scope.into());
        let header = CapacityReport {
            configured_slots: 1,
            effective_slots: 1,
            active_slots: 0,
            available_slots: 1,
            capabilities: [DRAFT_CAPABILITY.into()].into(),
            toolchains: ["leanprover/lean4:v4.36.0".into()].into(),
            private_packs: false,
            capacity_reason: "ok".into(),
        };
        let publish = |at, free_mb| {
            let mut inner = reports.after_trust_check(worker, None).unwrap();
            let evidence = inner.report_for_worker(
                worker,
                header.clone(),
                vec![LeanLane::L1Draft.name().into()],
                false,
                false,
                true,
                true,
                Some(free_mb),
                at,
            );
            evidence.heartbeat_slots_free = Some(1);
            evidence.trust_root_version = Some(1);
            drop(inner);
            reports.draft_context(worker).1.unwrap()
        };
        let now = crate::now_ms();
        let current =
            |generation| reports.current_draft_report(worker, scope, generation, now, now, Some(1));
        let first = publish(now, 3_575);
        assert!(current(first));
        assert!(!reports.current_draft_report(worker, "l1-v2", first, now, now, None));
        assert!(!reports.current_draft_report(worker, scope, first, now, u64::MAX, None));
        assert!(!reports.current_draft_report(worker, scope, first, now, now, Some(2)));
        assert!(!reports.current_draft_report(
            worker,
            scope,
            first,
            now - super::ONLINE_WINDOW_MS - 1,
            now,
            None
        ));

        // Same expiry and capacity header, different free memory.
        let replacement = publish(now, 4_560);
        assert!(!current(first));
        assert!(current(replacement));
        reports.set_center_draining(worker, true);
        assert!(!current(replacement));
        reports.lift_center_draining(worker);
        assert!(current(replacement));
        reports.clear(worker);
        assert!(!current(replacement));

        let earlier = now.saturating_sub(CapacityReports::LEASE_MS);
        let expired = publish(earlier, 3_575);
        assert!(!reports.current_draft_report(worker, scope, expired, earlier, earlier, None));
        assert!(!reports.expired(worker));
        let fresh = publish(now, 3_575);
        assert!(current(fresh));
        assert!(reports
            .get(worker, now + CapacityReports::LEASE_MS)
            .is_none());
        assert!(!current(fresh));
    }
}
