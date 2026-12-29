//! Host-facing API of one lane. Paths, fields and codes follow the previous
//! verifier, which `pm-service` talks to.
//!
//! Every lane has its own listener, token and router state. Nothing in a request
//! can select another lane.

use crate::config::{LaneConfig, PlansConfig};
use crate::http_util::{
    json, parse_json, raw_json, read_body, stopped, ApiError, BlockingGate, TokenDigest,
};
use crate::metrics::Metrics;
use crate::now_ms;
use crate::plans::{read_plan, PlanError};
use axum::body::Body;
use axum::extract::{Request as HttpRequest, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::middleware::{from_fn_with_state, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use pmev_arbiter::guard_v2::{guard, GuardInput, GuardRejection};
use pmev_contract::edge_v2::{CapacityReport, TrustState};
use pmev_contract::lane::LeanLane;
use pmev_contract::pm_v1::{
    is_valid_identifier, sanitize_detail, EnqueueAck, EnqueueStatus, FailureClass, JobState,
    LeanPayload, LeanPlan, Request, StatusRequest, DRAFT_CAPABILITY, MAX_LEAN_PAYLOAD_BYTES,
    MAX_RESPONSE_BYTES,
};
use pmev_contract::tier::{HOME_LEAF_ESTIMATE_MB, HOME_SMALL_LEAF_ESTIMATE_MB};
use pmev_scheduler::escalation::{GLUE_BUDGET_MS, LEAF_BUDGET_MS};
use pmev_store::{
    HostStats, JobSchedule, NewJob, Store, StoreError, WorkerRecord, PRIORITY_FAST, PRIORITY_GLUE,
    PRIORITY_NORMAL,
};
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;
use tokio::sync::{watch, Notify, Semaphore};
use tokio::time::{timeout, Instant};

const SMALL_BODY_BYTES: usize = 64 * 1024;
/// Large bodies held in memory at once, per lane.
const LARGE_BODIES: usize = 16;
const LARGE_BODY_WAIT: Duration = Duration::from_secs(2);
pub(crate) const ONLINE_WINDOW_MS: u64 = 120_000;
const LISTED_WINDOW_MS: u64 = 86_400_000;
const MAX_LISTED_WORKERS: u32 = 2_000;
const LARGE_LEAF_BYTES: usize = 256 * 1024;
/// Bounded below internal `connection_timeout (40s) - body_timeout (12s) = 28s`.
const MAX_STATUS_WAIT_SECS: u64 = 20;
/// Cap concurrent `/v1/status` long-polls so `/v1/enqueue-lean` is never starved.
const MAX_STATUS_LONG_POLLS: usize = 128;

/// Per-`request_id` O(1) completion wakeup registry for `/v1/status` long-polls.
/// Eliminates both HTTP polling amplification and O(N^2) broadcast wakeups,
/// performing ZERO intermediate SQLite reads while parked.
#[derive(Default)]
pub struct StatusWaiters {
    entries: Mutex<HashMap<String, Weak<Notify>>>,
}

impl StatusWaiters {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn subscribe(self: &Arc<Self>, request_id: &str) -> StatusSubscription {
        let notify = {
            let mut guard = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(existing) = guard.get(request_id).and_then(Weak::upgrade) {
                existing
            } else {
                let fresh = Arc::new(Notify::new());
                guard.insert(request_id.to_owned(), Arc::downgrade(&fresh));
                fresh
            }
        };
        StatusSubscription {
            registry: Arc::clone(self),
            request_id: request_id.to_owned(),
            notify: Some(notify),
        }
    }

    /// Wakes only the long-poll waiter(s) subscribed to `request_id`.
    pub fn notify_request(&self, request_id: &str) {
        let notify = {
            let guard = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
            guard.get(request_id).and_then(Weak::upgrade)
        };
        if let Some(notify) = notify {
            notify.notify_waiters();
        }
    }
}

pub struct StatusSubscription {
    registry: Arc<StatusWaiters>,
    request_id: String,
    notify: Option<Arc<Notify>>,
}

impl StatusSubscription {
    fn notify(&self) -> &Notify {
        self.notify.as_ref().expect("active status subscription")
    }
}

impl Drop for StatusSubscription {
    fn drop(&mut self) {
        // Drop our Arc first so `Weak::upgrade()` returns None iff we were the last
        // waiter for this `request_id` (race-free & ABA-free cleanup).
        drop(self.notify.take());
        let mut guard = self
            .registry
            .entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if guard
            .get(&self.request_id)
            .is_some_and(|weak| weak.upgrade().is_none())
        {
            guard.remove(&self.request_id);
        }
    }
}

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
            writes: BlockingGate::new(16, Duration::from_secs(5)),
        }
    }
}

/// Fresh node capacity is deliberately held only in memory. A restart or a
/// missed heartbeat makes it unknown until a new negotiated report arrives.
#[derive(Debug, Clone)]
pub struct ReportedCapacity {
    pub report: CapacityReport,
    pub effective_kinds: Vec<String>,
    pub trusted: bool,
    pub expires_at_ms: u64,
    pub expired: bool,
    /// A center-side drain takes effect immediately, while the worker's next
    /// heartbeat may still be in flight. Keep it separate from the worker's
    /// own reason so a stale `ok` report cannot add headroom after drain.
    pub center_draining: bool,
}

#[derive(Clone, Default)]
pub struct CapacityReports {
    inner: Arc<Mutex<CapacityReportsInner>>,
}

#[derive(Default)]
pub(crate) struct CapacityReportsInner {
    reports: HashMap<String, ReportedCapacity>,
    expired_workers: HashSet<String>,
    // A heartbeat may lift only the drain it observed before reading trust.
    center_draining: HashMap<String, u64>,
    next_generation: u64,
}

impl CapacityReportsInner {
    fn set_center_draining(&mut self, worker_id: &str, draining: bool) {
        if draining {
            self.next_generation = self.next_generation.wrapping_add(1);
            self.center_draining
                .insert(worker_id.to_owned(), self.next_generation);
        } else {
            self.center_draining.remove(worker_id);
        }
        if let Some(entry) = self.reports.get_mut(worker_id) {
            entry.center_draining = draining;
        }
    }

    pub(crate) fn lift_center_draining(&mut self, worker_id: &str) {
        self.set_center_draining(worker_id, false);
    }

    pub(crate) fn report(
        &mut self,
        worker_id: &str,
        report: CapacityReport,
        effective_kinds: Vec<String>,
        trusted: bool,
        now_ms: u64,
    ) {
        self.expired_workers.remove(worker_id);
        self.reports.insert(
            worker_id.to_owned(),
            ReportedCapacity {
                report,
                effective_kinds,
                trusted,
                expires_at_ms: now_ms.saturating_add(CapacityReports::LEASE_MS),
                center_draining: self.center_draining.contains_key(worker_id),
                expired: false,
            },
        );
    }

    pub(crate) fn clear(&mut self, worker_id: &str) {
        if !self.center_draining.contains_key(worker_id) {
            self.reports.remove(worker_id);
            self.expired_workers.remove(worker_id);
        }
    }
}

impl CapacityReports {
    const LEASE_MS: u64 = 30_000;
    const RETAIN_EXPIRED_MS: u64 = 5 * 60_000;

    fn lock(&self) -> MutexGuard<'_, CapacityReportsInner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn drain_generation(&self, worker_id: &str) -> Option<u64> {
        self.lock().center_draining.get(worker_id).copied()
    }

    /// Do not hold the lock across the trust lookup. If a newer drain
    /// arrived during that lookup, ignore the stale healthy response.
    pub(crate) fn after_trust_check(
        &self,
        worker_id: &str,
        observed_drain: Option<u64>,
    ) -> Option<MutexGuard<'_, CapacityReportsInner>> {
        let inner = self.lock();
        let current = inner.center_draining.get(worker_id).copied();
        (current.is_none() || current == observed_drain).then_some(inner)
    }

    pub fn report(
        &self,
        worker_id: &str,
        report: CapacityReport,
        effective_kinds: Vec<String>,
        trusted: bool,
        now_ms: u64,
    ) {
        self.lock()
            .report(worker_id, report, effective_kinds, trusted, now_ms);
    }

    pub fn set_center_draining(&self, worker_id: &str, draining: bool) {
        self.lock().set_center_draining(worker_id, draining);
    }

    pub fn lift_center_draining(&self, worker_id: &str) {
        self.lock().lift_center_draining(worker_id);
    }

    pub fn clear(&self, worker_id: &str) {
        self.lock().clear(worker_id);
    }

    pub fn expired(&self, worker_id: &str) -> bool {
        self.lock().expired_workers.contains(worker_id)
    }

    pub fn get(&self, worker_id: &str, now_ms: u64) -> Option<ReportedCapacity> {
        self.for_claim(worker_id, now_ms).0
    }

    /// Read capacity and the admission block together, including drains before
    /// the first negotiated report and expiry after detail eviction.
    pub(crate) fn for_claim(
        &self,
        worker_id: &str,
        now_ms: u64,
    ) -> (Option<ReportedCapacity>, bool) {
        let mut inner = self.lock();
        let report = inner.reports.get(worker_id);
        if report.is_some_and(|entry| entry.expires_at_ms <= now_ms) {
            if !inner.expired_workers.contains(worker_id) {
                inner.expired_workers.insert(worker_id.to_owned());
            }
            return (None, true);
        }
        let blocked = inner.center_draining.contains_key(worker_id)
            || inner.expired_workers.contains(worker_id);
        (report.cloned(), blocked)
    }

    pub fn snapshot(&self, now_ms: u64) -> HashMap<String, ReportedCapacity> {
        let mut inner = self.lock();
        let CapacityReportsInner {
            reports,
            expired_workers,
            ..
        } = &mut *inner;
        reports.retain(|worker_id, entry| {
            entry.expired = entry.expires_at_ms <= now_ms;
            if entry.expired && !expired_workers.contains(worker_id) {
                expired_workers.insert(worker_id.clone());
            }
            entry.expires_at_ms.saturating_add(Self::RETAIN_EXPIRED_MS) > now_ms
        });
        reports.clone()
    }
}

pub struct LaneState {
    id: String,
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
    /// Exits parked `/v1/status` long-polls immediately on server shutdown.
    shutdown: watch::Receiver<bool>,
}

type Lane = Arc<LaneState>;

impl LaneState {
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

    fn serves(&self, request: &Request, drafts: bool) -> bool {
        request.environment_id == self.environment
            && (request.capability == self.capability
                || (drafts && self.accepts_drafts && request.capability == DRAFT_CAPABILITY))
    }

    /// Blocking; invoked exclusively through `lane.gates.writes.run(...)`
    /// (`tokio::task::spawn_blocking`), so enqueue-time `guard_v2::guard()` source scans
    /// (up to 2 MiB) never stall Tokio async worker threads.
    fn enqueue(
        &self,
        envelope: String,
        payload: LeanPayload,
        large_leaf_timeout_secs: u32,
        requested_mb: Option<u32>,
    ) -> Result<EnqueueAck, ApiError> {
        let is_draft = payload.request.capability == DRAFT_CAPABILITY;
        let can_fast_reject = is_draft || self.settle.is_some();
        // Reuse the guard's imports and release the assembled source before persistence.
        let checked = can_fast_reject
            .then(|| guard(&GuardInput::from_payload(&payload)).map(|source| source.imports));
        let mut schedule = schedule(&payload, large_leaf_timeout_secs, checked.as_ref());
        if let Some(requested) = requested_mb {
            schedule.est_peak_ram_mb = schedule.est_peak_ram_mb.max(requested);
        }
        let job = NewJob {
            lane_id: self.id.clone(),
            payload,
            request_envelope: Some(envelope),
            schedule,
        };
        if let Some(Err(rejection)) = checked {
            if rejection.class == FailureClass::ProofRejected {
                let detail = sanitize_detail(&rejection.detail).unwrap_or_default();
                let ack = self
                    .store
                    .enqueue_rejected(job, &detail, now_ms())
                    .map_err(store_error)?;
                if ack.status == EnqueueStatus::Enqueued {
                    self.status_waiters.notify_request(&ack.request_id);
                    if let Some(settle) = &self.settle {
                        settle.notify_one();
                    }
                }
                return Ok(ack);
            }
        }
        let ack = self.store.enqueue(job, now_ms()).map_err(store_error)?;
        if ack.status == EnqueueStatus::Enqueued {
            self.wake.notify_waiters();
        }
        Ok(ack)
    }
}

/// Baseline modules are legal even with an empty allowlist. A small placement
/// requires explicit coverage of each actual import and excludes the tactic bundle.
fn leaf_estimate(
    payload: &LeanPayload,
    checked: Option<&Result<Vec<String>, GuardRejection>>,
    large: bool,
) -> u32 {
    let parsed;
    let imports = match checked {
        Some(Ok(imports)) => imports,
        Some(Err(_)) => return HOME_LEAF_ESTIMATE_MB,
        None => {
            let Some(imports) = GuardInput::from_payload(payload).checked_imports() else {
                return HOME_LEAF_ESTIMATE_MB;
            };
            parsed = imports;
            &parsed
        }
    };
    // Only the actual umbrella import needs the whole offer. Narrow Mathlib
    // modules and a broad allowlist alone do not imply a full library load.
    if imports.iter().any(|name| name == "Mathlib") {
        return JobSchedule::default().est_peak_ram_mb;
    }
    if !large
        && payload.allowed_imports.as_ref().is_some_and(|allowed| {
            allowed.iter().all(|module| module.starts_with("Mathlib."))
                && imports
                    .iter()
                    .all(|module| module != "Mathlib.Tactic" && allowed.contains(module))
        })
    {
        HOME_SMALL_LEAF_ESTIMATE_MB
    } else {
        HOME_LEAF_ESTIMATE_MB
    }
}

/// The Host waits about 20 seconds for glue checks before it answers "pending", so
/// they go first and never move to larger tiers. It marks them by the bench, also
/// on plain `lean4:l1` lanes.
///
/// Budget accounting starts at the first start. A job nobody started keeps
/// waiting (D29). A volunteer's timeout alone cannot end a formal job (D33).
///
/// Set the initial priority only. The store applies timeout fairness using the
/// effective timeout, including any plan limit on a large leaf extension.
fn schedule(
    payload: &LeanPayload,
    large_leaf_timeout_secs: u32,
    checked: Option<&Result<Vec<String>, GuardRejection>>,
) -> JobSchedule {
    let request = &payload.request;
    let glue = request.capability == "lean4:l1-glue" || request.bench_id == "lean4-glue";
    let priority = if glue {
        PRIORITY_GLUE
    } else if request.capability == DRAFT_CAPABILITY {
        PRIORITY_FAST
    } else {
        PRIORITY_NORMAL
    };
    let mut schedule = JobSchedule {
        priority,
        escalation_allowed: !glue,
        run_budget_ms: Some(if glue { GLUE_BUDGET_MS } else { LEAF_BUDGET_MS }),
        ..JobSchedule::default()
    };
    // Placement hints never change the live offer or the sandbox's hard cap.
    if !glue
        && matches!(request.capability.as_str(), "lean4:l1" | DRAFT_CAPABILITY)
        && payload.required_modules.is_empty()
        && payload.target_module.is_none()
    {
        let large = payload.source.len() >= LARGE_LEAF_BYTES;
        schedule.est_peak_ram_mb = leaf_estimate(payload, checked, large);
        // Opt in per lane, keeping the overall run budget and retry policy.
        if large && request.capability == "lean4:l1" {
            schedule.timeout_secs = large_leaf_timeout_secs;
        }
    }
    schedule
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

async fn enqueue_lean(State(lane): State<Lane>, body: Body) -> Result<Response, ApiError> {
    // Held until the job is stored, so buffered bodies stay bounded.
    let _slot = match timeout(LARGE_BODY_WAIT, lane.large_bodies.acquire()).await {
        Ok(Ok(slot)) => slot,
        _ => return Err(ApiError::BUSY),
    };
    let bytes = read_body(body, MAX_LEAN_PAYLOAD_BYTES, lane.body_timeout).await?;
    let worker = lane.clone();
    let ack = lane
        .gates
        .writes
        .run(move || {
            let payload: LeanPayload = parse_json(&bytes)?;
            payload.validate().map_err(|_| ApiError::INVALID)?;
            let request = &payload.request;
            // Known to the contract, but as unsupported here as an unknown capability.
            if LeanLane::from_scope(&request.capability, &request.environment_id)
                .is_some_and(LeanLane::is_dag)
            {
                return Err(ApiError::INVALID);
            }
            if !worker.serves(request, true) {
                return Err(ApiError::SCOPE);
            }
            worker.enqueue(
                envelope(&payload.request)?,
                payload,
                worker.large_leaf_timeout_secs,
                None,
            )
        })
        .await?;
    Ok(json(StatusCode::OK, &ack))
}

async fn enqueue_plan(State(lane): State<Lane>, body: Body) -> Result<Response, ApiError> {
    let bytes = read_body(body, SMALL_BODY_BYTES, lane.body_timeout).await?;
    let worker = lane.clone();
    let ack = lane
        .gates
        .writes
        .run(move || {
            let request: Request = parse_json(&bytes)?;
            request.validate().map_err(|_| ApiError::INVALID)?;
            if !worker.serves(&request, false) {
                return Err(ApiError::SCOPE);
            }
            worker.enqueue_from_plan(request)
        })
        .await?;
    Ok(json(StatusCode::OK, &ack))
}

impl LaneState {
    /// Blocking. The Host deletes a plan once it has the verdict, so a repeated
    /// submission without a plan is still answered from the store.
    fn enqueue_from_plan(&self, request: Request) -> Result<EnqueueAck, ApiError> {
        if !self.l1_family {
            return Err(ApiError::LEAN_REQUIRED);
        }
        let Some(plans) = &self.plans else {
            return Err(ApiError::LEAN_REQUIRED);
        };
        let known = self
            .store
            .job_status(&self.id, &request.request_id)
            .map_err(store_error)?
            .map(|job| job.view.request);
        if known.as_ref().is_some_and(|stored| *stored != request) {
            return Err(ApiError::CONFLICT);
        }
        let bytes = match read_plan(plans, &request.request_id) {
            Ok(bytes) => bytes,
            Err(PlanError::Missing) if known.is_some() => {
                return Ok(EnqueueAck {
                    status: EnqueueStatus::Replayed,
                    request_id: request.request_id,
                    enqueue_seq: None,
                });
            }
            Err(PlanError::Missing) => return Err(ApiError::PLAN_REJECTED),
            Err(PlanError::Unsafe(reason)) => {
                tracing::warn!(lane = %self.id, reason, "refused a plan file");
                return Err(ApiError::PLAN_REJECTED);
            }
            Err(PlanError::Io) => {
                tracing::error!(lane = %self.id, "cannot read a plan file");
                return Err(ApiError::PLAN_UNREADABLE);
            }
        };
        let plan = LeanPlan::parse(&bytes, &request).map_err(|_| ApiError::PLAN_REJECTED)?;
        // Only the payload leaves this function: the toolchain paths in the plan
        // describe the Host machine and never reach the store or an edge node.
        // Preserve the normal server timeout. An optional extension must also
        // fit the same-host plan, whose validated limit is at most 600 seconds.
        let timeout = self.large_leaf_timeout_secs.min(
            u32::try_from(plan.timeout_secs)
                .unwrap_or_default()
                .max(JobSchedule::default().timeout_secs),
        );
        self.enqueue(
            envelope(&request)?,
            plan.to_payload(),
            timeout,
            plan.memory_mb,
        )
    }
}

/// The request as sent back by `/v1/status`.
fn envelope(request: &Request) -> Result<String, ApiError> {
    serde_json::to_string(request).map_err(|_| ApiError::INTERNAL)
}

async fn read_status_view(
    lane: &Lane,
    request_id: &str,
) -> Result<pmev_contract::pm_v1::StatusView, ApiError> {
    let reader = lane.clone();
    let req_id = request_id.to_owned();
    lane.gates
        .reads
        .run(move || {
            Ok(reader
                .store
                .job_status(&reader.id, &req_id)
                .map_err(store_error)?
                .filter(|job| {
                    !LeanLane::from_scope(
                        &job.view.request.capability,
                        &job.view.request.environment_id,
                    )
                    .is_some_and(LeanLane::is_dag)
                })
                .ok_or(ApiError::NOT_FOUND)?
                .view)
        })
        .await
}

async fn status(
    State(lane): State<Lane>,
    headers: HeaderMap,
    body: Body,
) -> Result<Response, ApiError> {
    let bytes = read_body(body, SMALL_BODY_BYTES, lane.body_timeout).await?;
    let query: StatusRequest = parse_json(&bytes)?;
    if !is_valid_identifier(&query.request_id) {
        return Err(ApiError::INVALID);
    }
    let wait_secs = headers
        .get("x-pm-wait-secs")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0)
        .min(MAX_STATUS_WAIT_SECS);
    let _long_poll_permit = if wait_secs > 0 {
        lane.long_poll_slots.try_acquire().ok()
    } else {
        None
    };
    let effective_wait = if _long_poll_permit.is_some() {
        wait_secs
    } else {
        0
    };
    let view = if effective_wait == 0 {
        read_status_view(&lane, &query.request_id).await?
    } else {
        let subscription = lane.status_waiters.subscribe(&query.request_id);
        let deadline = Instant::now() + Duration::from_secs(effective_wait);
        let mut shutdown = lane.shutdown.clone();
        loop {
            // Arm notification strictly BEFORE querying SQLite so a concurrent
            // settlement between read and await can never be missed.
            let notified = subscription.notify().notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            let view = read_status_view(&lane, &query.request_id).await?;
            if matches!(view.state, JobState::Completed | JobState::Exhausted) {
                break view;
            }
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                break view;
            };
            // Pure event-driven park: ZERO intermediate SQLite reads while waiting!
            tokio::select! {
                biased;
                () = stopped(&mut shutdown) => break view,
                () = notified.as_mut() => continue,
                () = tokio::time::sleep(remaining) => break view,
            }
        }
    };
    let bytes = view.encode().map_err(|_| {
        // Sending it anyway would make the Host treat the verdict as forged.
        tracing::error!(lane = %lane.id, "stored job violates the status contract");
        ApiError::INTERNAL
    })?;
    let mut response = raw_json(StatusCode::OK, bytes);
    let kid = view.signed.and_then(|signed| signed.kid);
    if let Some(kid) = kid.and_then(|kid| HeaderValue::from_str(&kid).ok()) {
        response.headers_mut().insert("x-pm-signature-kid", kid);
    }
    Ok(response)
}

#[derive(Serialize)]
struct WorkerRow {
    worker_id: String,
    member_id: String,
    display_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    worker_version: Option<String>,
    status: &'static str,
    health_status: &'static str,
    ready: bool,
    probe_pending: bool,
    trusted: bool,
    mathlib: bool,
    participant_shared_drafts: bool,
    capability: String,
    environment_id: String,
    active_jobs: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    configured_slots: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_concurrency: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    available_slots: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    available_trusted_slots: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    available_draft_slots: Option<u64>,
    effective_kinds: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    capacity_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    capacity_expires_at: Option<u64>,
    jobs_reported: bool,
    /// Completion history is not persisted by this API. Keep this explicit so
    /// consumers do not interpret the zero canary counters as collected data.
    historical_counters: &'static str,
    canary_passed: u64,
    canary_failed: u64,
    quarantined: bool,
    /// Unix seconds.
    last_seen: u64,
}

#[derive(Serialize)]
struct StatsAnswer {
    online_workers: u64,
    total_workers: u64,
    trusted_workers: u64,
    draft_workers: u64,
    quarantined_workers: u64,
    busy_slots: u64,
    total_slots: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_concurrency: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    available_slots: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    available_trusted_slots: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    available_draft_slots: Option<u64>,
    capacity_partial: bool,
    queued_jobs: u64,
    queued_trusted_jobs: u64,
    queued_draft_jobs: u64,
    leased_jobs: u64,
    jobs_reported: bool,
    historical_counters: &'static str,
    workers_truncated: bool,
    worker_details_total: u64,
    worker_details_returned: u64,
    worker_details_truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    worker_details_truncation_reason: Option<&'static str>,
    lanes: Vec<LaneSummary>,
    workers: Vec<WorkerRow>,
}

#[derive(Serialize)]
struct LaneSummary {
    lane_id: String,
    formal_queued: u64,
    formal_leased: u64,
    draft_queued: u64,
    draft_leased: u64,
    active_jobs: u64,
}

async fn stats(State(lane): State<Lane>) -> Result<Response, ApiError> {
    let reader = lane.clone();
    let bytes = lane
        .gates
        .reads
        .run(move || {
            let now = now_ms();
            let stats = reader
                .store
                .host_stats(
                    &reader.id,
                    &reader.idle_lane,
                    now,
                    now.saturating_sub(LISTED_WINDOW_MS),
                    now.saturating_sub(ONLINE_WINDOW_MS),
                    MAX_LISTED_WORKERS,
                )
                .map_err(store_error)?;
            let capacities = reader.metrics.capacity_reports().snapshot(now);
            let mut lanes = Vec::with_capacity(reader.lane_ids.len());
            for lane_id in &reader.lane_ids {
                let lane_stats = reader.store.lane_stats(lane_id, now).map_err(store_error)?;
                lanes.push(LaneSummary {
                    lane_id: lane_id.clone(),
                    formal_queued: lane_stats.formal.queued,
                    formal_leased: lane_stats.formal.leased,
                    draft_queued: lane_stats.draft.queued,
                    draft_leased: lane_stats.draft.leased,
                    active_jobs: lane_stats.active_by_worker.values().sum(),
                });
            }
            encode_stats(stats_answer(&reader, stats, now, &capacities, lanes))
        })
        .await?;
    Ok(raw_json(StatusCode::OK, bytes))
}

/// Only the detail list is sampled. Keep full-window counts through both
/// the SQL row limit and the response byte limit.
fn stats_answer(
    lane: &LaneState,
    stats: HostStats,
    now: u64,
    capacities: &HashMap<String, ReportedCapacity>,
    lanes: Vec<LaneSummary>,
) -> StatsAnswer {
    let capacity_partial = stats.capacity_workers.iter().any(|worker| {
        worker.ready
            && capacities
                .get(&worker.worker_id)
                .is_none_or(|capacity| capacity.expired)
    });
    let mut capacity_known = false;
    let mut max_concurrency = 0u64;
    let mut free_slots = 0u64;
    let mut trusted_free = 0u64;
    let mut draft_free = 0u64;
    let mut headroom = 0u64;
    let mut trusted_workers = 0u64;
    let mut draft_workers = 0u64;
    for worker in stats.capacity_workers.iter().filter(|worker| worker.ready) {
        let Some(capacity) = capacities.get(&worker.worker_id) else {
            continue;
        };
        capacity_known = true;
        trusted_workers += u64::from(capacity.trusted);
        let has_draft = capacity
            .effective_kinds
            .iter()
            .any(|kind| kind == LeanLane::L1Draft.name());
        let has_trusted_kind = capacity
            .effective_kinds
            .iter()
            .any(|kind| kind != LeanLane::L1Draft.name());
        draft_workers += u64::from(has_draft);
        let max = capacity
            .report
            .effective_slots
            .min(worker.cpu_logical_cores.clamp(1, 16));
        let max = u64::from(max);
        max_concurrency = max_concurrency.saturating_add(max);
        if capacity.effective_kinds.is_empty() {
            continue;
        }
        let free = reported_free(capacity, worker.active_lease_count, max);
        let formal_limited = lane.metrics.formal_limited(&worker.member_id);
        if (capacity.trusted && has_trusted_kind && !formal_limited) || has_draft {
            free_slots = free_slots.saturating_add(free);
        }
        if capacity.trusted && has_trusted_kind && !formal_limited {
            trusted_free = trusted_free.saturating_add(free);
        }
        if has_draft {
            draft_free = draft_free.saturating_add(free);
        }
        headroom = headroom.saturating_add(max.saturating_sub(worker.active_lease_count));
    }
    let total_slots = stats.busy_slots.saturating_add(headroom);
    let workers_truncated = stats.total_workers > stats.workers.len() as u64;
    let queued_trusted_jobs = lanes.iter().map(|lane| lane.formal_queued).sum();
    let queued_draft_jobs = lanes.iter().map(|lane| lane.draft_queued).sum();
    let leased_jobs = lanes
        .iter()
        .map(|lane| lane.formal_leased + lane.draft_leased)
        .sum();
    let mut rows = Vec::with_capacity(stats.workers.len());
    for worker in stats.workers {
        let capacity = capacities
            .get(&worker.record.profile.worker_id)
            .cloned()
            .filter(|_| {
                now.saturating_sub(worker.record.last_seen_at_ms) <= ONLINE_WINDOW_MS
                    && matches!(
                        worker.record.trust_state,
                        TrustState::Active | TrustState::HighTrust
                    )
            });
        rows.push(worker_row(
            lane,
            worker.record,
            worker.active_lease_count,
            worker.active_jobs,
            capacity,
            now,
        ));
    }
    // Stable: the most recently seen stay first within each group.
    rows.sort_by_key(|row| !row.ready);
    StatsAnswer {
        online_workers: stats.online_workers,
        total_workers: stats.total_workers,
        trusted_workers,
        draft_workers,
        quarantined_workers: stats.quarantined_workers,
        busy_slots: stats.busy_slots,
        total_slots,
        max_concurrency: capacity_known.then_some(max_concurrency),
        available_slots: capacity_known.then_some(free_slots),
        available_trusted_slots: capacity_known.then_some(trusted_free),
        available_draft_slots: capacity_known.then_some(draft_free),
        capacity_partial,
        queued_jobs: queued_trusted_jobs + queued_draft_jobs,
        queued_trusted_jobs,
        queued_draft_jobs,
        leased_jobs,
        jobs_reported: false,
        historical_counters: "uncollected",
        workers_truncated,
        worker_details_total: stats.total_workers,
        worker_details_returned: rows.len() as u64,
        worker_details_truncated: workers_truncated,
        worker_details_truncation_reason: workers_truncated.then_some("row_limit"),
        lanes,
        workers: rows,
    }
}

fn center_capacity(worker: &WorkerRecord, capacity: &ReportedCapacity) -> u16 {
    capacity
        .report
        .effective_slots
        .min(worker.profile.cpu_logical_cores.clamp(1, 16))
}

fn reported_free(capacity: &ReportedCapacity, active_leases: u64, max: u64) -> u64 {
    if capacity.center_draining || capacity.expired || capacity.effective_kinds.is_empty() {
        return 0;
    }
    let newly_active = active_leases.saturating_sub(u64::from(capacity.report.active_slots));
    u64::from(capacity.report.available_slots)
        .saturating_sub(newly_active)
        .min(max.saturating_sub(active_leases))
}

fn worker_row(
    lane: &LaneState,
    worker: WorkerRecord,
    active_leases: u64,
    active: u64,
    capacity: Option<ReportedCapacity>,
    now: u64,
) -> WorkerRow {
    let quarantined = worker.trust_state == TrustState::Quarantined;
    let probing = worker.trust_state == TrustState::Probation;
    let online = now.saturating_sub(worker.last_seen_at_ms) <= ONLINE_WINDOW_MS;
    let (status, health_status) = match (quarantined, online, probing) {
        (true, _, _) => ("QUARANTINED", "QUARANTINED"),
        (_, false, _) => ("OFFLINE", "OFFLINE"),
        (_, _, true) => ("PROBING", "STARTING"),
        _ => ("ONLINE", "HEALTHY"),
    };
    let ready = status == "ONLINE";
    let known_capacity = capacity.as_ref();
    let max_concurrency =
        known_capacity.map(|reported| u64::from(center_capacity(&worker, reported)));
    let reported_available = known_capacity.map(|reported| {
        reported_free(reported, active_leases, max_concurrency.unwrap_or_default())
    });
    let effective_kinds = known_capacity
        .map(|reported| reported.effective_kinds.clone())
        .unwrap_or_default();
    let formal_limited =
        known_capacity.is_some_and(|_| lane.metrics.formal_limited(&worker.profile.member_id));
    let has_trusted_kind = effective_kinds
        .iter()
        .any(|kind| kind != LeanLane::L1Draft.name());
    let has_draft_kind = effective_kinds
        .iter()
        .any(|kind| kind == LeanLane::L1Draft.name());
    let available_trusted_slots = known_capacity.map(|capacity| {
        if capacity.trusted && has_trusted_kind && !formal_limited {
            reported_available.unwrap_or_default()
        } else {
            0
        }
    });
    let available_draft_slots = known_capacity.map(|_| {
        if has_draft_kind {
            reported_available.unwrap_or_default()
        } else {
            0
        }
    });
    let shared_available = known_capacity.map(|capacity| {
        if (capacity.trusted && has_trusted_kind && !formal_limited) || has_draft_kind {
            reported_available.unwrap_or_default()
        } else {
            0
        }
    });
    let capacity_reason = known_capacity.map(|capacity| {
        if capacity.expired {
            "heartbeat_expired".to_owned()
        } else if capacity.center_draining {
            "draining".to_owned()
        } else if formal_limited && has_trusted_kind {
            "formal_limited".to_owned()
        } else if effective_kinds.is_empty() {
            "no_effective_kind".to_owned()
        } else {
            capacity.report.capacity_reason.clone()
        }
    });
    WorkerRow {
        worker_id: worker.profile.worker_id,
        member_id: worker.profile.member_id,
        display_name: worker.profile.display_name,
        worker_version: worker.client_version.map(|v| {
            if v.starts_with("pmev-") {
                v
            } else {
                format!("pmev-{v}")
            }
        }),
        status,
        health_status,
        ready,
        probe_pending: online && probing,
        trusted: known_capacity.is_some_and(|capacity| capacity.trusted),
        // PMEV does not attest that Mathlib is available to a host worker.
        mathlib: false,
        participant_shared_drafts: lane.pool_accepts_drafts && ready,
        capability: lane.capability.clone(),
        environment_id: lane.environment.clone(),
        active_jobs: active,
        configured_slots: known_capacity
            .map(|capacity| u64::from(capacity.report.configured_slots)),
        max_concurrency,
        available_slots: shared_available.map(|slots| if ready { slots } else { 0 }),
        available_trusted_slots,
        available_draft_slots,
        effective_kinds,
        capacity_reason,
        capacity_expires_at: known_capacity.map(|capacity| capacity.expires_at_ms / 1_000),
        // This server does not maintain complete per-worker completion history.
        jobs_reported: false,
        historical_counters: "uncollected",
        canary_passed: worker.canary_passed.into(),
        canary_failed: worker.canary_failed.into(),
        quarantined,
        last_seen: worker.last_seen_at_ms / 1000,
    }
}

/// The Host refuses answers over the limit, so worker rows are dropped from the end
/// until the answer fits. The totals still count them.
fn encode_stats(mut answer: StatsAnswer) -> Result<Vec<u8>, ApiError> {
    loop {
        let bytes = serde_json::to_vec(&answer).map_err(|_| ApiError::INTERNAL)?;
        if bytes.len() < MAX_RESPONSE_BYTES {
            return Ok(bytes);
        }
        if answer.workers.is_empty() {
            return Err(ApiError::INTERNAL);
        }
        answer.workers_truncated = true;
        answer.worker_details_truncated = true;
        answer.worker_details_truncation_reason = Some("byte_limit");
        let keep = answer.workers.len() * (MAX_RESPONSE_BYTES - 1) / bytes.len();
        answer.workers.truncate(keep.min(answer.workers.len() - 1));
        answer.worker_details_returned = answer.workers.len() as u64;
    }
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
}
