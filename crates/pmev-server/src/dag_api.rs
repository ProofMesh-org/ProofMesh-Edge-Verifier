//! `POST /v1/enqueue-dag`: multi-module proofs, see `docs/DAG_L2.md`.
//!
//! A DAG lane has a listener of its own with this router, so nothing here changes the
//! three interfaces the Host uses. The router only takes orders in and reports on them.
//! `app` mounts it only after the opt-in driver has verified its environment,
//! prepared the central kernels and checked pending work for recovery.

#[path = "mode_m.rs"]
pub(crate) mod mode_m;

use crate::config::LaneConfig;
use crate::http_util::{json, parse_json, raw_json, read_body, ApiError, TokenDigest};
use crate::internal_api::{store_error, StoreGates};
use crate::metrics::Metrics;
use crate::now_ms;
use axum::body::Body;
use axum::extract::{Request as HttpRequest, State};
use axum::http::{HeaderValue, StatusCode};
use axum::middleware::{from_fn_with_state, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use pmev_contract::lane::LeanLane;
use pmev_contract::pm_v1::{is_valid_identifier, EnqueueAck, LeanPayload, Request, StatusRequest};
use pmev_scheduler::dag_l2::{
    Plan, Progress, DAG_CAPABILITY, MAX_MANIFEST_BYTES, MAX_TOTAL_SOURCE_BYTES,
};
use pmev_store::{JobSchedule, NewDag, NewJob, Store};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;
use tokio::time::timeout;

/// Room for the largest manifest and sources, and for escapes in the JSON strings.
/// Sources made mostly of escaped characters can hit this before their own limit.
pub const MAX_BODY_BYTES: usize = 32 * 1024 * 1024;
const _: () = assert!(MAX_BODY_BYTES >= MAX_MANIFEST_BYTES + MAX_TOTAL_SOURCE_BYTES);
const SMALL_BODY_BYTES: usize = 64 * 1024;
/// Bodies held in memory at once.
const BODIES: usize = 2;
const BODY_WAIT: Duration = Duration::from_secs(2);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Submission {
    /// `content_sha256` is the digest of `manifest`, byte for byte.
    request: Request,
    manifest: String,
    /// By their SHA-256.
    sources: BTreeMap<String, String>,
    #[serde(default)]
    submitter_member_id: Option<String>,
}

/// Says what is wrong with a manifest. Names in it have been checked before.
#[derive(Serialize)]
struct Refusal {
    error: &'static str,
    detail: String,
}

pub struct DagLane {
    id: String,
    environment: String,
    token: TokenDigest,
    store: Store,
    gates: StoreGates,
    bodies: Semaphore,
    body_timeout: Duration,
    metrics: Arc<Metrics>,
}

type Lane = Arc<DagLane>;

impl DagLane {
    /// `None` unless the lane is one for DAGs.
    pub fn new(
        config: &LaneConfig,
        store: Store,
        gates: StoreGates,
        body_timeout: Duration,
        metrics: Arc<Metrics>,
    ) -> Option<Lane> {
        if config.lane != LeanLane::DagL2 || config.capability != DAG_CAPABILITY {
            return None;
        }
        Some(Arc::new(Self {
            id: config.id.clone(),
            environment: config.environment.clone(),
            token: TokenDigest::new(&config.submit_token),
            store,
            gates,
            bodies: Semaphore::new(BODIES),
            body_timeout,
            metrics,
        }))
    }

    /// Blocking. The inner refusal is about the manifest or its sources.
    fn enqueue(&self, bytes: &[u8]) -> Result<Result<EnqueueAck, Refusal>, ApiError> {
        let submission: Submission = parse_json(bytes)?;
        let request = submission.request;
        request.validate().map_err(|_| ApiError::INVALID)?;
        if request.capability != DAG_CAPABILITY || request.environment_id != self.environment {
            return Err(ApiError::SCOPE);
        }
        let plan = match Plan::parse(&submission.manifest)
            .and_then(|plan| plan.check_sources(&submission.sources).map(|()| plan))
        {
            Ok(plan) => plan,
            Err(error) => {
                return Ok(Err(Refusal {
                    error: error.error_code(),
                    detail: error.to_string(),
                }))
            }
        };
        if let Err(detail) = mode_m::check(&plan, &submission.sources) {
            return Ok(Err(Refusal {
                error: "manifest_rejected",
                detail,
            }));
        }
        let envelope = serde_json::to_string(&request).map_err(|_| ApiError::INTERNAL)?;
        let root = plan.root();
        let payload = LeanPayload {
            request,
            source: submission.manifest,
            signatures: root.signatures.clone(),
            allowed_imports: None,
            required_modules: BTreeSet::new(),
            target_module: Some(root.module_name.clone()),
            allow_sorry: false,
            submitter_member_id: submission.submitter_member_id,
        };
        // Includes that `content_sha256` is the digest of the manifest.
        payload.validate().map_err(|_| ApiError::INVALID)?;
        let dag = NewDag {
            job: NewJob {
                lane_id: self.id.clone(),
                payload,
                request_envelope: Some(envelope),
                schedule: JobSchedule::default(),
            },
            sources: submission.sources.into_values().collect(),
            progress: Progress::new(&plan).to_json(),
        };
        let ack = self.store.enqueue_dag(dag, now_ms()).map_err(store_error)?;
        Ok(Ok(ack))
    }
}

pub fn router(lane: Lane) -> Router {
    let no_method = || async { ApiError::METHOD };
    Router::new()
        .route("/v1/enqueue-dag", post(enqueue_dag).fallback(no_method))
        .route("/v1/status", post(status).fallback(no_method))
        // Runs before any handler, so no body is read without a valid token.
        .route_layer(from_fn_with_state(lane.clone(), require_token))
        .route(
            "/healthz",
            get(|| async { raw_json(StatusCode::OK, b"{\"ok\":true}".to_vec()) })
                .fallback(no_method),
        )
        .fallback(|| async { ApiError::NOT_FOUND })
        .layer(from_fn_with_state(lane.clone(), count))
        .with_state(lane)
}

async fn require_token(State(lane): State<Lane>, request: HttpRequest, next: Next) -> Response {
    if !lane.token.authorizes(request.headers()) {
        return ApiError::UNAUTHORIZED.into_response();
    }
    next.run(request).await
}

async fn count(State(lane): State<Lane>, request: HttpRequest, next: Next) -> Response {
    let endpoint = match request.uri().path() {
        "/v1/enqueue-dag" => "enqueue_dag",
        "/v1/status" => "status",
        "/healthz" => "healthz",
        _ => "other",
    };
    let response = next.run(request).await;
    lane.metrics
        .request(&lane.id, endpoint, response.status().as_u16());
    response
}

async fn enqueue_dag(State(lane): State<Lane>, body: Body) -> Result<Response, ApiError> {
    // Held until the DAG is stored, so buffered bodies stay bounded.
    let _slot = match timeout(BODY_WAIT, lane.bodies.acquire()).await {
        Ok(Ok(slot)) => slot,
        _ => return Err(ApiError::BUSY),
    };
    let bytes = read_body(body, MAX_BODY_BYTES, lane.body_timeout).await?;
    let worker = lane.clone();
    let answer = lane
        .gates
        .writes
        .run(move || worker.enqueue(&bytes))
        .await?;
    Ok(match answer {
        Ok(ack) => json(StatusCode::OK, &ack),
        Err(refusal) => json(StatusCode::UNPROCESSABLE_ENTITY, &refusal),
    })
}

/// As on the other lanes. The job of the whole DAG is found here, those of its modules
/// are not: a verdict on one of them holds only under the sealed statements it uses.
async fn status(State(lane): State<Lane>, body: Body) -> Result<Response, ApiError> {
    let bytes = read_body(body, SMALL_BODY_BYTES, lane.body_timeout).await?;
    let query: StatusRequest = parse_json(&bytes)?;
    if !is_valid_identifier(&query.request_id) {
        return Err(ApiError::INVALID);
    }
    let reader = lane.clone();
    let view = lane
        .gates
        .reads
        .run(move || {
            let job = reader
                .store
                .job_status(&reader.id, &query.request_id)
                .map_err(store_error)?;
            job.map(|job| job.view)
                .filter(|view| view.request.capability == DAG_CAPABILITY)
                .ok_or(ApiError::NOT_FOUND)
        })
        .await?;
    let bytes = view.encode().map_err(|_| {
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
