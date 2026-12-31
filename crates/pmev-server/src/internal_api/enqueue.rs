//! Lean payload and same-host plan admission and initial job scheduling.

use super::{
    retest, store_error, CapacityReports, Lane, LaneState, LOG_TARGET, RETEST_WAIT,
    SMALL_BODY_BYTES,
};
use crate::http_util::{json, parse_json, read_body, ApiError};
use crate::now_ms;
use crate::plans::{read_plan, PlanError};
use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use pmev_arbiter::guard_v2::{guard, GuardInput, GuardRejection};
use pmev_contract::lane::LeanLane;
use pmev_contract::pm_v1::{
    sanitize_detail, EnqueueAck, EnqueueStatus, FailureClass, LeanPayload, LeanPlan, Request,
    DRAFT_CAPABILITY, MAX_LEAN_PAYLOAD_BYTES,
};
use pmev_contract::tier::{HOME_LEAF_ESTIMATE_MB, HOME_SMALL_LEAF_ESTIMATE_MB};
use pmev_scheduler::escalation::{GLUE_BUDGET_MS, LEAF_BUDGET_MS};
use pmev_store::admission::{Admission, AdmissionAttempt};
use pmev_store::{
    FormalPermit, HostCapacityWorker, JobSchedule, NewJob, PRIORITY_FAST, PRIORITY_GLUE,
    PRIORITY_NORMAL,
};
use sha2::{Digest, Sha256};
use std::time::Duration;
use tokio::time::{timeout, Instant};

const LARGE_BODY_WAIT: Duration = Duration::from_secs(2);
const LARGE_LEAF_BYTES: usize = 256 * 1024;

/// The authenticated Host attests public scope on this route only. Neither
/// a normal enqueue nor the capability alone can upgrade an existing order.
pub(super) async fn admit_lean(
    State(lane): State<Lane>,
    headers: HeaderMap,
    body: Body,
) -> Result<Response, ApiError> {
    let until = Instant::now() + RETEST_WAIT;
    let pool = lane.pool.as_ref().ok_or(ApiError::NOT_FOUND)?;
    if headers.get_all("x-proofmesh-pool-id").iter().count() != 1
        || headers
            .get("x-proofmesh-pool-id")
            .and_then(|v| v.to_str().ok())
            != Some(pool.id.as_str())
        || lane.id != "L1"
        || pool.l1_environment.as_deref() != Some(lane.environment.as_str())
    {
        return Err(ApiError::SCOPE);
    }
    let mut markers = headers.get_all("x-proofmesh-public-l1").iter();
    let public_l1 = match (markers.next(), markers.next()) {
        (None, None) => false,
        (Some(value), None) if value == "1" && pool.review.is_some() => true,
        _ => return Err(ApiError::SCOPE),
    };
    let _slot = match timeout(LARGE_BODY_WAIT, lane.large_bodies.acquire()).await {
        Ok(Ok(slot)) => slot,
        _ => return Err(ApiError::BUSY),
    };
    let bytes = read_body(body, MAX_LEAN_PAYLOAD_BYTES, lane.body_timeout).await?;
    let slot = if public_l1 && Instant::now() < until {
        pool.retest_slot.try_acquire().ok()
    } else {
        None
    };
    let first = Pass::Initial(slot.as_ref().map(|_| until));
    match admit_once(&lane, bytes.clone(), public_l1, first).await? {
        Attempt::Done(response) => return Ok(response),
        Attempt::Retesting(permit, required_mb) => {
            // No write gate, transaction or payload lock crosses the wait.
            if !retest::wait(&lane, &permit, required_mb, until).await {
                return Err(ApiError::BUSY);
            }
        }
    }
    match admit_once(&lane, bytes, public_l1, Pass::AfterRetest).await? {
        Attempt::Done(response) => Ok(response),
        Attempt::Retesting(..) => Err(ApiError::INTERNAL),
    }
}

enum Pass {
    Initial(Option<Instant>),
    AfterRetest,
}

enum Attempt {
    Done(Response),
    Retesting(FormalPermit, u32),
}

async fn admit_once(
    lane: &Lane,
    bytes: Bytes,
    public_l1: bool,
    pass: Pass,
) -> Result<Attempt, ApiError> {
    let worker = lane.clone();
    lane.gates
        .writes
        .run(move || {
            let payload: LeanPayload = parse_json(&bytes)?;
            payload.validate().map_err(|_| ApiError::INVALID)?;
            if !worker.serves(&payload.request, true) || payload.source.len() >= LARGE_LEAF_BYTES {
                return Err(ApiError::SCOPE);
            }
            let pool = worker.pool.as_ref().ok_or(ApiError::NOT_FOUND)?;
            let request_id = payload.request.request_id.clone();
            let submitter = payload.submitter_member_id.clone();
            let schedule = schedule(&payload, worker.large_leaf_timeout_secs, None);
            let required_mb = schedule.est_peak_ram_mb;
            let job = NewJob {
                lane_id: worker.id.clone(),
                request_envelope: Some(envelope(&payload.request)?),
                payload,
                schedule,
            };
            // Review dispatch may hold its kernel registry while accessing the
            // store. Check that registry outside the writer on each attempt.
            let reports = worker.metrics.capacity_reports();
            let ready = !public_l1 || pool.review_ready();
            let reviewer = pool.reviewer_worker.clone();
            let review = pool.review.clone();
            // Replays bypass both callbacks, even during a reviewer outage.
            let available = move |reports: &CapacityReports, now| {
                !public_l1
                    || (ready
                        && review.as_ref().is_some_and(|r| r.decisions_healthy())
                        && !reports.audit_unavailable()
                        && reviewer.as_deref().is_some_and(|id| {
                            reports
                                .reviewer_until(id, now, required_mb, submitter.as_deref())
                                .is_some()
                        }))
            };
            // Closing the lane stops new waits, but a first lookup must still
            // replay an earlier decision or report a conflicting binding.
            let stopping = worker.shutdown.has_changed().is_err() || *worker.shutdown.borrow();
            let until = match pass {
                Pass::Initial(until) if !stopping && ready => until,
                Pass::AfterRetest if stopping => return Err(ApiError::BUSY),
                _ => None,
            };
            let retesting = until.map(|until| {
                let reports = reports.clone();
                let available = available.clone();
                move |worker: &HostCapacityWorker, now| {
                    Instant::now() < until
                        && available(&reports, now)
                        && retest::candidate(&reports, worker, now, required_mb)
                }
            });
            let offer = move |worker: &HostCapacityWorker, now| {
                if !available(&reports, now) {
                    return None;
                }
                super::stats::admission_offer(&reports, worker, now, required_mb, public_l1)
            };
            // Once handed to the store, always await the actual decision.
            let attempt = worker
                .store
                .admit_lean_or_wait(job, pool.id.clone(), public_l1, now_ms, offer, retesting)
                .map_err(store_error)?;
            let decision = match attempt {
                AdmissionAttempt::Retesting(permit) => {
                    return Ok(Attempt::Retesting(permit, required_mb))
                }
                AdmissionAttempt::Decided(decision) => decision,
            };
            match decision {
                Admission::Accepted(ack) => {
                    if ack.status == EnqueueStatus::Enqueued {
                        worker.wake.notify_waiters();
                    }
                    Ok(Attempt::Done(json(StatusCode::OK, &ack)))
                }
                Admission::Refused => Ok(Attempt::Done(json(
                    StatusCode::SERVICE_UNAVAILABLE,
                    &serde_json::json!({
                        "error":"queue_capacity_exceeded","pool_id":pool.id,"request_id":request_id,
                        "body_sha256":hex::encode(Sha256::digest(&bytes)),"sealed":true,
                    }),
                ))),
            }
        })
        .await
}

pub(super) async fn enqueue_lean(
    State(lane): State<Lane>,
    body: Body,
) -> Result<Response, ApiError> {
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
            if request.request_id.starts_with("pmformal-") {
                return Err(ApiError::SCOPE);
            }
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

pub(super) async fn enqueue_plan(
    State(lane): State<Lane>,
    body: Body,
) -> Result<Response, ApiError> {
    let bytes = read_body(body, SMALL_BODY_BYTES, lane.body_timeout).await?;
    let worker = lane.clone();
    let ack = lane
        .gates
        .writes
        .run(move || {
            let request: Request = parse_json(&bytes)?;
            request.validate().map_err(|_| ApiError::INVALID)?;
            if request.request_id.starts_with("pmformal-") {
                return Err(ApiError::SCOPE);
            }
            if !worker.serves(&request, false) {
                return Err(ApiError::SCOPE);
            }
            worker.enqueue_from_plan(request)
        })
        .await?;
    Ok(json(StatusCode::OK, &ack))
}

impl LaneState {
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
                tracing::warn!(target: LOG_TARGET, lane = %self.id, reason, "refused a plan file");
                return Err(ApiError::PLAN_REJECTED);
            }
            Err(PlanError::Io) => {
                tracing::error!(target: LOG_TARGET, lane = %self.id, "cannot read a plan file");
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
