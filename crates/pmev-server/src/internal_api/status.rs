//! Status lookup and per-request long polling.

use super::{store_error, Lane, LOG_TARGET, SMALL_BODY_BYTES};
use crate::http_util::{parse_json, raw_json, read_body, stopped, ApiError};
use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::Response;
use pmev_contract::lane::LeanLane;
use pmev_contract::pm_v1::{is_valid_identifier, JobState, StatusRequest};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::Duration;
use tokio::sync::Notify;
use tokio::time::Instant;

/// Bounded below internal `connection_timeout (40s) - body_timeout (12s) = 28s`.
const MAX_STATUS_WAIT_SECS: u64 = 20;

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

pub(super) async fn status(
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
        tracing::error!(target: LOG_TARGET, lane = %lane.id, "stored job violates the status contract");
        ApiError::INTERNAL
    })?;
    let mut response = raw_json(StatusCode::OK, bytes);
    let kid = view.signed.and_then(|signed| signed.kid);
    if let Some(kid) = kid.and_then(|kid| HeaderValue::from_str(&kid).ok()) {
        response.headers_mut().insert("x-pm-signature-kid", kid);
    }
    Ok(response)
}
