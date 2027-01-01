//! Resolve public lease handles and manage lease lifetimes.

use super::protocol::no_content;
use super::{blocking, message, Edge, EdgeError, Shared, EDGE_ATTEMPT, EDGE_EPOCH};
use crate::now_ms;
use axum::body::Body;
use axum::extract::{ConnectInfo, State};
use axum::http::HeaderMap;
use axum::response::Response;
use pmev_contract::edge_v2::{
    DeclineReason, DeclineRequest, EdgeMessage, ExecutionPhase, KproofChunkRequest, KproofReport,
    LeaseRef, RenewRequest, RenewResponse, StartRequest, StartResponse, EDGE_PROTOCOL_VERSION,
    HEADER_QUEUED_KPROOF, MAX_QUEUED_KPROOF_BYTES, RENEW_INTERVAL_SECS,
};
use pmev_store::{LeaseLookup, Store, StoreError};
use std::net::SocketAddr;
use std::time::Duration;

const RUN_TTL_MS: u64 = 120_000;

pub(super) async fn start(
    State(edge): State<Shared>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Body,
) -> Result<Response, EdgeError> {
    let caller = edge.admit(peer, &headers, Duration::ZERO).await?;
    super::timing::mark("admitted");
    let request: StartRequest = edge
        .receive(&caller, body, |m: &StartRequest| &m.worker_id)
        .await?;
    super::timing::mark("decoded");
    edge.authorize_lease(&caller, &request.lease).await?;
    let shared = edge.clone();
    let (expires_at_ms, lease_id) = blocking(&edge.writes, move || {
        let lease = shared.resolve(&request.lease)?;
        let expires = shared
            .store
            .start(&lease, &request.worker_id, RUN_TTL_MS, now_ms())?;
        shared.extensions.renew(&lease.lease_id, expires);
        Ok((expires, lease.lease_id))
    })
    .await?;
    super::timing::mark("processed");
    super::timing::bind(&lease_id);
    message(&StartResponse {
        protocol_version: EDGE_PROTOCOL_VERSION,
        expires_at_ms,
    })
}

/// A notice is metadata only. Reuse chunk validation, including the size,
/// digest, encoding, protocol bounds and the >16 MiB cutover.
fn queued_report(
    headers: &HeaderMap,
    request: &RenewRequest,
    trusted: bool,
) -> Result<Option<KproofReport>, EdgeError> {
    let values = headers.get_all(HEADER_QUEUED_KPROOF);
    let mut values = values.iter();
    let Some(raw) = values.next() else {
        return Ok(None);
    };
    if !trusted {
        // Optional credit is available to trusted uploaders only. Retain the
        // usual renewal policy for every other worker.
        return Ok(None);
    }
    if request.phase != ExecutionPhase::ExportingKproof
        || values.next().is_some()
        || raw.as_bytes().len() > MAX_QUEUED_KPROOF_BYTES
    {
        return Err(EdgeError::INVALID);
    }
    let notice = KproofChunkRequest {
        protocol_version: request.protocol_version,
        worker_id: request.worker_id.clone(),
        lease: request.lease.clone(),
        kproof: serde_json::from_slice(raw.as_bytes()).map_err(|_| EdgeError::INVALID)?,
        chunk: None,
    };
    notice.validate().map_err(|_| EdgeError::INVALID)?;
    Ok(Some(notice.kproof))
}

pub(super) async fn renew(
    State(edge): State<Shared>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Body,
) -> Result<Response, EdgeError> {
    let caller = edge.admit(peer, &headers, Duration::ZERO).await?;
    let request: RenewRequest = edge
        .receive(&caller, body, |m: &RenewRequest| &m.worker_id)
        .await?;
    edge.authorize_lease(&caller, &request.lease).await?;
    let shared = edge.clone();
    let queued = queued_report(&headers, &request, caller.identity.trusted)?
        .map(|report| (report, caller.identity.member_id.to_ascii_lowercase()));
    let (expires_at_ms, cancel) = blocking(&edge.writes, move || {
        let lease = shared.resolve(&request.lease)?;
        // Never start the stall clock early: a healthy run may still have
        // more time than a full upload stall window. Try the one size credit
        // only when the ordinary renewal would otherwise ask the node to stop.
        let ordinary = shared.extend(&lease, &request.worker_id)?;
        let (true, Some((report, member))) = (ordinary.1, queued) else {
            return Ok(ordinary);
        };
        if shared.reserve_queued_upload(&lease, &request.worker_id, member, &report)? {
            return shared.extend(&lease, &request.worker_id);
        }
        Ok(ordinary)
    })
    .await?;
    message(&RenewResponse {
        protocol_version: EDGE_PROTOCOL_VERSION,
        expires_at_ms,
        cancel,
    })
}

pub(super) async fn decline(
    State(edge): State<Shared>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Body,
) -> Result<Response, EdgeError> {
    let caller = edge.admit(peer, &headers, edge.config.auth_ttl).await?;
    let request: DeclineRequest = edge
        .receive(&caller, body, |m: &DeclineRequest| &m.worker_id)
        .await?;
    let retry_after_ms = match request.reason {
        DeclineReason::ShuttingDown => Some(0),
        DeclineReason::HostBusy => Some(60_000),
        DeclineReason::InsufficientMemory | DeclineReason::InsufficientDisk => Some(300_000),
        DeclineReason::DependencyUnavailable => Some(600_000),
        DeclineReason::UnsupportedEnvironment => None,
    };
    let shared = edge.clone();
    blocking(&edge.writes, move || {
        let lease = shared.resolve(&request.lease)?;
        Ok(shared
            .store
            .decline(&lease, &request.worker_id, retry_after_ms, now_ms())?)
    })
    .await?;
    edge.wake.notify_waiters();
    Ok(no_content())
}

/// Keep progress until the store ends the upload. A wall-clock jump can be temporary.
pub(super) fn upload_pending(store: &Store, lease_id: &str) -> Result<bool, StoreError> {
    Ok(store.pending_upload_expiry(lease_id)?.is_some())
}

/// Only a started lease that still runs may bring a certificate.
pub(super) fn may_upload(store: &Store, lease_id: &str) -> Result<bool, StoreError> {
    Ok(store
        .pending_upload_expiry(lease_id)?
        .is_some_and(|expires| expires > now_ms()))
}

impl Edge {
    /// Replace the handle a node knows by the request id it stands for. An unknown
    /// lease and a wrong handle get the same answer.
    pub(super) fn resolve(&self, lease: &LeaseRef) -> Result<LeaseRef, EdgeError> {
        if (lease.epoch, lease.attempt) != (EDGE_EPOCH, EDGE_ATTEMPT) {
            return Err(EdgeError::STALE);
        }
        let found = self
            .store
            .find_lease(&lease.lease_id)?
            .ok_or(EdgeError::STALE)?;
        let LeaseLookup {
            lane_id,
            lease: held,
            ..
        } = found;
        if !self
            .handles
            .matches(&lease.request_id, &lane_id, &held.request_id, held.epoch)
        {
            return Err(EdgeError::STALE);
        }
        Ok(held.lease_ref())
    }

    /// Renew a started or unstarted lease and tell whether it is about to end anyway.
    /// During an upload in chunks only new chunks keep it, see decision D36.
    pub(super) fn extend(
        &self,
        lease: &LeaseRef,
        worker_id: &str,
    ) -> Result<(u64, bool), EdgeError> {
        let left = self.chunks.remaining_ms(&lease.lease_id);
        let ttl = left.map_or(RUN_TTL_MS, |left| left.min(RUN_TTL_MS));
        if ttl == 0 {
            return Err(EdgeError::STALE);
        }
        // Waiting for the chunk lock may have crossed the absolute lease deadline.
        let now = now_ms();
        let expires = self.store.renew(lease, worker_id, ttl, now)?;
        self.extensions.renew(&lease.lease_id, expires);
        // The store caps the total time. Close to the cap, another renewal is no use.
        let cancel = expires < now + ttl.min(u64::from(RENEW_INTERVAL_SECS) * 1000);
        Ok((expires, cancel))
    }
}
