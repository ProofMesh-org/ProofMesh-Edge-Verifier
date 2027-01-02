//! Chunk uploads, upload slots and certificate storage.

use super::chunks::Sender;
use super::leases::upload_pending;
use super::upload::{PartSpec, StoredPart, Upload};
use super::vault::VaultHold;
use super::{
    blocking, may_upload, message, Caller, Edge, EdgeError, Identity, Shared, LOG_TARGET, SLOT_WAIT,
};
use crate::now_ms;
use axum::body::Body;
use axum::extract::{ConnectInfo, State};
use axum::http::HeaderMap;
use axum::response::Response;
use pmev_contract::edge_v2::{
    EdgeMessage, EdgeResult, KproofChunkRequest, KproofChunkResponse, KproofReport, LeaseRef,
    SubmitResultRequest, EDGE_PROTOCOL_VERSION, PART_CHUNK,
};
use pmev_contract::kproof_meta::{inspect_kproof_header, KPROOF_HEADER_BYTES};
use pmev_store::StoreError;
use std::net::SocketAddr;
use std::sync::{Arc, PoisonError};
use std::time::Instant;
use tokio::time::timeout;

/// The body and its server-derived authorization must travel together.
pub(super) struct SubmissionUpload {
    pub(super) body: Upload,
    pub(super) restricted: bool,
}

/// A member with many nodes must not take all of them.
const MAX_MEMBER_UPLOADS: usize = 4;
/// Slowest uplink that is given the time for a certificate, see decision D36.
const UPLOAD_BYTES_PER_SEC: u64 = 128 * 1024;

/// One upload per node at a time, and a few per member.
pub(super) struct UploadSlot<'a> {
    edge: &'a Edge,
    worker_id: &'a str,
}

impl<'a> UploadSlot<'a> {
    pub(super) fn take(edge: &'a Edge, identity: &'a Identity) -> Option<Self> {
        let worker_id = &identity.worker_id;
        let member = identity.member_id.to_ascii_lowercase();
        let mut uploading = edge
            .uploading
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let others = uploading.values().filter(|of| **of == member).count();
        if uploading.contains_key(worker_id) || others >= MAX_MEMBER_UPLOADS {
            return None;
        }
        uploading.insert(worker_id.clone(), member);
        Some(Self { edge, worker_id })
    }
}

impl Drop for UploadSlot<'_> {
    fn drop(&mut self) {
        self.edge
            .uploading
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(self.worker_id);
    }
}

/// Take one chunk of a large certificate, or tell which are missing.
pub(super) async fn kproof_chunk(
    State(edge): State<Shared>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Body,
) -> Result<Response, EdgeError> {
    // The identity is confirmed afresh when the result is submitted.
    let caller = edge.admit(peer, &headers, edge.config.auth_ttl).await?;
    let (meta, upload) = Upload::open(&headers, body, edge.config.upload_timeouts).await?;
    let (request, lease, mut missing) = match edge.check_chunk(&caller, &meta).await {
        Ok(checked) => checked,
        Err(error) => {
            upload.discard().await;
            return Err(error);
        }
    };
    match request.chunk {
        None => {
            upload.receive(Vec::new(), &edge.staging).await?;
        }
        Some(chunk) => {
            let Some(size) = request.kproof.chunk_len(chunk.index) else {
                upload.discard().await;
                return Err(EdgeError::INVALID);
            };
            let spec = PartSpec::chunk(&chunk.sha256, size);
            let part = edge
                .receive_part(&caller, &request.lease, upload, spec)
                .await?;
            if !caller.identity.trusted {
                edge.confirm_upload(&caller, &request.lease).await?;
            }
            let shared = edge.clone();
            missing = blocking(&edge.writes, move || {
                // The lease may have ended while the body was in flight.
                if !may_upload(&shared.store, &lease.lease_id)? {
                    return Err(EdgeError::STALE);
                }
                let missing = shared.chunks.put(
                    &lease.lease_id,
                    &request.kproof,
                    chunk.index,
                    part,
                    Instant::now,
                )?;
                shared.extend(&lease, &request.worker_id)?;
                Ok(missing)
            })
            .await?;
        }
    }
    message(&KproofChunkResponse {
        protocol_version: EDGE_PROTOCOL_VERSION,
        missing,
    })
}

impl Edge {
    /// Receiving an attachment can take minutes. Recheck the current
    /// identity and permit while bytes are still disposable staging files,
    /// before publishing chunk progress, evidence or a probe answer.
    async fn confirm_upload(&self, caller: &Caller, lease: &LeaseRef) -> Result<(), EdgeError> {
        let current = self
            .auth
            .verify_within(&caller.token, std::time::Duration::ZERO)
            .await?;
        if current != caller.identity || !self.authorize_lease(caller, lease).await? {
            return Err(EdgeError::UNAUTHORIZED);
        }
        Ok(())
    }

    /// Check the sender of a chunk and make room for the upload.
    async fn check_chunk(
        self: &Arc<Self>,
        caller: &Caller,
        meta: &[u8],
    ) -> Result<(KproofChunkRequest, LeaseRef, Vec<u32>), EdgeError> {
        let request = KproofChunkRequest::decode(meta)?;
        if request.worker_id != caller.identity.worker_id
            || !self.authorize_lease(caller, &request.lease).await?
        {
            return Err(EdgeError::UNAUTHORIZED);
        }
        let member = caller.identity.member_id.to_ascii_lowercase();
        let edge = self.clone();
        blocking(&self.writes, move || {
            let lease = edge.resolve(&request.lease)?;
            edge.check_chunk_lease(&lease, &request.worker_id, &request.kproof)?;
            let worker_id = &request.worker_id;
            let sender = Sender {
                worker_id: worker_id.clone(),
                member_id: member,
            };
            let missing = edge.chunks.begin(
                &lease.lease_id,
                sender,
                &request.kproof,
                Instant::now,
                |id| upload_pending(&edge.store, id).unwrap_or(true),
            )?;
            edge.credit_upload(&lease, worker_id, &request.kproof)?;
            edge.extend(&lease, worker_id)?;
            Ok((request, lease, missing))
        })
        .await
    }

    /// Receive what the result announces and keep it. The files are in place before the
    /// result is recorded, so a waiting job always has its certificate.
    pub(super) async fn receive_attachments(
        self: &Arc<Self>,
        caller: &Caller,
        request: &SubmitResultRequest,
        upload: SubmissionUpload,
    ) -> Result<Option<VaultHold>, EdgeError> {
        let SubmissionUpload {
            body: upload,
            restricted,
        } = upload;
        let EdgeResult::KproofUploaded(report) = &request.result else {
            upload.receive(Vec::new(), &self.staging).await?;
            if restricted {
                self.confirm_upload(caller, &request.lease).await?;
            }
            return Ok(None);
        };
        let part = if report.is_chunked() {
            upload.receive(Vec::new(), &self.staging).await?;
            let edge = self.clone();
            let (lease_id, report) = (request.lease.lease_id.clone(), report.clone());
            blocking(&self.joins, move || {
                edge.chunks.assemble(&lease_id, &report, &edge.staging)
            })
            .await?
        } else {
            self.receive_part(caller, &request.lease, upload, PartSpec::kproof(report))
                .await?
        };
        if restricted {
            self.confirm_upload(caller, &request.lease).await?;
        }
        self.keep_certificate(part, report).await.map(Some)
    }

    pub(super) async fn keep_certificate(
        &self,
        part: StoredPart,
        report: &pmev_contract::edge_v2::KproofReport,
    ) -> Result<VaultHold, EdgeError> {
        let limit = self.config.max_kproof_bytes;
        let (vault, report) = (self.vault.clone(), report.clone());
        blocking(&self.writes, move || {
            let head = &part.head[..part.head.len().min(KPROOF_HEADER_BYTES)];
            inspect_kproof_header(head, report.kproof_size_bytes, limit)
                .map_err(|_| EdgeError::INVALID)?;
            vault
                .keep_guarded(part, &report.kproof_sha256)
                .map_err(|error| {
                    tracing::error!(target: LOG_TARGET, kind = ?error.kind(), "cannot keep an attachment");
                    EdgeError::busy(30)
                })
        })
        .await
    }

    /// Receive one large part. A node sends one at a time.
    async fn receive_part(
        &self,
        caller: &Caller,
        lease: &LeaseRef,
        upload: Upload,
        spec: PartSpec,
    ) -> Result<StoredPart, EdgeError> {
        let slot = UploadSlot::take(self, &caller.identity);
        let permit = match &slot {
            Some(_) => timeout(SLOT_WAIT, self.uploads.acquire()).await.ok(),
            None => None,
        };
        if !matches!(permit, Some(Ok(_))) {
            upload.discard().await;
            // Only a center slot timeout excuses a chunk. The sender cannot
            // retry before the drain. Never restart an already stalled upload.
            if slot.is_some() && permit.is_none() && spec.name == PART_CHUNK {
                self.chunks.excuse(&lease.lease_id, Instant::now);
            }
            return Err(EdgeError::busy(5));
        }
        let mut parts = upload.receive(vec![spec], &self.staging).await?;
        parts.pop().ok_or(EdgeError::INVALID)
    }
}

impl Edge {
    // Both data uploads and reservations must belong to a live started job
    // that can actually deliver the announced certificate.
    fn check_chunk_lease(
        &self,
        lease: &LeaseRef,
        worker_id: &str,
        report: &KproofReport,
    ) -> Result<(), EdgeError> {
        let payload = self.store.leased_payload(lease, worker_id, now_ms())?;
        let result = EdgeResult::KproofUploaded(report.clone());
        if !result.fits_capability(&payload.request.capability) {
            return Err(EdgeError::INVALID);
        }
        self.check_size(&result)?;
        if !may_upload(&self.store, &lease.lease_id)? {
            // It may also have ended since the check above.
            self.store.leased_payload(lease, worker_id, now_ms())?;
            return Err(StoreError::NotStarted.into());
        }
        Ok(())
    }

    fn credit_upload(
        &self,
        lease: &LeaseRef,
        worker_id: &str,
        report: &KproofReport,
    ) -> Result<(), EdgeError> {
        // The store counts the first size only, including after a restart.
        let more_ms = report
            .encoded_size_bytes
            .saturating_mul(1000)
            .div_ceil(UPLOAD_BYTES_PER_SEC);
        self.store
            .extend_for_upload(lease, worker_id, more_ms, now_ms())?;
        Ok(())
    }

    pub(super) fn reserve_queued_upload(
        &self,
        lease: &LeaseRef,
        worker_id: &str,
        member: String,
        report: &KproofReport,
    ) -> Result<bool, EdgeError> {
        self.check_chunk_lease(lease, worker_id, report)?;
        let sender = Sender {
            worker_id: worker_id.to_owned(),
            member_id: member,
        };
        if self
            .chunks
            .reserve_next(&lease.lease_id, sender, report, Instant::now, |id| {
                may_upload(&self.store, id).map_err(EdgeError::from)
            })?
        {
            self.credit_upload(lease, worker_id, report)?;
            return Ok(true);
        }
        Ok(false)
    }
}
