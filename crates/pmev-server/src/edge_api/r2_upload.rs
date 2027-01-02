//! Optional object transport for direct-size KProofs. The commit still uses
//! check_submission, the attachment decoder, the vault and the review queue.
//! The browser/worker never chooses a bucket key or supplies a URL to fetch.
mod expiry;

pub(super) use expiry::ExpiryFence;

use super::{
    blocking, may_upload, message, submit_response, upload, Body, Checked, ConnectInfo, Duration,
    EdgeConfig, EdgeError, EdgeSetupError, Handles, HeaderMap, PartSpec, Path, Response, Shared,
    SocketAddr, State, StatusCode, StoredPart, UploadSlot, SLOT_WAIT,
};
use crate::{now_ms, r2::R2Signer};
use pmev_contract::edge_v2::{
    EdgeMessage, EdgeResult, KproofUploadCompleteRequest, KproofUploadTicketRequest,
    KproofUploadTicketResponse, EDGE_PROTOCOL_VERSION,
};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use subtle::ConstantTimeEq;
use tokio::time::timeout;

pub(super) struct Uploads {
    signer: R2Signer,
    // Never use a Host, receipt or S3 key for the application's ticket MAC.
    tickets: Handles,
    client: reqwest::Client,
    pub(super) expiry: Arc<ExpiryFence>,
}

impl Uploads {
    pub(super) fn new(
        config: &EdgeConfig,
        state_dir: &Path,
    ) -> Result<Option<Self>, EdgeSetupError> {
        let Some(r2) = config.r2.as_ref().filter(|c| c.uploads) else {
            return Ok(None);
        };
        let client = reqwest::Client::builder()
            .no_proxy()
            .https_only(!r2.signer.is_loopback())
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(10))
            .read_timeout(config.upload_timeouts.idle)
            .timeout(config.upload_timeouts.total)
            .build()
            .map_err(|_| EdgeSetupError::ObjectClient)?;
        let tickets = Handles::open(&state_dir.join("edge").join("r2-ticket.key"))
            .map_err(EdgeSetupError::Io)?;
        Ok(Some(Self {
            signer: r2.signer.clone(),
            tickets,
            client,
            expiry: Arc::new(ExpiryFence::default()),
        }))
    }

    /// Stable across all attempts for this lease. A client asking for a new
    /// ticket may overwrite its temporary object, never another lease's input
    /// or a published pack. Completion verifies the bytes, even after a retry.
    fn object(&self, ticket: &KproofUploadTicketRequest) -> String {
        let identity = format!(
            "{}\n{}\n{}",
            ticket.worker_id, ticket.lease.request_id, ticket.lease.lease_id
        );
        let tag = self
            .tickets
            .upload_tag(b"pmev-r2-stage-v1\n", 0, identity.as_bytes());
        crate::r2::staging_object(&tag)
    }

    /// 64-bit expiry and 192-bit authentication tag. The complete canonical
    /// request binds the worker, opaque job, lease, encoding, sizes and hashes.
    /// The key survives restart, so a lost response can be replayed safely.
    fn ticket_id(
        &self,
        request: &KproofUploadTicketRequest,
        expiry: u64,
    ) -> Result<String, EdgeError> {
        let tag = self
            .tickets
            .upload_tag(b"pmev-r2-upload-v1\n", expiry, &request.encode()?);
        Ok(format!("{expiry:016x}{}", &tag[..48]))
    }

    fn check_id(&self, request: &KproofUploadTicketRequest, id: &str) -> Result<u64, EdgeError> {
        let expiry = u64::from_str_radix(id.get(..16).ok_or(EdgeError::INVALID)?, 16)
            .map_err(|_| EdgeError::INVALID)?;
        let expected = self.ticket_id(request, expiry)?;
        if !bool::from(expected.as_bytes().ct_eq(id.as_bytes())) {
            return Err(EdgeError::INVALID);
        }
        Ok(expiry)
    }

    /// Fetch from the configured private origin, streaming into exactly the
    /// same bounded decoder used for multipart. Never log a transport error:
    /// its Display/Debug representations may include the presigned query.
    async fn fetch(
        &self,
        request: &KproofUploadTicketRequest,
        staging: &Path,
    ) -> Result<StoredPart, EdgeError> {
        let get = self
            .signer
            .cert_get(&self.object(request))
            .map_err(|_| EdgeError::INTERNAL)?;
        let mut response = self
            .client
            .get(get.expose())
            .header(reqwest::header::ACCEPT_ENCODING, "identity")
            .send()
            .await
            .map_err(|_| EdgeError::busy(5))?;
        match response.status() {
            StatusCode::OK => {}
            StatusCode::NOT_FOUND => return Err(EdgeError::INCOMPLETE),
            StatusCode::PARTIAL_CONTENT => return Err(EdgeError::INVALID),
            _ => return Err(EdgeError::busy(5)),
        }
        let expected = request.kproof.encoded_size_bytes;
        if response.content_length() != Some(expected)
            || response
                .headers()
                .contains_key(reqwest::header::CONTENT_RANGE)
            || response
                .headers()
                .contains_key(reqwest::header::CONTENT_ENCODING)
        {
            return Err(EdgeError::INVALID);
        }
        let (chunks, writer) = upload::part_writer(PartSpec::kproof(&request.kproof), staging);
        let mut digest = Sha256::new();
        let mut remaining = expected;
        let fed = async {
            while let Some(bytes) = response.chunk().await.map_err(|_| EdgeError::busy(5))? {
                remaining = remaining
                    .checked_sub(bytes.len() as u64)
                    .ok_or(EdgeError::INVALID)?;
                digest.update(&bytes);
                if chunks.send(bytes).await.is_err() {
                    // The writer returns the underlying decoder/storage error.
                    break;
                }
            }
            Ok::<(), EdgeError>(())
        }
        .await;
        drop(chunks);
        let part = writer.await.map_err(|_| EdgeError::busy(5))?;
        fed?;
        let part = part?;
        if remaining != 0 || hex::encode(digest.finalize()) != request.encoded_sha256 {
            return Err(EdgeError::INVALID);
        }
        Ok(part)
    }
}

pub(super) async fn ticket(
    State(edge): State<Shared>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Body,
) -> Result<Response, EdgeError> {
    let caller = edge.admit(peer, &headers, Duration::ZERO).await?;
    if !caller.identity.trusted {
        return Err(EdgeError::UNAUTHORIZED);
    }
    let transport = edge.r2_uploads.as_ref().ok_or(EdgeError::INVALID)?;
    let request = edge
        .receive::<KproofUploadTicketRequest>(&caller, body, |r| &r.worker_id)
        .await?;
    let shared = edge.clone();
    let request = blocking(&edge.reads, move || {
        let lease = shared.resolve(&request.lease)?;
        if shared.store.formal_lease(&lease.lease_id)?.is_some() {
            return Err(EdgeError::UNAUTHORIZED);
        }
        let payload = shared
            .store
            .leased_payload(&lease, &request.worker_id, now_ms())?;
        let report = EdgeResult::KproofUploaded(request.kproof.clone());
        if !report.fits_capability(&payload.request.capability) {
            return Err(EdgeError::INVALID);
        }
        shared.check_size(&report)?;
        if !may_upload(&shared.store, &lease.lease_id)? {
            return Err(pmev_store::StoreError::NotStarted.into());
        }
        if shared.chunks.stalled(&lease.lease_id) {
            return Err(EdgeError::STALE);
        }
        Ok(request)
    })
    .await?;
    let (url, expires_at_ms) = transport
        .signer
        .cert_put_with_expiry(
            &transport.object(&request),
            request.kproof.encoded_size_bytes,
            &request.encoded_sha256,
        )
        .map_err(|_| EdgeError::INTERNAL)?;
    transport
        .expiry
        .check_issue(&request.lease.lease_id, expires_at_ms, now_ms)?;
    let upload_id = transport.ticket_id(&request, expires_at_ms)?;
    let reply = message(&KproofUploadTicketResponse {
        protocol_version: EDGE_PROTOCOL_VERSION,
        upload_id,
        put_url: url.into_string(),
        expires_at_ms,
    })?;
    edge.metrics.r2_upload_tickets.add(1);
    Ok(reply)
}

pub(super) async fn complete(
    State(edge): State<Shared>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Body,
) -> Result<Response, EdgeError> {
    let caller = edge.admit(peer, &headers, Duration::ZERO).await?;
    if !caller.identity.trusted {
        return Err(EdgeError::UNAUTHORIZED);
    }
    let transport = edge.r2_uploads.as_ref().ok_or(EdgeError::INVALID)?;
    let completion = edge
        .receive::<KproofUploadCompleteRequest>(&caller, body, |r| &r.submit.worker_id)
        .await?;
    let EdgeResult::KproofUploaded(report) = &completion.submit.result else {
        return Err(EdgeError::INVALID);
    };
    let ticket = KproofUploadTicketRequest {
        protocol_version: EDGE_PROTOCOL_VERSION,
        worker_id: completion.submit.worker_id.clone(),
        lease: completion.submit.lease.clone(),
        kproof: report.clone(),
        encoded_sha256: completion.encoded_sha256,
    };
    let deadline = transport.check_id(&ticket, &completion.upload_id)?;
    let meta = completion.submit.encode()?;
    let verified_ticket = || Some((transport.expiry.clone(), deadline));
    let (_, checked) = edge
        .check_submission(&caller, &meta, verified_ticket())
        .await?;
    let submission = match checked {
        // A lost acknowledgement may be replayed after the transfer URL has
        // expired. Never fetch or publish an object again on this path.
        Checked::Known(reply) => return submit_response(reply),
        Checked::New(submission) => submission,
    };
    let store = edge.store.clone();
    let lease_id = submission.lease.lease_id.clone();
    if blocking(&edge.reads, move || {
        Ok(store.formal_lease(&lease_id)?.is_some())
    })
    .await?
    {
        return Err(EdgeError::UNAUTHORIZED);
    }
    let _slot = UploadSlot::take(&edge, &caller.identity).ok_or_else(|| EdgeError::busy(5))?;
    let lease_id = &submission.lease.lease_id;
    let _permit = match edge.uploads.try_acquire() {
        Ok(permit) => permit,
        Err(_) => {
            let permit = timeout(SLOT_WAIT, edge.uploads.acquire()).await;
            transport
                .expiry
                .check_completion(lease_id, deadline, now_ms)?;
            let permit = permit
                .map_err(|_| EdgeError::busy(5))?
                .map_err(|_| EdgeError::busy(5))?;
            // A request that waited may outlive the lease and its sweep entry.
            // Never fetch on a closed lease or on a concurrent replay.
            if let (_, Checked::Known(reply)) = edge
                .check_submission(&caller, &meta, verified_ticket())
                .await?
            {
                return submit_response(reply);
            }
            permit
        }
    };
    transport
        .expiry
        .check_completion(lease_id, deadline, now_ms)?;
    let part = transport.fetch(&ticket, &edge.staging).await?;
    let vault_hold = edge.keep_certificate(part, report).await?;
    // Store rechecks lease ownership and expiry atomically after the network
    // round trip. Only that successful commit may wake central review.
    let reply = edge
        .commit_submission(*submission, Some(vault_hold), &headers)
        .await?;
    if !reply.replayed {
        edge.metrics.r2_uploads_staged.add(1);
        edge.metrics.r2_upload_bytes.add(report.encoded_size_bytes);
    }
    submit_response(reply)
}
