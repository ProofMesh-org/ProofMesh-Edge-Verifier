use super::codec::KPROOF_TOO_LARGE;
use super::validation::{is_hex, is_valid_artifact_url};
use super::*;
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlobEncoding {
    Identity,
    Zstd,
    /// Blocked streaming columnar `KPZ2\x02` wrapped inside one `zstd -1` stream.
    KproofZ2,
}

/// Announces the multipart part [`PART_KPROOF`], or an upload in chunks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KproofReport {
    /// Digest and size of the uncompressed certificate. The receiver must stop
    /// decompressing at `kproof_size_bytes`.
    pub kproof_sha256: String,
    pub kproof_size_bytes: u64,
    pub encoding: BlobEncoding,
    pub encoded_size_bytes: u64,
}

impl KproofReport {
    /// Whether the certificate goes through `kproof-chunk` instead of being a part
    /// of `submit-result`.
    pub fn is_chunked(&self) -> bool {
        self.encoded_size_bytes > MAX_DIRECT_KPROOF_BYTES
    }

    /// Number of chunks of the encoded certificate, at most [`MAX_KPROOF_CHUNKS`]
    /// for a valid report.
    pub fn chunk_count(&self) -> u32 {
        u32::try_from(self.encoded_size_bytes.div_ceil(KPROOF_CHUNK_BYTES)).unwrap_or(u32::MAX)
    }

    /// Length of one chunk, `None` past the end. It starts at
    /// `index * KPROOF_CHUNK_BYTES`.
    pub fn chunk_len(&self, index: u32) -> Option<u64> {
        let start = u64::from(index) * KPROOF_CHUNK_BYTES;
        let rest = self.encoded_size_bytes.checked_sub(start)?;
        (rest > 0).then(|| rest.min(KPROOF_CHUNK_BYTES))
    }

    pub(super) fn validate(&self) -> Result<(), ProtocolError> {
        check(is_hex(&self.kproof_sha256, 64), "invalid kproof_sha256")?;
        check(
            self.kproof_size_bytes >= 1 && self.encoded_size_bytes >= 1,
            "empty kproof",
        )?;
        check(
            self.encoding != BlobEncoding::Identity
                || self.encoded_size_bytes == self.kproof_size_bytes,
            "identity encoding changes no size",
        )?;
        // Last, so that nothing else is wrong when this is reported.
        check(
            self.kproof_size_bytes <= MAX_KPROOF_BYTES
                && self.encoded_size_bytes <= MAX_KPROOF_BYTES,
            KPROOF_TOO_LARGE,
        )
    }
}

/// The digest of the wire representation is independent of the digest of
/// the decoded KProof. The server derives the object key, never the worker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KproofUploadTicketRequest {
    pub protocol_version: u16,
    pub worker_id: String,
    pub lease: LeaseRef,
    pub kproof: KproofReport,
    pub encoded_sha256: String,
}

fn validate_direct_upload(report: &KproofReport, digest: &str) -> Result<(), ProtocolError> {
    report.validate()?;
    check(!report.is_chunked(), "large certificate requires chunking")?;
    check(
        is_hex(digest, 64)
            && (report.encoding != BlobEncoding::Identity || report.kproof_sha256 == digest),
        "invalid encoded_sha256",
    )
}

edge_message!(KproofUploadTicketRequest, 16 * 1024, |m| {
    check(is_valid_edge_worker_id(&m.worker_id), "invalid worker_id")?;
    m.lease.validate()?;
    validate_direct_upload(&m.kproof, &m.encoded_sha256)
});

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KproofUploadTicketResponse {
    pub protocol_version: u16,
    pub upload_id: String,
    /// PUT exactly the declared encoded bytes with Content-Length and
    /// KPROOF_UPLOAD_SHA256_HEADER. No edge token is ever sent to this URL.
    pub put_url: String,
    pub expires_at_ms: u64,
}

impl fmt::Debug for KproofUploadTicketResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KproofUploadTicketResponse")
            .field("expires_at_ms", &self.expires_at_ms)
            .finish_non_exhaustive()
    }
}

edge_message!(KproofUploadTicketResponse, 16 * 1024, |m| {
    check(is_hex(&m.upload_id, 64), "invalid upload_id")?;
    check(m.expires_at_ms > 0, "invalid upload expiry")?;
    check(
        is_valid_artifact_url(&m.put_url) && !m.put_url.contains('#'),
        "invalid upload URL",
    )
});

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KproofUploadCompleteRequest {
    pub protocol_version: u16,
    pub submit: SubmitResultRequest,
    pub upload_id: String,
    pub encoded_sha256: String,
}

edge_message!(KproofUploadCompleteRequest, 16 * 1024, |m| {
    check(
        m.submit.protocol_version == EDGE_PROTOCOL_VERSION,
        "invalid submit version",
    )?;
    m.submit.validate()?;
    check(is_hex(&m.upload_id, 64), "invalid upload_id")?;
    let EdgeResult::KproofUploaded(report) = &m.submit.result else {
        return Err(ProtocolError::new("expected a kproof result"));
    };
    validate_direct_upload(report, &m.encoded_sha256)
});

// ------------------------------------------------------------- kproof-chunk

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChunkRef {
    /// Counted from zero.
    pub index: u32,
    /// Digest of the chunk as sent.
    pub sha256: String,
}

/// Uploads one chunk of a certificate too large for `submit-result`, or asks which
/// chunks are missing. Only valid after `start`. Safe to repeat.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KproofChunkRequest {
    pub protocol_version: u16,
    pub worker_id: String,
    pub lease: LeaseRef,
    /// The same in every request of an upload and in the final result.
    pub kproof: KproofReport,
    /// `None` only asks for the progress, for example to resume.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chunk: Option<ChunkRef>,
}

edge_message!(KproofChunkRequest, 16 * 1024, |m| {
    check(is_valid_edge_worker_id(&m.worker_id), "invalid worker_id")?;
    m.lease.validate()?;
    m.kproof.validate()?;
    check(m.kproof.is_chunked(), "kproof belongs into submit-result")?;
    check(
        m.chunk
            .as_ref()
            .is_none_or(|c| c.index < m.kproof.chunk_count() && is_hex(&c.sha256, 64)),
        "invalid chunk",
    )
});

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KproofChunkResponse {
    pub protocol_version: u16,
    /// Chunks still to be sent, ascending. Empty once the upload is complete.
    pub missing: Vec<u32>,
}

edge_message!(KproofChunkResponse, 16 * 1024, |m| {
    check(
        m.missing.windows(2).all(|w| w[0] < w[1])
            && m.missing
                .last()
                .is_none_or(|last| *last < MAX_KPROOF_CHUNKS),
        "invalid missing chunks",
    )
});
