//! Edge protocol `pmev-edge-v2`: every JSON message exchanged between the
//! center (`pmev-server`) and volunteer nodes (`pmev-worker`).
//!
//! Transport conventions:
//!
//! - The bearer token travels in the `Authorization` header only and is checked
//!   before any body is parsed. `worker_id` in a body is a claim; the server must
//!   match it against the authenticated identity.
//! - `claim` answers `200` with a [`ClaimAssignment`], or `204` without a body
//!   when the long poll ends without work. `decline` answers `204`.
//! - `request_id` in every edge message is an opaque handle made by the server, the
//!   same way for real jobs and canaries. It is not the Host's `request_id` and
//!   cannot be looked up there, see decision D19 and [`is_valid_job_handle`].
//! - A lease is `claimed` until `start` succeeds and `started` afterwards. While it
//!   is only claimed, the node may fetch dependencies, renew and decline, and losing
//!   the lease costs no attempt. `start` must succeed before the first sandbox runs
//!   for the job. It charges `EdgeLease::attempt` once, and repeating it for the same
//!   lease succeeds again without charging twice.
//! - Before `start`, `submit-result` is refused with `not_started` and recorded
//!   nowhere. After it, `decline` is refused with `already_started`; a node that has
//!   to give up then submits an `infra_fault`.
//! - `submit-result` is `multipart/form-data`. The part [`PART_META`] holds a
//!   [`SubmitResultRequest`]; the parts it announces follow it.
//! - A certificate whose encoded form exceeds [`MAX_DIRECT_KPROOF_BYTES`] is sent
//!   beforehand through `kproof-chunk`, also multipart: [`PART_META`] holds a
//!   [`KproofChunkRequest`], followed by [`PART_CHUNK`] when it names a chunk. Then
//!   `submit-result` carries the metadata only. It is refused with
//!   `incomplete_upload` while chunks are missing.
//! - Every error answer carries an [`EdgeErrorBody`].
//!
//! Receivers must use [`EdgeMessage::decode`], which bounds the size, checks the
//! version and validates the content before returning a value.

mod claim;
mod codec;
mod dependencies;
mod heartbeat;
mod lease;
mod submit;
mod upload;
mod validation;

#[cfg(test)]
mod tests;

pub use claim::{ClaimAssignment, ClaimRequest, DeliveryMode, ExecutionSpec, TargetPayload};
pub use codec::{EdgeCodecError, EdgeErrorBody, EdgeErrorCode, EdgeMessage};
pub use dependencies::{DependencyPlan, P2pPeer, PackRef, PrecompiledModule, SourceModule};
pub use heartbeat::{
    module_key64, trust_root_rotation_url, BaselineDigest, CacheReport, CapacityReport,
    CustodyChallenge, CustodyResponse, HeartbeatRequest, HeartbeatResponse, NatType, NodeProfile,
    P2pStatus, TrustState,
};
pub use lease::{
    DeclineReason, DeclineRequest, EdgeLease, ExecutionPhase, LeaseRef, RenewRequest,
    RenewResponse, StartRequest, StartResponse,
};
pub use submit::{
    DraftPassedReport, EdgeResult, FailedReport, InfraFaultReport, LocalVerdict, MemorySample,
    OomReport, OomTrigger, QuorumReport, ReceiptSummary, SubmitDisposition, SubmitResultRequest,
    SubmitResultResponse,
};
pub use upload::{
    BlobEncoding, ChunkRef, KproofChunkRequest, KproofChunkResponse, KproofReport,
    KproofUploadCompleteRequest, KproofUploadTicketRequest, KproofUploadTicketResponse,
};
pub use validation::{
    edge_worker_id, is_public_unicast_ip, is_valid_edge_worker_id, is_valid_job_handle,
    JOB_HANDLE_HEX_LEN, JOB_HANDLE_PREFIX,
};

use crate::kproof_meta::MAX_KPROOF_BYTES;
use crate::pm_v1::{ProtocolError, MAX_SIGNATURES, MAX_SIGNATURE_BYTES};
use codec::edge_message;
use serde::{Deserialize, Serialize};
use validation::check;

pub const EDGE_PROTOCOL_VERSION: u16 = 2;

pub const PATH_HEARTBEAT: &str = "/edge/v2/heartbeat";
pub const PATH_CLAIM: &str = "/edge/v2/claim";
pub const PATH_START: &str = "/edge/v2/start";
pub const PATH_RENEW: &str = "/edge/v2/renew";
pub const PATH_DECLINE: &str = "/edge/v2/decline";
pub const PATH_SUBMIT_RESULT: &str = "/edge/v2/submit-result";
pub const PATH_KPROOF_CHUNK: &str = "/edge/v2/kproof-chunk";
/// Optional transport, advertised on claims only. Older clients can always
/// continue using the ordinary multipart and chunk routes.
pub const PATH_KPROOF_UPLOAD_TICKET: &str = "/edge/v2/kproof-upload-ticket";
pub const PATH_KPROOF_UPLOAD_COMPLETE: &str = "/edge/v2/kproof-upload-complete";
pub const HEADER_KPROOF_UPLOAD: &str = "x-pmev-kproof-upload";
pub const KPROOF_UPLOAD_R2_PUT_V1: &str = "r2-put-v1";
pub const KPROOF_UPLOAD_SHA256_HEADER: &str = "x-amz-meta-sha256";
/// Claim transport capability, independent of upload support. Old workers do
/// not know how to keep private pack URLs and cached roots out of P2P.
pub const HEADER_PRIVATE_PACKS: &str = "x-pmev-private-packs";
pub const PRIVATE_PACKS_R2_GET_V1: &str = "r2-get-v1";

/// Optional claim filter. With no header both classes are eligible (legacy or single slot).
/// The offer still determines the lease and sandbox cap in either class.
pub const HEADER_MEMORY_CLASS: &str = "x-pmev-memory-class";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoryClass {
    Split,
    Whole,
}

impl MemoryClass {
    pub const fn header(self) -> &'static str {
        match self {
            Self::Split => "split",
            Self::Whole => "whole",
        }
    }
}

/// Zero-breakage HTTP response header advertising accepted `.kproof` blob encodings
/// (avoids adding new JSON fields to `HeartbeatResponse`, which uses `deny_unknown_fields`).
pub const HEADER_ACCEPT_KPROOF_ENCODING: &str = "x-pmev-accept-kproof-encoding";
pub const ACCEPT_KPROOF_ENCODINGS_VALUE: &str = "identity, zstd, kproof_z2";
/// Heartbeat capacity reports are sent in an HTTP header after this opt-in is
/// advertised. The JSON heartbeat body stays compatible with older nodes.
pub const HEADER_ACCEPT_CAPACITY_REPORT: &str = "x-pmev-accept-capacity-report";
pub const ACCEPT_CAPACITY_REPORT_VALUE: &str = "v1";
pub const HEADER_CAPACITY_REPORT: &str = "x-pmev-capacity-report";
pub const MAX_CAPACITY_REPORT_BYTES: usize = 4 * 1024;
/// A heartbeat opts in to a bounded, metadata-only notice on renewals. The
/// notice describes the next queued certificate, never a second data stream.
pub const HEADER_ACCEPT_QUEUED_KPROOF: &str = "x-pmev-accept-queued-kproof";
pub const ACCEPT_QUEUED_KPROOF_VALUE: &str = "v1";
pub const HEADER_QUEUED_KPROOF: &str = "x-pmev-queued-kproof";
pub const MAX_QUEUED_KPROOF_BYTES: usize = 512;
/// Minimum raw `.kproof` size (TCP IW10 crossing point) at which `KproofZ2` is enabled on WAN.
pub const KPROOF_Z2_MIN_BYTES: u64 = 32 * 1024;

/// Token-safe parser for `X-PMEV-Accept-Kproof-Encoding` CSV header values.
pub fn header_accepts_kproof_z2(value: &str) -> bool {
    value
        .split(',')
        .any(|tok| tok.trim().eq_ignore_ascii_case("kproof_z2"))
}

/// Multipart part names of `submit-result` and `kproof-chunk`.
pub const PART_META: &str = "meta";
pub const PART_KPROOF: &str = "kproof";
pub const PART_PUBLIC_OLEAN: &str = "public_olean";
pub const PART_CHUNK: &str = "chunk";

pub const HEARTBEAT_INTERVAL_SECS: u16 = 15;
pub const RENEW_INTERVAL_SECS: u16 = 30;
pub const MAX_CLAIM_WAIT_SECS: u8 = 25;
pub const MAX_CLAIM_TOOLCHAINS: usize = 8;

/// Added and evicted keys of one heartbeat together.
pub const MAX_DELTA_KEYS: usize = 4_096;
pub const MAX_BASELINE_FILTER_BYTES: usize = 768 * 1024;
pub const MAX_PACKS: usize = 1_024;
/// Ceiling enforced by `0.1.0` / `0.2.0` workers on `HeartbeatResponse.prewarm_packs`.
/// Servers must stay at or below this bound for workers older than `0.2.1`.
pub const LEGACY_MAX_PREWARM_PACKS: usize = 32;
pub const MAX_PREWARM_PACKS: usize = 64;
pub const MAX_PRECOMPILED_MODULES: usize = 4_096;
pub const MAX_SOURCE_MODULES: usize = 1_024;
pub const MAX_P2P_PEERS: usize = 16;
pub const MAX_P2P_PEER_ADDRS: usize = 8;
pub const MAX_PACK_BYTES: u64 = 512 * 1024 * 1024;
pub const MAX_PACK_MANIFEST_BYTES: u32 = 8 * 1024 * 1024;
/// Ceiling for one compressed source, and for its decompressed form. Receivers
/// must stop decompressing at this size. Leaves room for the largest payload
/// source (`8 MiB`), all of its signatures and the text wrapped around them.
pub const MAX_EDGE_SOURCE_BYTES: usize = 16 * 1024 * 1024;
/// Claim-only transport opt-in, never a job capability or a permission.
pub const LARGE_SOURCE_CAPABILITY: &str = "pmev:source-16mib";
/// A payload may name one constant per signature.
pub const MAX_TARGET_CONSTANTS: usize = MAX_SIGNATURES;
/// Twice the text of the largest legal set of signatures.
pub const MAX_FROZEN_SNIPPET_BYTES: usize = 2 * MAX_SIGNATURES * MAX_SIGNATURE_BYTES;
pub const MAX_MEMORY_SAMPLES: usize = 256;
pub const MAX_EDGE_TIMEOUT_SECS: u32 = 86_400;
/// `RLIMIT_FSIZE` ceiling of the sandbox.
pub const MAX_FSIZE_CAP_MB: u32 = 2_048;
/// Largest encoded `.kproof` sent within `submit-result`. Larger ones are sent in
/// chunks, up to [`MAX_KPROOF_BYTES`]. This is a transport limit only: the center
/// checks every certificate it receives in full, see decision D28.
pub const MAX_DIRECT_KPROOF_BYTES: u64 = 16 * 1024 * 1024;
/// Size of every chunk of the encoded certificate except the last.
pub const KPROOF_CHUNK_BYTES: u64 = 8 * 1024 * 1024;
pub const MAX_KPROOF_CHUNKS: u32 = (MAX_KPROOF_BYTES / KPROOF_CHUNK_BYTES) as u32;
pub const MAX_PUBLIC_OLEAN_BYTES: u64 = 16 * 1024 * 1024;
/// Size the kernel itself allows for a receipt. The file is not uploaded.
pub const MAX_LOCAL_RECEIPT_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_SUMMARY_NAMES: usize = 16;

/// Length of the byte range hashed for a cache custody proof.
pub const CUSTODY_SLICE_BYTES: u64 = 4_096;

const MAX_MEMORY_MB: u32 = 4 * 1024 * 1024;
const MAX_URL_BYTES: usize = 2_048;
const MODULE_BUILD_CAPABILITY: &str = "lean4:module-build";
