//! Versioned offline request, execution lease, and receipt protocol (`#1`/`#3`).
//!
//! Execution leases are strictly separate from PM user work leases. Lease IDs
//! use an opaque, fixed-width hexadecimal counter (`lease-<16 hex>`) so they
//! can never exceed identifier length limits or collide on `:` separators.

mod lean;
mod receipt;
mod request;
mod status;
mod validation;

pub use lean::{needs_mathlib, plan_file_name, LeanPayload, LeanPlan};
pub use receipt::{decision_detail, FailureClass, Outcome, Receipt, SignedReceipt};
pub use request::{ExecutionLease, Request};
pub use status::{
    DraftResult, EnqueueAck, EnqueueStatus, InternalJobState, JobState, StatusRequest, StatusView,
};
pub use validation::{
    format_lease_id, is_formal_l1, is_valid_identifier, is_valid_lean_toolchain, is_valid_lease_id,
    is_valid_secret, is_valid_sha256_hex, is_valid_worker_id, parse_lease_id_seq, sanitize_detail,
    truncate_detail,
};

use std::fmt;

pub const SCHEMA_VERSION: u8 = 1;
pub const MAX_IDENTIFIER_LEN: usize = 128;
pub const MAX_PREVIEW_BYTES: usize = 16_384;
pub const MAX_DETAIL_LEN: usize = 4_096;
pub const DEFAULT_MAX_ATTEMPTS: u32 = 3;
pub const MAX_ATTEMPTS_LIMIT: u32 = 32;
pub const MAX_QUEUE_JOBS: usize = 4_096;
pub const MAX_QUEUE_RECEIPTS: usize = 4_096;
pub const MAX_QUEUE_FILE_BYTES: u64 = 64 * 1024 * 1024;
pub const LEASE_ID_PREFIX: &str = "lease-";
pub const LEASE_ID_LEN: usize = 22;
/// The Host rejects larger `/v1/*` answers.
pub const MAX_RESPONSE_BYTES: usize = 262_144;
/// Limit of an encoded [`LeanPayload`], and therefore of the request body (`12 MiB`,
/// providing 1.5x JSON escape headroom over `MAX_SOURCE_BYTES`).
pub const MAX_LEAN_PAYLOAD_BYTES: usize = 12 * 1024 * 1024;
pub const MAX_SOURCE_BYTES: usize = 8 * 1024 * 1024;
/// Ordinary single-file source ceiling (`2 MiB`). Single-file `lean4:l1` and
/// `lean4:l1-draft` tasks exceeding this threshold require high-memory edge slots
/// (`>= 16 GiB` / `16_384 MiB`).
pub const LARGE_SINGLE_FILE_SOURCE_BYTES: usize = 2 * 1024 * 1024;
pub const LARGE_SINGLE_FILE_MIN_MEMORY_MB: u32 = 16 * 1024;
pub const MAX_SIGNATURES: usize = 128;
/// Per declaration, except for a single standalone formal L1 signature.
pub const MAX_SIGNATURE_BYTES: usize = 16_384;
pub const MAX_STANDALONE_L1_SIGNATURE_BYTES: usize = 64 * 1024;
pub const MAX_ALLOWED_IMPORTS: usize = 256;
/// Limit of a same-host plan file, including its final newline.
pub const MAX_PLAN_BYTES: usize = 8 * 1024 * 1024;
pub const DRAFT_CAPABILITY: &str = "lean4:l1-draft";

/// Canonical capability matrix aligned with `ProofMesh-Bench-Lean4` and
/// `ProofMesh-Bench-LAMPAS`.
pub const PARITY_CAPABILITIES: [&str; 7] = [
    "lean4:l1",
    "lean4:l1-glue",
    "lean4:axioms",
    "lean4:module-build",
    "lean4:l2",
    "lean4:certificate",
    "lab725:holdout-check",
];

/// A standalone L1 glue signature can bind all child propositions and the parent.
/// Count UTF-8 bytes, keeping the 128 × 16 KiB budget for multi-declaration jobs.
pub fn valid_signature_sizes(
    signatures: &[String],
    capability: &str,
    target_module: Option<&str>,
) -> bool {
    let standalone_l1 = is_formal_l1(capability) && target_module.is_none();
    let max_bytes = if standalone_l1 && signatures.len() == 1 {
        MAX_STANDALONE_L1_SIGNATURE_BYTES
    } else {
        MAX_SIGNATURE_BYTES
    };
    signatures.len() <= MAX_SIGNATURES && signatures.iter().all(|sig| sig.len() <= max_bytes)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtocolError {
    pub message: String,
}

impl ProtocolError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ProtocolError {}

#[cfg(test)]
use sha2::{Digest, Sha256};
#[cfg(test)]
use std::collections::BTreeSet;

#[cfg(test)]
#[path = "pm_v1_tests.rs"]
mod tests;
