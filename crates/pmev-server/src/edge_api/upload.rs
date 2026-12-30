//! Receives the multipart bodies of `submit-result` and `kproof-chunk` without buffering
//! attachments.
//!
//! The announcement (`meta`) must come first. Until the caller has checked it, the
//! client can send no more than it may contain; afterwards the budget grows by the
//! announced sizes. Attachments are unpacked, hashed and written to a temporary file
//! that disappears unless the caller keeps it.

mod multipart;
mod storage;
#[cfg(test)]
mod tests;

pub(super) use storage::part_writer;
pub use storage::{clean_directory, join};

use multer::Multipart;
use pmev_contract::edge_v2::{BlobEncoding, KproofReport, PART_CHUNK, PART_KPROOF};
use std::sync::Arc;
use std::time::Duration;
use tempfile::NamedTempFile;

use multipart::{Clock, Meter};

// Preserve the upload target for tracing filters.
const LOG_TARGET: &str = module_path!();
pub const MAX_META_BYTES: usize = 64 * 1024;
pub const HEAD_BYTES: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UploadError {
    /// Malformed, cut off, or different from what was announced.
    Invalid,
    TooLarge,
    Timeout,
    /// The local disk failed.
    Storage,
}

/// One announced attachment. Sizes were bounded by the contract.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartSpec {
    pub name: &'static str,
    pub sha256: String,
    pub size: u64,
    pub encoding: BlobEncoding,
    pub encoded_size: u64,
}

impl PartSpec {
    fn plain(name: &'static str, sha256: &str, size: u64) -> Self {
        Self {
            name,
            sha256: sha256.to_owned(),
            size,
            encoding: BlobEncoding::Identity,
            encoded_size: size,
        }
    }

    pub fn kproof(report: &KproofReport) -> Self {
        Self {
            encoding: report.encoding,
            encoded_size: report.encoded_size_bytes,
            ..Self::plain(PART_KPROOF, &report.kproof_sha256, report.kproof_size_bytes)
        }
    }

    /// A chunk is stored as it was sent.
    pub fn chunk(sha256: &str, size: u64) -> Self {
        Self::plain(PART_CHUNK, sha256, size)
    }
}

/// A complete attachment whose size and digest match the announcement. Dropping it
/// deletes the file.
#[derive(Debug)]
pub struct StoredPart {
    pub file: NamedTempFile,
    /// The first bytes, up to [`HEAD_BYTES`].
    pub head: Vec<u8>,
}

#[derive(Debug, Clone, Copy)]
pub struct UploadTimeouts {
    /// Longest pause between two pieces of the body.
    pub idle: Duration,
    pub total: Duration,
}

pub struct Upload {
    multipart: Multipart<'static>,
    meter: Arc<Meter>,
    clock: Clock,
}
