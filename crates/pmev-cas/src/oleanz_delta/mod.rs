//! Strict 1-Hop (`v_{prev} -> v_{curr}`) shift-invariant `OleanZ S11` Base-Bump Delta (`PMD1\x01`).
//!
//! "v1" refers to a previous standalone generation, independent of .ltoc version.
//! These codec APIs verify consistency. The distribution layer additionally
//! binds both identities to signed metadata and verifies the target Bao span.

mod apply;
mod encode;
mod frame;
mod streams;

use std::io;

use blake3::Hash;

use crate::oleanz::{DecodeLimits, OleanzError, MAX_GROUP_SEGS, MAX_ZSTD_WINDOW_LOG};
use crate::oleanz_appendpack::{AppendPackError, GroupKind, GroupMemberInput};
use crate::packfile::{FileKind, MAX_FILE_LEN, MAX_GROUP_RAW_LEN};
pub use apply::{apply_delta_from_appendpack, apply_delta_from_pmoz_v1, apply_delta_from_raw_v1};
pub use encode::{encode_delta_from_pmoz_v1, encode_delta_from_raw};
pub use frame::inspect_delta_header;

/// 4-byte wire magic for ProofMesh 1-hop `OleanZ S11` delta frames (`PMD1`).
pub const PMD1_MAGIC: [u8; 4] = *b"PMD1";
/// Wire format version.
pub const PMD1_VERSION: u8 = 1;
/// Hard invariant: only single-hop (`v_{prev} -> v_{curr}`) deltas are permitted.
pub const REQUIRED_HOP_COUNT: u8 = 1;

const FLAG_TARGET_HAS_EXCEPTIONS: u8 = 1 << 0;
const DELTA_GROUP_DIGEST_DOMAIN: &[u8] = b"pmev.oleanz_delta.group.v1";

/// Maximum raw reference stream size passed as a zstd dictionary (matches `windowLog = 24`).
pub const DEFAULT_MAX_STREAM_DICT_BYTES: usize = 16 * 1024 * 1024;
/// Default zstd compression level for 1-hop `C2-S11` delta streams.
pub const DEFAULT_DELTA_ZSTD_LEVEL: i32 = 4;

/// Reason why a 1-hop delta could not be applied locally and should fall back to fetching
/// a standalone `OleanzAppendPack` group frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FallbackReason {
    /// Local `v1` pack does not contain the requested `(module, group_kind)`.
    BaseMissing,
    /// Local `v1` group exists, but its canonical `BLAKE3` digest does not match `base_group_blake3`.
    BaseDigestMismatch,
    /// Local `v1` group is stored as `S4` or `RawFallbackGroup` rather than `OleanzS11`.
    BaseNotS11,
}

/// Hard safety and memory bounds enforced BEFORE allocating or decompressing any delta frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeltaLimits {
    pub max_segment_bytes: u64,
    pub max_group_bytes: u64,
    pub max_window_log: u32,
    pub max_stream_dict_bytes: usize,
}

impl Default for DeltaLimits {
    fn default() -> Self {
        Self {
            max_segment_bytes: MAX_FILE_LEN,
            max_group_bytes: MAX_GROUP_RAW_LEN,
            max_window_log: MAX_ZSTD_WINDOW_LOG,
            max_stream_dict_bytes: DEFAULT_MAX_STREAM_DICT_BYTES,
        }
    }
}

impl DeltaLimits {
    fn bounded(self) -> Self {
        Self {
            max_segment_bytes: self.max_segment_bytes.min(MAX_FILE_LEN),
            max_group_bytes: self.max_group_bytes.min(MAX_GROUP_RAW_LEN),
            max_window_log: self.max_window_log.min(MAX_ZSTD_WINDOW_LOG),
            max_stream_dict_bytes: self
                .max_stream_dict_bytes
                .min(DEFAULT_MAX_STREAM_DICT_BYTES),
        }
    }

    /// Default limits for low-RAM volunteer edge nodes (`256 MiB` group cap, `16 MiB` window).
    pub fn constrained_edge() -> Self {
        Self {
            max_segment_bytes: 256 * 1024 * 1024,
            max_group_bytes: 256 * 1024 * 1024,
            max_window_log: MAX_ZSTD_WINDOW_LOG,
            max_stream_dict_bytes: DEFAULT_MAX_STREAM_DICT_BYTES,
        }
    }

    fn decode_limits(self) -> DecodeLimits {
        DecodeLimits {
            max_segment_bytes: self.max_segment_bytes,
            max_group_bytes: self.max_group_bytes,
            max_window_log: self.max_window_log,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum DeltaError {
    #[error("invalid PMD1 delta magic")]
    InvalidMagic,
    #[error("unsupported PMD1 delta version {0}")]
    UnsupportedVersion(u8),
    #[error("multi-hop delta disallowed: hop_count={0} (strictly 1-hop only)")]
    MultiHopDisallowed(u8),
    #[error("invalid PMD1 flags 0x{0:02x}")]
    InvalidFlags(u8),
    #[error("invalid patched_mask 0x{0:08x} (bits above stream 25 set)")]
    InvalidPatchMask(u32),
    #[error("invalid segment count {0} (must be 1..={MAX_GROUP_SEGS})")]
    InvalidSegmentCount(usize),
    #[error("invalid FileKind tag {0}")]
    InvalidFileKind(u8),
    #[error("duplicate FileKind in group")]
    DuplicateFileKind,
    #[error("segment length {len} invalid or exceeds limit {limit}")]
    SegmentTooLarge { len: u64, limit: u64 },
    #[error("group raw length {len} exceeds limit {limit}")]
    GroupTooLarge { len: u64, limit: u64 },
    #[error("declared stream total {declared} exceeds budget {budget}")]
    StreamBudgetExceeded { declared: u64, budget: u64 },
    #[error("decompression bomb on delta stream {stream} (exceeded declared {declared} bytes)")]
    DecompressionBomb { stream: usize, declared: u64 },
    #[error("delta stream {stream} length mismatch: expected {expected}, got {actual}")]
    StreamLengthMismatch {
        stream: usize,
        expected: usize,
        actual: usize,
    },
    #[error("corrupt delta header or stream table: {0}")]
    Corrupt(&'static str),
    #[error("unexpected EOF reading {0}")]
    Truncated(&'static str),
    #[error("{0} trailing bytes after PMD1 frame")]
    TrailingBytes(usize),
    #[error("base miss ({reason:?}): expected base {expected_base}; fall back to standalone pack")]
    DeltaMissFallback {
        expected_base: Hash,
        actual_base: Option<Hash>,
        reason: FallbackReason,
    },
    #[error("reconstructed target BLAKE3 digest mismatch")]
    HashMismatch,
    #[error("oleanz error: {0}")]
    Oleanz(#[from] OleanzError),
    #[error("appendpack error: {0}")]
    AppendPack(#[from] AppendPackError),
    #[error("zstd error: {0}")]
    Zstd(io::Error),
}

pub type Result<T> = std::result::Result<T, DeltaError>;

/// Parsed metadata header of a `PMD1\x01` 1-hop delta frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeltaHeader {
    pub hop_count: u8,
    pub target_has_exceptions: bool,
    pub base_group_blake3: Hash,
    pub target_group_blake3: Hash,
    pub patched_mask: u32,
    pub target_members: Vec<(FileKind, u64, Hash)>,
    pub target_total_raw: u64,
}

/// Telemetry returned by 1-hop delta encoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeltaEncodeStats {
    pub delta_bytes: usize,
    pub target_raw_bytes: u64,
    pub patched_streams: u32,
    pub base_group_blake3: Hash,
    pub target_group_blake3: Hash,
}

type Member = (FileKind, u64, Hash);

fn check_order(meta: &[Member]) -> Result<()> {
    let family = match meta.first() {
        Some((FileKind::Olean, ..)) => GroupKind::Olean,
        _ => GroupKind::Ir,
    };
    crate::oleanz_appendpack::check_members(family, meta)?;
    Ok(())
}

fn file_kind_to_u8(kind: FileKind) -> u8 {
    match kind {
        FileKind::Olean => 0,
        FileKind::OleanServer => 1,
        FileKind::OleanPrivate => 2,
        FileKind::Ir => 3,
        FileKind::IrSig => 4,
    }
}

/// Canonical group digest over ordered `(FileKind, raw_len, member_blake3)` tuples.
pub fn compute_delta_group_digest(members: &[(FileKind, u64, Hash)]) -> Hash {
    let mut hasher = blake3::Hasher::new();
    hasher.update(DELTA_GROUP_DIGEST_DOMAIN);
    hasher.update(&[members.len() as u8]);
    for &(fk, len, h) in members {
        hasher.update(&[file_kind_to_u8(fk)]);
        hasher.update(&len.to_le_bytes());
        hasher.update(h.as_bytes());
    }
    hasher.finalize()
}

/// Compute canonical group digest directly from [`GroupMemberInput`] slices.
pub fn compute_delta_group_digest_from_inputs(members: &[GroupMemberInput<'_>]) -> Hash {
    let meta: Vec<(FileKind, u64, Hash)> = members
        .iter()
        .map(|m| (m.file_kind, m.bytes.len() as u64, blake3::hash(m.bytes)))
        .collect();
    compute_delta_group_digest(&meta)
}

fn validate_member_inputs(
    members: &[GroupMemberInput<'_>],
    limits: DeltaLimits,
) -> Result<(Vec<Member>, u64)> {
    let limits = limits.bounded();
    if members.is_empty() || members.len() > MAX_GROUP_SEGS {
        return Err(DeltaError::InvalidSegmentCount(members.len()));
    }
    let mut meta = Vec::with_capacity(members.len());
    let mut total_raw = 0u64;
    for m in members {
        if meta.iter().any(|&(fk, _, _)| fk == m.file_kind) {
            return Err(DeltaError::DuplicateFileKind);
        }
        let len = m.bytes.len() as u64;
        if len == 0 || len & 7 != 0 || len > limits.max_segment_bytes {
            return Err(DeltaError::SegmentTooLarge {
                len,
                limit: limits.max_segment_bytes,
            });
        }
        total_raw = total_raw
            .checked_add(len)
            .ok_or(DeltaError::GroupTooLarge {
                len: u64::MAX,
                limit: limits.max_group_bytes,
            })?;
        if total_raw > limits.max_group_bytes {
            return Err(DeltaError::GroupTooLarge {
                len: total_raw,
                limit: limits.max_group_bytes,
            });
        }
        meta.push((m.file_kind, len, blake3::hash(m.bytes)));
    }
    check_order(&meta)?;
    Ok((meta, total_raw))
}

#[cfg(test)]
mod tests;
