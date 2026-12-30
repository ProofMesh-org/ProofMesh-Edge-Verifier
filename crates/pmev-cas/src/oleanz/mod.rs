//! Standalone Lean compacted-region codec. PMOZ v1 has no embedded checksum.
//! Authenticate transport bytes separately and use [`decompress_group_checked`]
//! with the ordered lengths and BLAKE3 digests from trusted metadata.

mod frame;
mod io_bits;
mod lean_hash;
mod olean;
mod transform;
mod zstd_frame;

use std::io;

pub(super) use frame::compress_with_window;
pub(crate) use frame::unpack_pmoz_streams;
pub(crate) use transform::NUM_STREAMS;
pub(crate) use zstd_frame::decode_zstd_frame;
pub(super) use zstd_frame::{compressor, decode_zstd, encode_zstd};

pub(super) fn reserved<T>(n: usize) -> Result<Vec<T>> {
    let mut v = Vec::new();
    v.try_reserve_exact(n)
        .map_err(|_| OleanzError::Allocation)?;
    Ok(v)
}

const MAX_COMPRESSED: usize = 512 * 1024 * 1024;

/// 4-byte wire magic for ProofMesh inline oleanz group frames (`PMOZ\x01`).
pub const PMOZ_MAGIC: [u8; 4] = *b"PMOZ";
/// Wire format version.
pub const PMOZ_VERSION: u8 = 1;
/// Maximum number of segments bundled in one module storage group (`.olean` + 2 sidecars).
pub const MAX_GROUP_SEGS: usize = 3;
/// Maximum zstd window log permitted on untrusted frames (2^24 = 16 MiB).
pub const MAX_ZSTD_WINDOW_LOG: u32 = 24;
pub(crate) const MAX_GROUP_RAW_LEN: u64 = 256 * 1024 * 1024;

const FLAG_MODE_S4: u8 = 1 << 0;
const FLAG_HAS_EXCEPTIONS: u8 = 1 << 1;
const FLAGS_KNOWN_MASK: u8 = FLAG_MODE_S4 | FLAG_HAS_EXCEPTIONS;

/// Cap upfront `Vec::with_capacity` per stream so a forged `ol` cannot force a single
/// giant allocation before streaming detects truncation or bomb expansion.
const MAX_INIT_STREAM_ALLOC: usize = 4 * 1024 * 1024;
/// Fixed headroom for 26-stream metadata overhead on small segments.
const STREAM_BUDGET_SLACK: u64 = 4 * 1024 * 1024;

/// Columnar transform mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransformMode {
    /// S11: role-partitioned MRU(64) + delta-on-miss (highest compression ratio).
    S11,
    /// S4: direct shared-ID coding without MRU.
    S4,
}

/// Hard memory and safety bounds enforced BEFORE allocating or decompressing a frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodeLimits {
    /// Maximum uncompressed bytes for any single segment in the frame.
    pub max_segment_bytes: u64,
    /// Maximum combined uncompressed bytes across all segments in the frame.
    pub max_group_bytes: u64,
    /// Maximum zstd `windowLog`, clamped to 24 (16 MiB).
    pub max_window_log: u32,
}

impl DecodeLimits {
    fn bounded(self) -> Self {
        Self {
            max_segment_bytes: self.max_segment_bytes.min(crate::packfile::MAX_FILE_LEN),
            max_group_bytes: self.max_group_bytes.min(MAX_GROUP_RAW_LEN),
            max_window_log: self.max_window_log.min(MAX_ZSTD_WINDOW_LOG),
        }
    }
}

impl Default for DecodeLimits {
    fn default() -> Self {
        Self {
            max_segment_bytes: crate::packfile::MAX_FILE_LEN,
            max_group_bytes: MAX_GROUP_RAW_LEN,
            max_window_log: MAX_ZSTD_WINDOW_LOG,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum OleanzError {
    #[error("allocation failed or transform scratch limit exceeded")]
    Allocation,
    #[error("PMOZ member digest mismatch")]
    HashMismatch,
    #[error("invalid PMOZ magic")]
    InvalidMagic,
    #[error("unsupported PMOZ version {0}")]
    UnsupportedVersion(u8),
    #[error("invalid PMOZ flags 0x{0:02x}")]
    InvalidFlags(u8),
    #[error("PMOZ transform mode mismatch: expected {expected:?}, got {actual:?}")]
    ModeMismatch {
        expected: TransformMode,
        actual: TransformMode,
    },
    #[error("PMOZ segment count mismatch: expected {expected}, got {actual}")]
    SegmentCountMismatch { expected: usize, actual: usize },
    #[error("PMOZ segment {index} length mismatch: expected {expected}, got {actual}")]
    SegmentLenMismatch {
        index: usize,
        expected: u64,
        actual: u64,
    },
    #[error("PMOZ segment length {len} exceeds limit {limit}")]
    SegmentTooLarge { len: u64, limit: u64 },
    #[error("PMOZ group raw length {len} exceeds limit {limit}")]
    GroupTooLarge { len: u64, limit: u64 },
    #[error("PMOZ declared stream total {declared} exceeds budget {budget}")]
    StreamBudgetExceeded { declared: u64, budget: u64 },
    #[error("PMOZ stream {stream} exceeded declared uncompressed length {declared}")]
    DecompressionBomb { stream: usize, declared: u64 },
    #[error("PMOZ stream {stream} decoded to {actual} bytes, expected {expected}")]
    StreamLengthMismatch {
        stream: usize,
        expected: usize,
        actual: usize,
    },
    #[error("reference segment is not a valid Lean v1/v2 compacted region")]
    InvalidRef,
    #[error("unexpected EOF while reading {0}")]
    UnexpectedEof(&'static str),
    #[error("{0} trailing bytes after PMOZ frame")]
    TrailingBytes(usize),
    #[error("corrupt PMOZ stream: {0}")]
    CorruptData(&'static str),
    #[error("zstd error: {0}")]
    Zstd(#[from] io::Error),
}

pub type Result<T> = std::result::Result<T, OleanzError>;

fn check_inputs(segs: &[&[u8]]) -> Result<()> {
    if segs.len() > MAX_GROUP_SEGS {
        return Err(OleanzError::SegmentCountMismatch {
            expected: MAX_GROUP_SEGS,
            actual: segs.len(),
        });
    }
    let mut total = 0u64;
    for seg in segs {
        let len = seg.len() as u64;
        if len > crate::packfile::MAX_FILE_LEN {
            return Err(OleanzError::SegmentTooLarge {
                len,
                limit: crate::packfile::MAX_FILE_LEN,
            });
        }
        total += len;
        if total > MAX_GROUP_RAW_LEN {
            return Err(OleanzError::GroupTooLarge {
                len: total,
                limit: MAX_GROUP_RAW_LEN,
            });
        }
    }
    Ok(())
}

/// Encode `1..=3` Lean compacted-region segments into raw shift-invariant `S11` streams
/// without zstd compression (for 1-hop `C2-S11` delta encoder).
pub(crate) fn encode_s11_raw_streams(
    segs: &[&[u8]],
    enable_prefilter: bool,
) -> Result<Option<(bool, [Vec<u8>; NUM_STREAMS])>> {
    check_inputs(segs)?;
    if segs.is_empty() || segs.len() > MAX_GROUP_SEGS {
        return Err(OleanzError::SegmentCountMismatch {
            expected: MAX_GROUP_SEGS,
            actual: segs.len(),
        });
    }
    let Some(enc) = transform::encode(segs, &[], TransformMode::S11, enable_prefilter)? else {
        return Ok(None);
    };
    let budget = 2 * segs.iter().map(|s| s.len() as u64).sum::<u64>() + STREAM_BUDGET_SLACK;
    if enc.streams.iter().map(|s| s.len() as u64).sum::<u64>() > budget {
        return Ok(None);
    }
    Ok(Some((enc.has_exceptions, enc.streams)))
}

/// Reconstruct `1..=3` Lean compacted-region segments from raw `S11` streams.
pub(crate) fn decode_s11_raw_streams(
    streams: &[Vec<u8>; NUM_STREAMS],
    seg_lens: &[usize],
    has_exceptions: bool,
) -> Result<Vec<Vec<u8>>> {
    transform::decode(streams, seg_lens, &[], TransformMode::S11, has_exceptions)
}

pub(crate) struct UnpackedPmozStreams {
    pub(crate) mode: TransformMode,
    pub(crate) has_exceptions: bool,
    pub(crate) seg_lens: Vec<usize>,
    pub(crate) streams: [Vec<u8>; NUM_STREAMS],
}

/// Encode a group of 1..=3 Lean compacted-region segments (`.olean*` or `[.ir.sig, .ir]`)
/// with optional read-only `ref_segs` into a canonical `PMOZ\x01` frame.
///
/// Returns `Ok(None)` when `segs` are not valid Lean v1/v2 compacted regions OR when
/// `enable_prefilter` is true and the O(1) structural pre-filter rejects an opaque/tiny
/// target (caller should fall back to plain zstd/raw).
///
/// Reference segments in `ref_segs` NEVER trigger the pre-filter (Red Line #1).
pub fn compress_group(
    segs: &[&[u8]],
    ref_segs: &[&[u8]],
    mode: TransformMode,
    zstd_level: i32,
    enable_prefilter: bool,
) -> Result<Option<Vec<u8>>> {
    compress_with_window(
        segs,
        ref_segs,
        mode,
        zstd_level,
        enable_prefilter,
        MAX_ZSTD_WINDOW_LOG,
    )
}

/// Decode only if every member matches independent, ordered metadata.
pub fn decompress_group_checked(
    frame: &[u8],
    mode: TransformMode,
    lengths: &[u64],
    hashes: &[blake3::Hash],
    ref_segs: &[&[u8]],
    limits: DecodeLimits,
) -> Result<Vec<Vec<u8>>> {
    if lengths.len() != hashes.len() {
        return Err(OleanzError::SegmentCountMismatch {
            expected: lengths.len(),
            actual: hashes.len(),
        });
    }
    let out = decompress_group(frame, Some(mode), Some(lengths), ref_segs, limits)?;
    if out.len() != hashes.len() || out.iter().zip(hashes).any(|(s, h)| blake3::hash(s) != *h) {
        return Err(OleanzError::HashMismatch);
    }
    Ok(out)
}

// The pack reader checks all member hashes after decoding, including fallback.
pub(crate) fn decompress_group(
    frame: &[u8],
    expected_mode: Option<TransformMode>,
    expected_seg_lens: Option<&[u64]>,
    ref_segs: &[&[u8]],
    limits: DecodeLimits,
) -> Result<Vec<Vec<u8>>> {
    check_inputs(ref_segs)?;
    let unpacked = unpack_pmoz_streams(frame, expected_mode, expected_seg_lens, limits)?;
    transform::decode(
        &unpacked.streams,
        &unpacked.seg_lens,
        ref_segs,
        unpacked.mode,
        unpacked.has_exceptions,
    )
}

#[cfg(test)]
pub(super) mod tests;
