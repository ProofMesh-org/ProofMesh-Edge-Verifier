//! Standalone Lean compacted-region codec. PMOZ v1 has no embedded checksum.
//! Authenticate transport bytes separately and use [`decompress_group_checked`]
//! with the ordered lengths and BLAKE3 digests from trusted metadata.

mod io_bits;
mod lean_hash;
mod olean;
mod transform;

use std::io::{self, Read};

use io_bits::{put_uleb, Cursor};
pub(crate) use transform::NUM_STREAMS;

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

pub(crate) fn unpack_pmoz_streams(
    frame: &[u8],
    expected_mode: Option<TransformMode>,
    expected_seg_lens: Option<&[u64]>,
    limits: DecodeLimits,
) -> Result<UnpackedPmozStreams> {
    if frame.len() > MAX_COMPRESSED {
        return Err(OleanzError::CorruptData("compressed frame exceeds limit"));
    }
    let limits = limits.bounded();
    let mut cur = Cursor::new(frame);
    if cur.read_exact(4, "magic")? != PMOZ_MAGIC {
        return Err(OleanzError::InvalidMagic);
    }
    let version = cur.read_u8("version")?;
    if version != PMOZ_VERSION {
        return Err(OleanzError::UnsupportedVersion(version));
    }
    let flags = cur.read_u8("flags")?;
    if flags & !FLAGS_KNOWN_MASK != 0 {
        return Err(OleanzError::InvalidFlags(flags));
    }
    let mode = if flags & FLAG_MODE_S4 != 0 {
        TransformMode::S4
    } else {
        TransformMode::S11
    };
    let has_exceptions = (flags & FLAG_HAS_EXCEPTIONS) != 0;
    if let Some(exp) = expected_mode {
        if mode != exp {
            return Err(OleanzError::ModeMismatch {
                expected: exp,
                actual: mode,
            });
        }
    }

    let n_segs = usize::from(cur.read_u8("n_segs")?);
    if n_segs == 0 || n_segs > MAX_GROUP_SEGS {
        return Err(OleanzError::SegmentCountMismatch {
            expected: MAX_GROUP_SEGS,
            actual: n_segs,
        });
    }
    if let Some(expected) = expected_seg_lens {
        if expected.len() != n_segs {
            return Err(OleanzError::SegmentCountMismatch {
                expected: expected.len(),
                actual: n_segs,
            });
        }
    }

    let mut seg_lens_usize = Vec::with_capacity(n_segs);
    let mut total_raw = 0u64;
    for i in 0..n_segs {
        let len = cur.read_uleb()?;
        if len == 0 || len & 7 != 0 {
            return Err(OleanzError::CorruptData("segment length zero or unaligned"));
        }
        if len > limits.max_segment_bytes {
            return Err(OleanzError::SegmentTooLarge {
                len,
                limit: limits.max_segment_bytes,
            });
        }
        if let Some(expected) = expected_seg_lens {
            if len != expected[i] {
                return Err(OleanzError::SegmentLenMismatch {
                    index: i,
                    expected: expected[i],
                    actual: len,
                });
            }
        }
        total_raw = total_raw
            .checked_add(len)
            .ok_or(OleanzError::GroupTooLarge {
                len: u64::MAX,
                limit: limits.max_group_bytes,
            })?;
        if total_raw > limits.max_group_bytes {
            return Err(OleanzError::GroupTooLarge {
                len: total_raw,
                limit: limits.max_group_bytes,
            });
        }
        let len_usize =
            usize::try_from(len).map_err(|_| OleanzError::CorruptData("segment len > usize"))?;
        seg_lens_usize.push(len_usize);
    }

    let stream_budget = total_raw
        .saturating_mul(2)
        .saturating_add(STREAM_BUDGET_SLACK);
    let mut table = [(0usize, 0usize); NUM_STREAMS];
    let mut total_cl = 0usize;
    let mut total_ol = 0u64;
    for slot in &mut table {
        let cl = cur.read_uleb_usize("stream.cl")?;
        let ol = cur.read_uleb_usize("stream.ol")?;
        if ol == 0 {
            if cl != 0 {
                return Err(OleanzError::CorruptData(
                    "non-zero compressed len for empty stream",
                ));
            }
        } else if cl == 0 {
            return Err(OleanzError::CorruptData(
                "zero compressed len for non-empty stream",
            ));
        }
        total_cl = total_cl
            .checked_add(cl)
            .ok_or(OleanzError::CorruptData("compressed stream size overflow"))?;
        total_ol = total_ol
            .checked_add(ol as u64)
            .ok_or(OleanzError::StreamBudgetExceeded {
                declared: u64::MAX,
                budget: stream_budget,
            })?;
        if total_ol > stream_budget {
            return Err(OleanzError::StreamBudgetExceeded {
                declared: total_ol,
                budget: stream_budget,
            });
        }
        *slot = (cl, ol);
    }

    if has_exceptions != (table[transform::STREAM_EXC_BITS].1 != 0)
        || (!has_exceptions && table[transform::STREAM_EXC_BYTES].1 != 0)
    {
        return Err(OleanzError::CorruptData("inconsistent exception flags"));
    }
    if total_cl != cur.remaining() {
        return if total_cl > cur.remaining() {
            Err(OleanzError::UnexpectedEof("stream_bodies"))
        } else {
            Err(OleanzError::TrailingBytes(cur.remaining() - total_cl))
        };
    }

    let mut streams: [Vec<u8>; NUM_STREAMS] = std::array::from_fn(|_| Vec::new());
    for (i, &(cl, ol)) in table.iter().enumerate() {
        if ol == 0 {
            continue;
        }
        let cdata = cur.read_exact(cl, "stream_body")?;
        let buf = decode_zstd(cdata, ol, limits.max_window_log)?;
        if buf.len() > ol {
            return Err(OleanzError::DecompressionBomb {
                stream: i,
                declared: ol as u64,
            });
        }
        if buf.len() != ol {
            return Err(OleanzError::StreamLengthMismatch {
                stream: i,
                expected: ol,
                actual: buf.len(),
            });
        }
        streams[i] = buf;
    }
    cur.finish()?;

    Ok(UnpackedPmozStreams {
        mode,
        has_exceptions,
        seg_lens: seg_lens_usize,
        streams,
    })
}

/// Read exactly one ordinary, dictionary-free zstd frame. Leave the extra
/// byte in the result so each caller can report its own expansion error.
pub(super) fn decode_zstd(input: &[u8], limit: usize, window: u32) -> io::Result<Vec<u8>> {
    if !input.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) || input.get(4).is_none_or(|f| f & 0x1b != 0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid zstd header or window",
        ));
    }
    decode_zstd_frame(input, limit, window, None)
}

/// Shared by PMOZ streams and singleton LCAS frames. Only LCAS may carry
/// a prepared dictionary. Return at most one byte past the signed length.
pub(crate) fn decode_zstd_frame(
    input: &[u8],
    limit: usize,
    window: u32,
    dictionary: Option<&zstd::dict::DecoderDictionary<'_>>,
) -> io::Result<Vec<u8>> {
    use zstd::stream::read::Decoder;
    use zstd::zstd_safe::{get_frame_header, FrameHeaderStatus, FrameType};

    let window = window.min(MAX_ZSTD_WINDOW_LOG);
    // Zstd may use single-pass decoding before checking the streaming
    // window limit when input and output both fit in the first call.
    match get_frame_header(input) {
        Ok(FrameHeaderStatus::Complete(header))
            if header.frameType == FrameType::ZSTD_frame
                && window >= 10
                && header.windowSize <= 1u64 << window => {}
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid zstd header or window",
            ))
        }
    }
    let mut decoder = match dictionary {
        Some(dict) => Decoder::with_prepared_dictionary(input, dict)?,
        None => Decoder::with_buffer(input)?,
    }
    .single_frame();
    decoder.window_log_max(window)?;
    let mut out = Vec::new();
    out.try_reserve_exact(limit.min(MAX_INIT_STREAM_ALLOC))
        .map_err(io::Error::other)?;
    let mut chunk = [0; 16384];
    while out.len() <= limit {
        let want = chunk.len().min(limit + 1 - out.len());
        let n = decoder.read(&mut chunk[..want])?;
        if n == 0 {
            if !decoder.into_inner().is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "extra zstd frame or trailing bytes",
                ));
            }
            break;
        }
        if out.capacity() - out.len() < n {
            let next = (limit + 1).min(out.capacity().saturating_mul(2).max(out.len() + n));
            out.try_reserve_exact(next - out.len())
                .map_err(io::Error::other)?;
        }
        out.extend_from_slice(&chunk[..n]);
    }
    Ok(out)
}

pub(super) fn encode_zstd(
    encoder: &mut zstd::bulk::Compressor<'_>,
    raw: &[u8],
) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(zstd::zstd_safe::compress_bound(raw.len()))
        .map_err(io::Error::other)?;
    encoder.compress_to_buffer(raw, &mut bytes)?;
    Ok(bytes)
}

pub(super) fn compressor(level: i32, window: u32) -> io::Result<zstd::bulk::Compressor<'static>> {
    let mut encoder = zstd::bulk::Compressor::new(level)?;
    // Preserve the default level-4 parameters and byte stream.
    if window < MAX_ZSTD_WINDOW_LOG || level > 4 {
        if window < 10 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "zstd window too small",
            ));
        }
        encoder.window_log(window.min(MAX_ZSTD_WINDOW_LOG))?;
    }
    Ok(encoder)
}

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

pub(super) fn compress_with_window(
    segs: &[&[u8]],
    ref_segs: &[&[u8]],
    mode: TransformMode,
    zstd_level: i32,
    enable_prefilter: bool,
    window: u32,
) -> Result<Option<Vec<u8>>> {
    check_inputs(segs)?;
    check_inputs(ref_segs)?;
    if segs.is_empty() {
        return Err(OleanzError::SegmentCountMismatch {
            expected: MAX_GROUP_SEGS,
            actual: segs.len(),
        });
    }
    let Some(enc) = transform::encode(segs, ref_segs, mode, enable_prefilter)? else {
        return Ok(None);
    };

    let budget = 2 * segs.iter().map(|s| s.len() as u64).sum::<u64>() + STREAM_BUDGET_SLACK;
    if enc.streams.iter().map(|s| s.len() as u64).sum::<u64>() > budget {
        return Ok(None);
    }
    let mut compressor = compressor(zstd_level, window)?;
    let mut comp_streams: Vec<Vec<u8>> = Vec::with_capacity(NUM_STREAMS);
    let mut total_body = 0usize;
    for raw in &enc.streams {
        if raw.is_empty() {
            comp_streams.push(Vec::new());
        } else {
            let c = encode_zstd(&mut compressor, raw)?;
            total_body = total_body
                .checked_add(c.len())
                .filter(|&n| n <= MAX_COMPRESSED)
                .ok_or(OleanzError::CorruptData("compressed frame exceeds limit"))?;
            comp_streams.push(c);
        }
    }

    let mut out = reserved(7 + 10 * (MAX_GROUP_SEGS + 2 * NUM_STREAMS) + total_body)?;
    out.extend_from_slice(&PMOZ_MAGIC);
    out.push(PMOZ_VERSION);
    let mut flags = 0u8;
    if mode == TransformMode::S4 {
        flags |= FLAG_MODE_S4;
    }
    if enc.has_exceptions {
        flags |= FLAG_HAS_EXCEPTIONS;
    }
    out.push(flags);
    out.push(segs.len() as u8);
    for &seg in segs {
        put_uleb(&mut out, seg.len() as u64);
    }
    for (raw, comp) in enc.streams.iter().zip(&comp_streams) {
        put_uleb(&mut out, comp.len() as u64);
        put_uleb(&mut out, raw.len() as u64);
    }
    if out.len() + total_body > MAX_COMPRESSED {
        return Err(OleanzError::CorruptData("compressed frame exceeds limit"));
    }
    for comp in &comp_streams {
        out.extend_from_slice(comp);
    }
    Ok(Some(out))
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
pub(super) mod tests {
    use super::*;
    use std::io::Write;

    /// Build a minimal valid Lean 4 v2 `.olean` compacted region with `n_ctors` linked
    /// constructor nodes plus an optional trailing `TAG_SCALAR_ARRAY` blob.
    pub(crate) fn make_synthetic_olean(
        base_addr: u64,
        n_ctors: usize,
        sarr_bytes: usize,
    ) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"olean\x02\x01"); // version=2, flags=1 (GMP)
        out.resize(80, 0);
        out.extend_from_slice(&base_addr.to_le_bytes()); // offset 80..88
        out.extend_from_slice(&0u64.to_le_bytes()); // root_ptr at 88..96 (patched below)

        let mut prev_addr = 1u64; // scalar 0
        for i in 0..n_ctors {
            let at = out.len();
            // tag=5 (Expr.app-like), nobj=2, sc_len=8 => sz = 8 + 16 + 8 = 32
            out.extend_from_slice(&0u32.to_le_bytes()); // rc = 0
            out.extend_from_slice(&32u16.to_le_bytes()); // sz = 32
            out.push(2); // nobj = 2
            out.push(5); // tag = 5
            out.extend_from_slice(&prev_addr.to_le_bytes());
            out.extend_from_slice(&(((i as u64 & 7) << 1) | 1).to_le_bytes());
            out.extend_from_slice(&((i as u64).wrapping_mul(0x9e37_79b9)).to_le_bytes());
            prev_addr = base_addr + at as u64;
        }
        if sarr_bytes > 0 {
            let at = out.len();
            out.extend_from_slice(&[0, 0, 0, 0, 1, 0, 1, 248]); // TAG_SCALAR_ARRAY, elem_sz=1
            out.extend_from_slice(&(sarr_bytes as u64).to_le_bytes());
            out.extend_from_slice(&(sarr_bytes as u64).to_le_bytes());
            for j in 0..sarr_bytes {
                out.push(((j.wrapping_mul(131) ^ (j >> 5)) & 0xff) as u8);
            }
            while out.len() & 7 != 0 {
                out.push(0);
            }
            prev_addr = base_addr + at as u64;
        }
        out[88..96].copy_from_slice(&prev_addr.to_le_bytes());
        out
    }

    #[test]
    fn roundtrip_s11_and_s4_bit_exact() {
        let base = 0x10_0000_0000u64;
        let seg0 = make_synthetic_olean(base, 1200, 0);
        let seg1 = make_synthetic_olean(base + 0x10_0000, 800, 0);
        for mode in [TransformMode::S11, TransformMode::S4] {
            let frame = compress_group(&[&seg0, &seg1], &[], mode, 3, true)
                .unwrap()
                .expect("normal olean group should not be skipped");
            assert!(frame.len() < seg0.len() + seg1.len());
            let decoded = decompress_group(
                &frame,
                Some(mode),
                Some(&[seg0.len() as u64, seg1.len() as u64]),
                &[],
                DecodeLimits::default(),
            )
            .unwrap();
            assert_eq!(decoded.len(), 2);
            assert_eq!(decoded[0], seg0);
            assert_eq!(decoded[1], seg1);
        }
    }

    #[test]
    fn prefilter_skips_sub1k_and_opaque_targets_but_never_ref_or_small_modules() {
        let base = 0x10_0000_0000u64;
        // Sub-1 KiB fragment -> pre-filter returns Ok(None).
        let tiny = make_synthetic_olean(base, 10, 0);
        assert!(tiny.len() < 1024);
        assert!(compress_group(&[&tiny], &[], TransformMode::S11, 3, true)
            .unwrap()
            .is_none());
        // Small normal module (e.g. 4 KiB, well under 16 KiB) MUST NOT be skipped!
        let small = make_synthetic_olean(base, 120, 0);
        assert!(small.len() >= 1024 && small.len() < 16 * 1024);
        let small_frame = compress_group(&[&small], &[], TransformMode::S11, 3, true)
            .unwrap()
            .expect("small normal module (1-16 KiB) must not be skipped");
        let small_out = decompress_group(
            &small_frame,
            Some(TransformMode::S11),
            Some(&[small.len() as u64]),
            &[],
            DecodeLimits::default(),
        )
        .unwrap();
        assert_eq!(small_out[0], small);

        // Giant opaque ScalarArray target ((MPZ + SARR) > 50%) -> pre-filter returns Ok(None).
        let opaque = make_synthetic_olean(base, 10, 64 * 1024);
        assert!(compress_group(&[&opaque], &[], TransformMode::S11, 3, true)
            .unwrap()
            .is_none());
        // Future Lean `.ir` format version drift -> deterministic Ok(None) fallback (no error).
        let mut drifted_ir = make_synthetic_olean(base, 200, 0);
        drifted_ir[..6].copy_from_slice(b"leanir");
        assert!(
            compress_group(&[&drifted_ir], &[], TransformMode::S11, 3, true)
                .unwrap()
                .is_none()
        );
        // Red Line #1: an opaque ScalarArray segment passed as `--ref` MUST NOT early-abort!
        let target = make_synthetic_olean(base + 0x20_0000, 1000, 0);
        let frame = compress_group(&[&target], &[&opaque], TransformMode::S11, 3, true)
            .unwrap()
            .expect("opaque --ref segment must not trigger early-abort");
        let out = decompress_group(
            &frame,
            Some(TransformMode::S11),
            Some(&[target.len() as u64]),
            &[&opaque],
            DecodeLimits::default(),
        )
        .unwrap();
        assert_eq!(out[0], target);
    }

    #[test]
    fn decompression_bomb_and_hostile_window_are_rejected_without_oom() {
        // 1. 4,600x+ zstd bomb claiming small `ol = 4096` while expanding to 32 MiB of zeroes.
        let bomb_zst = zstd::bulk::compress(&vec![0u8; 32 * 1024 * 1024], 3).unwrap();
        assert!(bomb_zst.len() < 8 * 1024);
        let mut frame = Vec::new();
        frame.extend_from_slice(&PMOZ_MAGIC);
        frame.push(PMOZ_VERSION);
        frame.push(0); // S11
        frame.push(1); // 1 segment
        put_uleb(&mut frame, 64 * 1024); // seg_len = 64 KiB
                                         // Stream 0 carries the bomb claiming ol = 4096; streams 1..26 are empty.
        put_uleb(&mut frame, bomb_zst.len() as u64);
        put_uleb(&mut frame, 4096);
        for _ in 1..NUM_STREAMS {
            put_uleb(&mut frame, 0);
            put_uleb(&mut frame, 0);
        }
        frame.extend_from_slice(&bomb_zst);
        let err = decompress_group(
            &frame,
            Some(TransformMode::S11),
            Some(&[64 * 1024]),
            &[],
            DecodeLimits::default(),
        )
        .unwrap_err();
        assert!(matches!(
            err,
            OleanzError::DecompressionBomb { stream: 0, .. }
        ));

        // 2. Forged huge `ol` exceeding stream budget (rejected before zstd allocates).
        let mut budget_frame = Vec::new();
        budget_frame.extend_from_slice(&PMOZ_MAGIC);
        budget_frame.push(PMOZ_VERSION);
        budget_frame.push(0);
        budget_frame.push(1);
        put_uleb(&mut budget_frame, 64 * 1024);
        put_uleb(&mut budget_frame, bomb_zst.len() as u64);
        put_uleb(&mut budget_frame, 32 * 1024 * 1024); // > 2*64K + 4M budget
        for _ in 1..NUM_STREAMS {
            put_uleb(&mut budget_frame, 0);
            put_uleb(&mut budget_frame, 0);
        }
        budget_frame.extend_from_slice(&bomb_zst);
        let err = decompress_group(
            &budget_frame,
            Some(TransformMode::S11),
            Some(&[64 * 1024]),
            &[],
            DecodeLimits::default(),
        )
        .unwrap_err();
        assert!(matches!(err, OleanzError::StreamBudgetExceeded { .. }));

        // 3. Hostile zstd window_log = 27 (> MAX_ZSTD_WINDOW_LOG = 24).
        let plain = vec![0x42u8; 4096];
        let mut enc = zstd::stream::write::Encoder::new(Vec::new(), 3).unwrap();
        enc.window_log(27).unwrap();
        enc.write_all(&plain).unwrap();
        let hostile_win = enc.finish().unwrap();
        let mut win_frame = Vec::new();
        win_frame.extend_from_slice(&PMOZ_MAGIC);
        win_frame.push(PMOZ_VERSION);
        win_frame.push(0);
        win_frame.push(1);
        put_uleb(&mut win_frame, 64 * 1024);
        put_uleb(&mut win_frame, hostile_win.len() as u64);
        put_uleb(&mut win_frame, plain.len() as u64);
        for _ in 1..NUM_STREAMS {
            put_uleb(&mut win_frame, 0);
            put_uleb(&mut win_frame, 0);
        }
        win_frame.extend_from_slice(&hostile_win);
        let err = decompress_group(
            &win_frame,
            Some(TransformMode::S11),
            Some(&[64 * 1024]),
            &[],
            DecodeLimits::default(),
        )
        .unwrap_err();
        assert!(matches!(err, OleanzError::Zstd(_)));

        // 4. Declared orig_len exceeding configurable `DecodeLimits::max_segment_bytes`.
        let small_limits = DecodeLimits {
            max_segment_bytes: 32 * 1024,
            max_group_bytes: 64 * 1024,
            max_window_log: MAX_ZSTD_WINDOW_LOG,
        };
        let err = decompress_group(&frame, None, None, &[], small_limits).unwrap_err();
        assert!(matches!(err, OleanzError::SegmentTooLarge { .. }));
    }

    #[test]
    fn target_thresholds_and_mpz_prefixes() {
        assert!(transform::skip_target(1023, 0));
        assert!(!transform::skip_target(1024, 512));
        assert!(transform::skip_target(1024, 513));
        let base = 0x10_0000_0000u64;
        let half = make_synthetic_olean(base, 13, 488);
        let over = make_synthetic_olean(base, 13, 496);
        assert_eq!(half.len(), 1024);
        for mode in [TransformMode::S4, TransformMode::S11] {
            assert!(compress_group(&[&half], &[], mode, 4, true)
                .unwrap()
                .is_some());
            assert!(compress_group(&[&over], &[], mode, 4, true)
                .unwrap()
                .is_none());
            for gmp in [true, false] {
                let mut s = make_synthetic_olean(base, 40, 0);
                s[6] = u8::from(gmp);
                let at = s.len();
                let prefix = if gmp { 24 } else { 32 };
                s.extend([0, 0, 0, 0, prefix + 8, 0, 0, 250]);
                if gmp {
                    s.extend([1, 0, 0, 0, 1, 0, 0, 0]);
                } else {
                    s.extend(0u64.to_le_bytes());
                    s.extend(2u64.to_le_bytes());
                }
                s.extend((base + at as u64 + u64::from(prefix)).to_le_bytes());
                s.extend(42u64.to_le_bytes());
                let frame = compress_group(&[&s], &[], mode, 4, true).unwrap().unwrap();
                assert_eq!(frame[5] & FLAG_HAS_EXCEPTIONS, 0);
                let out = decompress_group_checked(
                    &frame,
                    mode,
                    &[s.len() as u64],
                    &[blake3::hash(&s)],
                    &[],
                    DecodeLimits::default(),
                )
                .unwrap();
                assert_eq!(out[0], s);
            }
        }
    }

    #[test]
    fn reject_unused_columns_and_nonzero_bit_padding() {
        let mode = TransformMode::S11;
        let raw = make_synthetic_olean(0x10_0000_0000, 33, 0);
        let enc = transform::encode(&[&raw], &[], mode, true)
            .unwrap()
            .unwrap();
        for i in 0..NUM_STREAMS {
            let mut streams = enc.streams.clone();
            streams[i].push(0);
            assert!(
                transform::decode(&streams, &[raw.len()], &[], mode, false).is_err(),
                "stream {i}"
            );
        }
        let mut streams = enc.streams;
        *streams[transform::STREAM_SHARED_BITS].last_mut().unwrap() |= 128;
        assert!(transform::decode(&streams, &[raw.len()], &[], mode, false).is_err());
    }

    #[test]
    fn canonical_lengths_and_absolute_group_limit() {
        for n in [0, 1, 127, 128, 16383, 16384, u64::MAX] {
            let mut bytes = Vec::new();
            put_uleb(&mut bytes, n);
            assert_eq!(Cursor::new(&bytes).read_uleb().unwrap(), n);
            *bytes.last_mut().unwrap() |= 128;
            bytes.push(0);
            assert!(Cursor::new(&bytes).read_uleb().is_err());
        }
        let mut frame = b"PMOZ\x01\x00\x02".to_vec();
        put_uleb(&mut frame, MAX_GROUP_RAW_LEN);
        put_uleb(&mut frame, 8);
        let limits = DecodeLimits {
            max_segment_bytes: u64::MAX,
            max_group_bytes: u64::MAX,
            max_window_log: 31,
        };
        assert!(matches!(
            decompress_group(&frame, None, None, &[], limits),
            Err(OleanzError::GroupTooLarge { .. })
        ));
        assert!(matches!(
            decompress_group_checked(&frame, TransformMode::S11, &[8, 8], &[], &[], limits),
            Err(OleanzError::SegmentCountMismatch { .. })
        ));
    }
}
