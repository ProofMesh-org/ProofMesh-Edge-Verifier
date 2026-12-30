//! PMOZ stream directory, frame limits and compressed bodies.

use super::io_bits::{put_uleb, Cursor};
use super::{
    check_inputs, compressor, decode_zstd, encode_zstd, reserved, transform, DecodeLimits,
    OleanzError, Result, TransformMode, UnpackedPmozStreams, FLAGS_KNOWN_MASK, FLAG_HAS_EXCEPTIONS,
    FLAG_MODE_S4, MAX_COMPRESSED, MAX_GROUP_SEGS, NUM_STREAMS, PMOZ_MAGIC, PMOZ_VERSION,
    STREAM_BUDGET_SLACK,
};

pub(crate) fn compress_with_window(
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
