//! Raw zstd dictionary handling and verification of S11 base streams.

use std::io::Write;

use super::{check_order, DeltaError, DeltaLimits, Member, Result, PMD1_MAGIC};
use crate::oleanz::{decode_s11_raw_streams, unpack_pmoz_streams, TransformMode};

/// Trained zstd dictionary magic (little-endian `0xEC30A437`); raw reference streams
/// accidentally starting with these 4 bytes skip dictionary mode to avoid parser ambiguity.
const ZSTD_TRAINED_DICT_MAGIC: [u8; 4] = [0x37, 0xA4, 0x30, 0xEC];

pub(super) fn is_eligible_raw_dict(base_stream: &[u8], max_dict_bytes: usize) -> bool {
    !base_stream.is_empty()
        && base_stream.len() <= max_dict_bytes
        && !base_stream.starts_with(&ZSTD_TRAINED_DICT_MAGIC)
}

pub(super) fn compress_stream_solo(
    raw: &[u8],
    zstd_level: i32,
    window_log: u32,
) -> Result<Vec<u8>> {
    let mut enc =
        zstd::stream::write::Encoder::new(Vec::new(), zstd_level).map_err(DeltaError::Zstd)?;
    enc.window_log(window_log).map_err(DeltaError::Zstd)?;
    enc.write_all(raw).map_err(DeltaError::Zstd)?;
    enc.finish().map_err(DeltaError::Zstd)
}

pub(super) fn compress_stream_patched(
    base_dict: &[u8],
    raw: &[u8],
    zstd_level: i32,
    window_log: u32,
) -> Result<Vec<u8>> {
    let mut enc = zstd::stream::write::Encoder::with_dictionary(Vec::new(), zstd_level, base_dict)
        .map_err(DeltaError::Zstd)?;
    enc.long_distance_matching(true).map_err(DeltaError::Zstd)?;
    enc.window_log(window_log).map_err(DeltaError::Zstd)?;
    enc.write_all(raw).map_err(DeltaError::Zstd)?;
    enc.finish().map_err(DeltaError::Zstd)
}

pub(super) fn decompress_stream_bounded(
    comp: &[u8],
    base_dict: Option<&[u8]>,
    expected_len: usize,
    stream_idx: usize,
    max_window_log: u32,
) -> Result<Vec<u8>> {
    if comp.get(4).is_none_or(|flags| flags & 0x1b != 0) {
        return Err(DeltaError::Corrupt("invalid zstd flags or dictionary id"));
    }
    let dict = base_dict
        .map(zstd::dict::DecoderDictionary::try_copy)
        .transpose()
        .map_err(DeltaError::Zstd)?;
    let buf = crate::oleanz::decode_zstd_frame(comp, expected_len, max_window_log, dict.as_ref())
        .map_err(DeltaError::Zstd)?;
    if buf.len() > expected_len {
        return Err(DeltaError::DecompressionBomb {
            stream: stream_idx,
            declared: expected_len as u64,
        });
    }
    if buf.len() != expected_len {
        return Err(DeltaError::StreamLengthMismatch {
            stream: stream_idx,
            expected: expected_len,
            actual: buf.len(),
        });
    }
    Ok(buf)
}

pub(super) fn verified_streams(
    frame: &[u8],
    members: &[Member],
    limits: DeltaLimits,
) -> Result<crate::oleanz::UnpackedPmozStreams> {
    if frame.starts_with(&PMD1_MAGIC) {
        return Err(DeltaError::MultiHopDisallowed(2));
    }
    check_order(members)?;
    let lengths: Vec<_> = members.iter().map(|m| m.1).collect();
    let unpacked = unpack_pmoz_streams(
        frame,
        Some(TransformMode::S11),
        Some(&lengths),
        limits.decode_limits(),
    )?;
    let raw = decode_s11_raw_streams(
        &unpacked.streams,
        &unpacked.seg_lens,
        unpacked.has_exceptions,
    )?;
    if raw.len() != members.len()
        || raw
            .iter()
            .zip(members)
            .any(|(b, m)| b.len() as u64 != m.1 || blake3::hash(b) != m.2)
    {
        return Err(DeltaError::HashMismatch);
    }
    Ok(unpacked)
}
