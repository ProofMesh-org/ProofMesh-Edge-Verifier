//! Build PMD1 frames from raw or cached S11 bases.

use blake3::Hash;

use super::streams::{
    compress_stream_patched, compress_stream_solo, is_eligible_raw_dict, verified_streams,
};
use super::{
    compute_delta_group_digest, file_kind_to_u8, validate_member_inputs, DeltaEncodeStats,
    DeltaError, DeltaLimits, Member, Result, FLAG_TARGET_HAS_EXCEPTIONS, PMD1_MAGIC, PMD1_VERSION,
    REQUIRED_HOP_COUNT,
};
use crate::oleanz::{encode_s11_raw_streams, MAX_ZSTD_WINDOW_LOG, NUM_STREAMS};
use crate::oleanz_appendpack::GroupMemberInput;
use crate::packfile::FileKind;

struct DeltaEncodeTarget<'a> {
    meta: &'a [(FileKind, u64, Hash)],
    total_raw: u64,
    has_exceptions: bool,
    streams: &'a [Vec<u8>; NUM_STREAMS],
}

fn encode_delta_streams(
    base_group_blake3: Hash,
    base_streams: &[Vec<u8>; NUM_STREAMS],
    target: DeltaEncodeTarget<'_>,
    zstd_level: i32,
    limits: DeltaLimits,
) -> Result<(Vec<u8>, DeltaEncodeStats)> {
    let limits = limits.bounded();
    let target_meta = target.meta;
    let target_total_raw = target.total_raw;
    let target_has_exceptions = target.has_exceptions;
    let target_streams = target.streams;
    let target_group_blake3 = compute_delta_group_digest(target_meta);
    let window_log = limits.max_window_log.min(MAX_ZSTD_WINDOW_LOG);

    let mut comp_streams: [Vec<u8>; NUM_STREAMS] = std::array::from_fn(|_| Vec::new());
    let mut patched_mask = 0u32;
    let mut total_body = 0usize;

    for k in 0..NUM_STREAMS {
        let raw = &target_streams[k];
        if raw.is_empty() {
            continue;
        }
        let solo = compress_stream_solo(raw, zstd_level, window_log)?;
        let chosen = if is_eligible_raw_dict(&base_streams[k], limits.max_stream_dict_bytes) {
            let pat = compress_stream_patched(&base_streams[k], raw, zstd_level, window_log)?;
            if pat.len() < solo.len() {
                patched_mask |= 1u32 << k;
                pat
            } else {
                solo
            }
        } else {
            solo
        };
        total_body = total_body.saturating_add(chosen.len());
        comp_streams[k] = chosen;
    }

    let hdr_cap = 4 + 4 + 64 + 4 + target_meta.len() * 41 + NUM_STREAMS * 8;
    if hdr_cap + total_body > crate::packfile::MAX_LCAS_LEN as usize {
        return Err(DeltaError::Corrupt("oversized PMD1 frame"));
    }
    let mut out = crate::oleanz::reserved(hdr_cap + total_body)?;
    out.extend_from_slice(&PMD1_MAGIC);
    out.push(PMD1_VERSION);
    out.push(REQUIRED_HOP_COUNT);
    out.push(if target_has_exceptions {
        FLAG_TARGET_HAS_EXCEPTIONS
    } else {
        0
    });
    out.push(target_meta.len() as u8);
    out.extend_from_slice(base_group_blake3.as_bytes());
    out.extend_from_slice(target_group_blake3.as_bytes());
    out.extend_from_slice(&patched_mask.to_le_bytes());

    for &(fk, raw_len, hash) in target_meta {
        out.push(file_kind_to_u8(fk));
        out.extend_from_slice(&raw_len.to_le_bytes());
        out.extend_from_slice(hash.as_bytes());
    }
    for k in 0..NUM_STREAMS {
        let cl = u32::try_from(comp_streams[k].len())
            .map_err(|_| DeltaError::Corrupt("compressed stream exceeds u32"))?;
        let ol = u32::try_from(target_streams[k].len())
            .map_err(|_| DeltaError::Corrupt("raw stream exceeds u32"))?;
        out.extend_from_slice(&cl.to_le_bytes());
        out.extend_from_slice(&ol.to_le_bytes());
    }
    for c in &comp_streams {
        out.extend_from_slice(c);
    }

    let stats = DeltaEncodeStats {
        delta_bytes: out.len(),
        target_raw_bytes: target_total_raw,
        patched_streams: patched_mask.count_ones(),
        base_group_blake3,
        target_group_blake3,
    };
    Ok((out, stats))
}

/// Encode a strict 1-hop `C2-S11` delta (`v1 -> v2`) from raw `v1` and `v2` module-group slices.
///
/// Returns `Ok(None)` when `v1` or `v2` is rejected by the O(1) structural pre-filter
/// (`(MPZ + SARR) > 50% || raw < 1024`) or is not a valid Lean compacted region; callers
/// should then publish a standalone `OleanzAppendPack` group frame instead.
pub fn encode_delta_from_raw(
    base_members: &[GroupMemberInput<'_>],
    target_members: &[GroupMemberInput<'_>],
    zstd_level: i32,
    limits: DeltaLimits,
) -> Result<Option<(Vec<u8>, DeltaEncodeStats)>> {
    let (base_meta, _) = validate_member_inputs(base_members, limits)?;
    let (target_meta, target_total_raw) = validate_member_inputs(target_members, limits)?;
    let base_slices: Vec<&[u8]> = base_members.iter().map(|m| m.bytes).collect();
    let target_slices: Vec<&[u8]> = target_members.iter().map(|m| m.bytes).collect();

    // Base segments NEVER trigger pre-filter early-abort (Red Line #1); target does.
    let Some((_, base_streams)) = encode_s11_raw_streams(&base_slices, false)? else {
        return Ok(None);
    };
    let Some((target_has_exc, target_streams)) = encode_s11_raw_streams(&target_slices, true)?
    else {
        return Ok(None);
    };
    let base_group_blake3 = compute_delta_group_digest(&base_meta);
    let encoded = encode_delta_streams(
        base_group_blake3,
        &base_streams,
        DeltaEncodeTarget {
            meta: &target_meta,
            total_raw: target_total_raw,
            has_exceptions: target_has_exc,
            streams: &target_streams,
        },
        zstd_level,
        limits,
    )?;
    Ok(Some(encoded))
}

/// Encode a strict 1-hop C2-S11 delta directly from a cached `v1` `PMOZ\x01`
/// (`OleanZ S11`) frame WITHOUT running `transform::encode(v1)`.
pub fn encode_delta_from_pmoz_v1(
    base_members: &[Member],
    base_pmoz_v1: &[u8],
    target_members: &[GroupMemberInput<'_>],
    zstd_level: i32,
    limits: DeltaLimits,
) -> Result<Option<(Vec<u8>, DeltaEncodeStats)>> {
    let (target_meta, target_total_raw) = validate_member_inputs(target_members, limits)?;
    let target_slices: Vec<&[u8]> = target_members.iter().map(|m| m.bytes).collect();
    let unpacked_v1 = verified_streams(base_pmoz_v1, base_members, limits)?;
    let base_group_blake3 = compute_delta_group_digest(base_members);
    let Some((target_has_exc, target_streams)) = encode_s11_raw_streams(&target_slices, true)?
    else {
        return Ok(None);
    };
    let encoded = encode_delta_streams(
        base_group_blake3,
        &unpacked_v1.streams,
        DeltaEncodeTarget {
            meta: &target_meta,
            total_raw: target_total_raw,
            has_exceptions: target_has_exc,
            streams: &target_streams,
        },
        zstd_level,
        limits,
    )?;
    Ok(Some(encoded))
}
