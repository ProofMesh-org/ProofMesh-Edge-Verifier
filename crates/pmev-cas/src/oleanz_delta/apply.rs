//! Apply one hop and verify the decoded target members and group digest.

use super::frame::{parse_delta_frame, ParsedDelta};
use super::streams::{decompress_stream_bounded, is_eligible_raw_dict, verified_streams};
use super::{
    check_order, compute_delta_group_digest, inspect_delta_header, validate_member_inputs,
    DeltaError, DeltaLimits, FallbackReason, Member, Result, PMD1_MAGIC,
};
use crate::inflight_gate::InflightRawGate;
use crate::oleanz::{decode_s11_raw_streams, encode_s11_raw_streams, OleanzError, NUM_STREAMS};
use crate::oleanz_appendpack::{
    AppendPackError, DecodedGroup, DecodedMember, FrameCodec, GroupKind, GroupMemberInput,
    OleanzAppendPack,
};

fn apply_delta_with_base_streams(
    parsed: &ParsedDelta<'_>,
    base_streams: [Vec<u8>; NUM_STREAMS],
    limits: DeltaLimits,
) -> Result<Vec<DecodedMember>> {
    let limits = limits.bounded();
    let mut target_streams: [Vec<u8>; NUM_STREAMS] = std::array::from_fn(|_| Vec::new());
    let mut pos = 0usize;

    for (k, &(cl, ol)) in parsed.table.iter().enumerate() {
        if ol == 0 {
            continue;
        }
        let end = pos
            .checked_add(cl)
            .ok_or(DeltaError::Truncated("stream_body_offset"))?;
        let comp = parsed
            .stream_bodies
            .get(pos..end)
            .ok_or(DeltaError::Truncated("stream_body_slice"))?;
        pos = end;

        let is_patched = ((parsed.header.patched_mask >> k) & 1) != 0;
        let dict = if is_patched {
            let bs = &base_streams[k];
            if !is_eligible_raw_dict(bs, limits.max_stream_dict_bytes) {
                return Err(DeltaError::Corrupt(
                    "patched stream references empty, oversized, or magic-colliding base stream",
                ));
            }
            Some(bs.as_slice())
        } else {
            None
        };
        target_streams[k] = decompress_stream_bounded(comp, dict, ol, k, limits.max_window_log)?;
    }
    // Free all 26 `v1` stream buffers BEFORE `decode_s11_raw_streams` allocates `v2` outputs.
    drop(base_streams);

    let raw_segs = decode_s11_raw_streams(
        &target_streams,
        &parsed.seg_lens_usize,
        parsed.header.target_has_exceptions,
    )?;
    drop(target_streams);
    if raw_segs.len() != parsed.header.target_members.len() {
        return Err(DeltaError::InvalidSegmentCount(raw_segs.len()));
    }

    // Mandatory cryptographic verification of EVERY member + whole-group target digest.
    let mut verified_meta = Vec::with_capacity(raw_segs.len());
    let mut out = Vec::with_capacity(raw_segs.len());
    for (&(fk, exp_len, exp_hash), bytes) in parsed.header.target_members.iter().zip(raw_segs) {
        if bytes.len() as u64 != exp_len {
            return Err(DeltaError::Corrupt(
                "decoded target segment length mismatch",
            ));
        }
        let actual = blake3::hash(&bytes);
        if actual != exp_hash {
            return Err(DeltaError::HashMismatch);
        }
        verified_meta.push((fk, exp_len, actual));
        out.push(DecodedMember {
            file_kind: fk,
            bytes,
            hash: actual,
        });
    }
    if compute_delta_group_digest(&verified_meta) != parsed.header.target_group_blake3 {
        return Err(DeltaError::HashMismatch);
    }
    Ok(out)
}

/// Verify a standalone S11 base and use its streams without re-encoding.
pub fn apply_delta_from_pmoz_v1(
    delta_frame: &[u8],
    base_members: &[Member],
    base_pmoz_v1: &[u8],
    limits: DeltaLimits,
) -> Result<Vec<DecodedMember>> {
    let parsed = parse_delta_frame(delta_frame, limits)?;
    if base_pmoz_v1.starts_with(&PMD1_MAGIC) {
        return Err(DeltaError::MultiHopDisallowed(2));
    }
    if base_members.is_empty() || base_pmoz_v1.is_empty() {
        return Err(DeltaError::DeltaMissFallback {
            expected_base: parsed.header.base_group_blake3,
            actual_base: None,
            reason: FallbackReason::BaseMissing,
        });
    }
    check_order(base_members)?;
    let actual_base_group_blake3 = compute_delta_group_digest(base_members);
    if actual_base_group_blake3 != parsed.header.base_group_blake3 {
        return Err(DeltaError::DeltaMissFallback {
            expected_base: parsed.header.base_group_blake3,
            actual_base: Some(actual_base_group_blake3),
            reason: FallbackReason::BaseDigestMismatch,
        });
    }
    let unpacked_v1 = verified_streams(base_pmoz_v1, base_members, limits).map_err(|err| {
        if matches!(err, DeltaError::Oleanz(OleanzError::Allocation)) {
            return err;
        }
        DeltaError::DeltaMissFallback {
            expected_base: parsed.header.base_group_blake3,
            actual_base: None,
            reason: match err {
                DeltaError::Oleanz(OleanzError::ModeMismatch { .. }) => FallbackReason::BaseNotS11,
                _ => FallbackReason::BaseDigestMismatch,
            },
        }
    })?;
    apply_delta_with_base_streams(&parsed, unpacked_v1.streams, limits)
}

/// Apply a 1-hop `C2-S11` delta when `v1` is held as raw uncompressed slices in hot CAS.
pub fn apply_delta_from_raw_v1(
    delta_frame: &[u8],
    base_members: &[GroupMemberInput<'_>],
    limits: DeltaLimits,
) -> Result<Vec<DecodedMember>> {
    let parsed = parse_delta_frame(delta_frame, limits)?;
    if base_members.is_empty() {
        return Err(DeltaError::DeltaMissFallback {
            expected_base: parsed.header.base_group_blake3,
            actual_base: None,
            reason: FallbackReason::BaseMissing,
        });
    }
    let (base_meta, _) = validate_member_inputs(base_members, limits)?;
    let actual_base = compute_delta_group_digest(&base_meta);
    if actual_base != parsed.header.base_group_blake3 {
        return Err(DeltaError::DeltaMissFallback {
            expected_base: parsed.header.base_group_blake3,
            actual_base: Some(actual_base),
            reason: FallbackReason::BaseDigestMismatch,
        });
    }
    let base_slices: Vec<&[u8]> = base_members.iter().map(|m| m.bytes).collect();
    let Some((_, base_streams)) = encode_s11_raw_streams(&base_slices, false)? else {
        return Err(DeltaError::DeltaMissFallback {
            expected_base: parsed.header.base_group_blake3,
            actual_base: Some(actual_base),
            reason: FallbackReason::BaseNotS11,
        });
    };
    apply_delta_with_base_streams(&parsed, base_streams, limits)
}

/// Read just one standalone base from an AppendPack under shared admission.
pub fn apply_delta_from_appendpack(
    delta_frame: &[u8],
    v1_pack: &OleanzAppendPack,
    module: &str,
    group_kind: GroupKind,
    limits: DeltaLimits,
    gate: &InflightRawGate,
) -> Result<DecodedGroup> {
    let pack_limits = v1_pack.limits();
    let limits = DeltaLimits {
        max_group_bytes: limits.max_group_bytes.min(pack_limits.max_group_bytes),
        max_segment_bytes: limits.max_segment_bytes.min(pack_limits.max_segment_bytes),
        max_window_log: limits.max_window_log.min(pack_limits.max_window_log),
        ..limits
    };
    let header = inspect_delta_header(delta_frame, limits)?;
    crate::oleanz_appendpack::check_members(group_kind, &header.target_members)?;
    let miss = |reason| DeltaError::DeltaMissFallback {
        reason,
        expected_base: header.base_group_blake3,
        actual_base: None,
    };
    let (base, _permit) = match v1_pack.read_group_pmoz_bytes(
        module,
        group_kind,
        gate,
        header.target_total_raw,
        delta_frame.len() as u64,
    ) {
        Ok(pair) => pair,
        Err(AppendPackError::GroupNotFound { .. }) => {
            return Err(miss(FallbackReason::BaseMissing))
        }
        Err(AppendPackError::CrcMismatch { .. } | AppendPackError::HashMismatch) => {
            return Err(miss(FallbackReason::BaseDigestMismatch))
        }
        Err(err) => return Err(err.into()),
    };
    if base.frame.is_empty() {
        return Err(miss(FallbackReason::BaseNotS11));
    }
    let members = apply_delta_from_pmoz_v1(delta_frame, &base.members, &base.frame, limits)?;
    Ok(DecodedGroup {
        module: module.to_owned(),
        group_kind,
        codec: FrameCodec::OleanzS11,
        members,
        disk_bytes_read: base.disk_bytes,
        raw_bytes: header.target_total_raw,
    })
}
