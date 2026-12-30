//! Parse PMD1 metadata and validate the stream table before decompression.

use blake3::Hash;

use super::{
    check_order, compute_delta_group_digest, DeltaError, DeltaHeader, DeltaLimits, Result,
    FLAG_TARGET_HAS_EXCEPTIONS, PMD1_MAGIC, PMD1_VERSION, REQUIRED_HOP_COUNT,
};
use crate::oleanz::{MAX_GROUP_SEGS, NUM_STREAMS};
use crate::packfile::FileKind;

const FLAGS_KNOWN_MASK: u8 = FLAG_TARGET_HAS_EXCEPTIONS;
const VALID_PATCH_MASK_BITS: u32 = (1u32 << NUM_STREAMS) - 1;
const STREAM_BUDGET_SLACK: u64 = 4 * 1024 * 1024;

fn file_kind_from_u8(tag: u8) -> Result<FileKind> {
    match tag {
        0 => Ok(FileKind::Olean),
        1 => Ok(FileKind::OleanServer),
        2 => Ok(FileKind::OleanPrivate),
        3 => Ok(FileKind::Ir),
        4 => Ok(FileKind::IrSig),
        other => Err(DeltaError::InvalidFileKind(other)),
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize, what: &'static str) -> Result<&'a [u8]> {
        let (head, rest) = self
            .0
            .split_at_checked(len)
            .ok_or(DeltaError::Truncated(what))?;
        self.0 = rest;
        Ok(head)
    }

    fn array<const N: usize>(&mut self, what: &'static str) -> Result<[u8; N]> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.take(N, what)?);
        Ok(out)
    }

    fn u8(&mut self, what: &'static str) -> Result<u8> {
        Ok(self.array::<1>(what)?[0])
    }

    fn u32(&mut self, what: &'static str) -> Result<u32> {
        Ok(u32::from_le_bytes(self.array(what)?))
    }

    fn u64(&mut self, what: &'static str) -> Result<u64> {
        Ok(u64::from_le_bytes(self.array(what)?))
    }

    fn remaining(&self) -> usize {
        self.0.len()
    }
}

pub(super) struct ParsedDelta<'a> {
    pub(super) header: DeltaHeader,
    pub(super) seg_lens_usize: Vec<usize>,
    pub(super) table: [(usize, usize); NUM_STREAMS],
    pub(super) stream_bodies: &'a [u8],
}

pub(super) fn parse_delta_frame<'a>(
    frame: &'a [u8],
    limits: DeltaLimits,
) -> Result<ParsedDelta<'a>> {
    let limits = limits.bounded();
    if frame.len() as u64 > crate::packfile::MAX_LCAS_LEN {
        return Err(DeltaError::Corrupt("oversized PMD1 frame"));
    }
    let mut r = Reader(frame);
    if r.array::<4>("magic")? != PMD1_MAGIC {
        return Err(DeltaError::InvalidMagic);
    }
    let version = r.u8("version")?;
    if version != PMD1_VERSION {
        return Err(DeltaError::UnsupportedVersion(version));
    }
    let hop_count = r.u8("hop_count")?;
    if hop_count != REQUIRED_HOP_COUNT {
        return Err(DeltaError::MultiHopDisallowed(hop_count));
    }
    let flags = r.u8("flags")?;
    if flags & !FLAGS_KNOWN_MASK != 0 {
        return Err(DeltaError::InvalidFlags(flags));
    }
    let target_has_exceptions = (flags & FLAG_TARGET_HAS_EXCEPTIONS) != 0;
    let n_segs = usize::from(r.u8("n_target_segs")?);
    if n_segs == 0 || n_segs > MAX_GROUP_SEGS {
        return Err(DeltaError::InvalidSegmentCount(n_segs));
    }
    let base_group_blake3 = Hash::from_bytes(r.array::<32>("base_group_blake3")?);
    let target_group_blake3 = Hash::from_bytes(r.array::<32>("target_group_blake3")?);
    let patched_mask = r.u32("patched_mask")?;
    if patched_mask & !VALID_PATCH_MASK_BITS != 0 {
        return Err(DeltaError::InvalidPatchMask(patched_mask));
    }

    let mut target_members = Vec::with_capacity(n_segs);
    let mut seg_lens_usize = Vec::with_capacity(n_segs);
    let mut total_raw = 0u64;
    for _ in 0..n_segs {
        let fk = file_kind_from_u8(r.u8("member.file_kind")?)?;
        if target_members
            .iter()
            .any(|&(existing, _, _)| existing == fk)
        {
            return Err(DeltaError::DuplicateFileKind);
        }
        let raw_len = r.u64("member.raw_len")?;
        if raw_len == 0 || raw_len & 7 != 0 || raw_len > limits.max_segment_bytes {
            return Err(DeltaError::SegmentTooLarge {
                len: raw_len,
                limit: limits.max_segment_bytes,
            });
        }
        total_raw = total_raw
            .checked_add(raw_len)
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
        let len_usize = usize::try_from(raw_len).map_err(|_| DeltaError::SegmentTooLarge {
            len: raw_len,
            limit: usize::MAX as u64,
        })?;
        let hash = Hash::from_bytes(r.array::<32>("member.blake3")?);
        target_members.push((fk, raw_len, hash));
        seg_lens_usize.push(len_usize);
    }

    check_order(&target_members)?;
    if compute_delta_group_digest(&target_members) != target_group_blake3 {
        return Err(DeltaError::HashMismatch);
    }
    // Stream expansion budget matches `oleanz::unpack_pmoz_streams` (`2 * raw + 4 MiB`).
    let stream_budget = total_raw
        .saturating_mul(2)
        .saturating_add(STREAM_BUDGET_SLACK);
    let mut table = [(0usize, 0usize); NUM_STREAMS];
    let mut total_cl = 0usize;
    let mut total_ol = 0u64;
    for (k, slot) in table.iter_mut().enumerate() {
        let cl = usize::try_from(r.u32("stream.cl")?)
            .map_err(|_| DeltaError::Corrupt("stream cl > usize"))?;
        let ol = usize::try_from(r.u32("stream.ol")?)
            .map_err(|_| DeltaError::Corrupt("stream ol > usize"))?;
        let is_patched = ((patched_mask >> k) & 1) != 0;
        if ol == 0 {
            if cl != 0 || is_patched {
                return Err(DeltaError::Corrupt(
                    "empty stream must have cl=0 and patched_mask bit=0",
                ));
            }
        } else if cl == 0 {
            return Err(DeltaError::Corrupt("non-empty stream has cl=0"));
        }
        total_cl = total_cl
            .checked_add(cl)
            .ok_or(DeltaError::Corrupt("stream cl sum overflow"))?;
        total_ol = total_ol
            .checked_add(ol as u64)
            .ok_or(DeltaError::StreamBudgetExceeded {
                declared: u64::MAX,
                budget: stream_budget,
            })?;
        if total_ol > stream_budget {
            return Err(DeltaError::StreamBudgetExceeded {
                declared: total_ol,
                budget: stream_budget,
            });
        }
        *slot = (cl, ol);
    }

    if total_cl != r.remaining() {
        return if total_cl > r.remaining() {
            Err(DeltaError::Truncated("stream_bodies"))
        } else {
            Err(DeltaError::TrailingBytes(r.remaining() - total_cl))
        };
    }

    Ok(ParsedDelta {
        header: DeltaHeader {
            hop_count,
            target_has_exceptions,
            base_group_blake3,
            target_group_blake3,
            patched_mask,
            target_members,
            target_total_raw: total_raw,
        },
        seg_lens_usize,
        table,
        stream_bodies: r.0,
    })
}

/// Inspect a `PMD1\x01` delta header without allocating or decompressing stream payloads.
pub fn inspect_delta_header(frame: &[u8], limits: DeltaLimits) -> Result<DeltaHeader> {
    Ok(parse_delta_frame(frame, limits)?.header)
}
