//! Read, verify and hydrate individual pack frames.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::PoisonError;

use blake3::Hash;

use super::file::{buffer, read_bytes, read_exact_at};
use super::frame::{parse_group_envelope, parse_pmpl_header, ParsedGroupEnvelope};
use super::index::GroupLoc;
use super::{
    compute_group_key_hash, crc32_ieee, AppendPackError, DecodedGroup, DecodedMember, FrameCodec,
    GroupKind, OleanzAppendPack, Result, VerifiedPmozGroup, FRAME_FLAG_LEGACY_ZSTD,
    FRAME_HEADER_LEN,
};
use crate::inflight_gate::{GateError, InflightRawGate};
use crate::local_store::{LocalStore, Pinned};
use crate::oleanz::{decode_zstd, decompress_group, TransformMode};

/// Bounded streaming zstd decompress with hard `window_log_max` and `.take(limit + 1)` bomb guard.
pub(super) fn decompress_zstd_bounded(
    compressed: &[u8],
    expected_len: Option<u64>,
    max_len: u64,
    max_window_log: u32,
) -> Result<Vec<u8>> {
    let cap_limit = match expected_len {
        Some(exp) => {
            if exp > max_len {
                return Err(AppendPackError::GroupTooLarge {
                    len: exp,
                    limit: max_len,
                });
            }
            exp
        }
        None => max_len,
    };
    let out = decode_zstd(compressed, cap_limit as usize, max_window_log)
        .map_err(AppendPackError::Zstd)?;
    if (out.len() as u64) > cap_limit {
        return Err(AppendPackError::DecompressionBomb { limit: cap_limit });
    }
    if let Some(exp) = expected_len {
        if out.len() as u64 != exp {
            return Err(AppendPackError::LengthMismatch {
                expected: exp,
                actual: out.len() as u64,
            });
        }
    }
    Ok(out)
}

impl OleanzAppendPack {
    /// Decode and check the embedded hashes of one module family
    /// from local data. Only that frame is read.
    pub fn read_module_group(&self, module: &str, group_kind: GroupKind) -> Result<DecodedGroup> {
        self.read_group(module, group_kind, None)
    }

    /// Also bind module, family, count, ordered kinds, lengths and hashes to
    /// the original writer's trusted [`AppendStats::key`](super::AppendStats::key).
    pub fn read_module_group_verified(
        &self,
        module: &str,
        kind: GroupKind,
        expected: Hash,
    ) -> Result<DecodedGroup> {
        self.read_group(module, kind, Some(expected))
    }

    fn read_group(
        &self,
        module: &str,
        kind: GroupKind,
        expected: Option<Hash>,
    ) -> Result<DecodedGroup> {
        let loc = self.group_location(module, kind)?;
        self.decode_group_at(module, &loc, expected)
    }

    fn group_location(&self, module: &str, kind: GroupKind) -> Result<GroupLoc> {
        self.index
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .modules
            .get(module)
            .and_then(|v| v.iter().find(|g| g.group_kind == kind))
            .cloned()
            .ok_or_else(|| AppendPackError::GroupNotFound {
                module: module.to_owned(),
                group_kind: kind,
            })
    }

    /// Materialize one authenticated group, holding admission through the
    /// final publication. Distributed callers must first use open_verified
    /// with the trusted index digest, then supply the independent group key.
    pub fn hydrate_into_local_store(
        &self,
        module: &str,
        kind: GroupKind,
        expected: Hash,
        store: &LocalStore,
        gate: &InflightRawGate,
        cancel: &AtomicBool,
    ) -> Result<Vec<Pinned>> {
        let loc = self.group_location(module, kind)?;
        let _permit = gate.materialize(loc.raw_bytes, u64::from(loc.comp_len), true, cancel)?;
        let decoded = self.decode_group_at(module, &loc, Some(expected))?;
        decoded
            .members
            .into_iter()
            .map(|member| {
                if cancel.load(Ordering::Relaxed) {
                    return Err(GateError::Cancelled.into());
                }
                // A same-length hot hit can have changed since the previous
                // read. Check the pinned generation before reusing it.
                if let Some(pin) = store.get_verified(&member.hash)? {
                    return Ok(pin);
                }
                Ok(store.put_bytes(member.hash, &member.bytes)?)
            })
            .collect()
    }

    /// Decode and check the embedded hashes of all groups belonging to `module`
    /// (typically its `.olean*` group + `.ir*` group).
    pub fn read_module(&self, module: &str) -> Result<Vec<DecodedGroup>> {
        let locs = {
            let idx = self.index.read().unwrap_or_else(PoisonError::into_inner);
            idx.modules
                .get(module)
                .cloned()
                .ok_or_else(|| AppendPackError::ModuleNotFound(module.to_owned()))?
        };
        let mut out = Vec::with_capacity(locs.len());
        for loc in &locs {
            out.push(self.decode_group_at(module, loc, None)?);
        }
        Ok(out)
    }

    /// O(1) positioned read of a legacy `PMPL` (`flags = 0x00`) frame by its 32-byte key.
    pub fn read_legacy_blob(&self, key_hash: &[u8; 32]) -> Result<Vec<u8>> {
        let loc = {
            let idx = self.index.read().unwrap_or_else(PoisonError::into_inner);
            idx.legacy_blobs
                .get(key_hash)
                .copied()
                .ok_or(AppendPackError::LegacyBlobNotFound)?
        };
        let (key, body) =
            self.read_frame(loc.frame_offset, loc.comp_len, FrameCodec::LegacyZstd)?;
        if &key != key_hash {
            return Err(AppendPackError::HashMismatch);
        }
        let raw = decompress_zstd_bounded(
            &body,
            None,
            self.limits.max_segment_bytes,
            self.limits.max_window_log,
        )?;
        if raw.is_empty() || blake3::hash(&raw).as_bytes() != key_hash {
            return Err(AppendPackError::HashMismatch);
        }
        self.check_read()?;
        Ok(raw)
    }

    // Cross-check the fixed header before allocating the indexed body.
    fn read_frame(&self, offset: u64, len: u32, codec: FrameCodec) -> Result<([u8; 32], Vec<u8>)> {
        self.check_read()?;
        let mut hdr = [0; FRAME_HEADER_LEN];
        read_exact_at(&self.read_file, offset, &mut hdr)?;
        let (key, actual_codec, comp_len, expected) = parse_pmpl_header(&hdr, self.limits)?;
        if actual_codec != codec || len != comp_len {
            return Err(AppendPackError::InvalidFlags(actual_codec.to_flag()));
        }
        let body_offset = offset
            .checked_add(FRAME_HEADER_LEN as u64)
            .ok_or(AppendPackError::Truncated("frame offset"))?;
        let body = read_bytes(&self.read_file, body_offset, len as usize)?;
        let actual = crc32_ieee(&[&hdr[4..44], &body]);
        if expected != actual {
            return Err(AppendPackError::CrcMismatch { expected, actual });
        }
        Ok((key, body))
    }

    fn checked_envelope<'a>(
        &self,
        expected_module: &str,
        loc: &GroupLoc,
        trusted: Option<Hash>,
        hdr_key: [u8; 32],
        body: &'a [u8],
    ) -> Result<ParsedGroupEnvelope<'a>> {
        let env = parse_group_envelope(body, self.limits)?;
        // Enforce index-vs-frame module, group_kind, and raw_bytes consistency BEFORE decoding
        // so a forged footer cannot alias another module's frame or understate raw size.
        if env.module != expected_module || env.group_kind != loc.group_kind {
            return Err(AppendPackError::InvalidMetadata(
                "frame envelope module or group_kind does not match index entry",
            ));
        }
        if env.total_raw != loc.raw_bytes {
            return Err(AppendPackError::LengthMismatch {
                expected: loc.raw_bytes,
                actual: env.total_raw,
            });
        }
        let expected_key = compute_group_key_hash(&env.module, env.group_kind, &env.members);
        if hdr_key != expected_key || trusted.is_some_and(|h| h.as_bytes() != &hdr_key) {
            return Err(AppendPackError::HashMismatch);
        }

        Ok(env)
    }

    // A delta never resolves a base through another delta. Read an indexed
    // standalone frame only. The caller verifies all decoded member hashes.
    pub(crate) fn read_group_pmoz_bytes<'a>(
        &self,
        module: &str,
        kind: GroupKind,
        gate: &'a InflightRawGate,
        target: u64,
        delta_len: u64,
    ) -> Result<(
        VerifiedPmozGroup,
        crate::inflight_gate::InflightRawPermit<'a>,
    )> {
        let loc = self.group_location(module, kind)?;
        let permit = gate.materialize(
            loc.raw_bytes.saturating_add(target),
            u64::from(loc.comp_len) + delta_len + (32 << 20),
            true,
            &AtomicBool::new(false),
        )?;
        let (key, mut body) = self.read_frame(loc.frame_offset, loc.comp_len, loc.codec)?;
        let env = self.checked_envelope(module, &loc, None, key, &body)?;
        let disk_bytes = (FRAME_HEADER_LEN + body.len()) as u64;
        let start = body.len() - env.codec_body.len();
        let members = env.members;
        if loc.codec == FrameCodec::OleanzS11 {
            body.drain(..start);
        } else {
            body.clear();
        }
        self.check_read()?;
        Ok((
            VerifiedPmozGroup {
                members,
                frame: body,
                disk_bytes,
            },
            permit,
        ))
    }

    fn decode_group_at(
        &self,
        expected_module: &str,
        loc: &GroupLoc,
        trusted: Option<Hash>,
    ) -> Result<DecodedGroup> {
        let (hdr_key, body) = self.read_frame(loc.frame_offset, loc.comp_len, loc.codec)?;
        let disk_bytes_read = (FRAME_HEADER_LEN + body.len()) as u64;
        let codec = loc.codec;
        let env = self.checked_envelope(expected_module, loc, trusted, hdr_key, &body)?;
        let expected_lens: Vec<u64> = env.members.iter().map(|m| m.1).collect();
        let decoded_segs: Vec<Vec<u8>> = match codec {
            FrameCodec::OleanzS4 => decompress_group(
                env.codec_body,
                Some(TransformMode::S4),
                Some(&expected_lens),
                &[],
                self.limits.decode_limits(),
            )?,
            FrameCodec::OleanzS11 => decompress_group(
                env.codec_body,
                Some(TransformMode::S11),
                Some(&expected_lens),
                &[],
                self.limits.decode_limits(),
            )?,
            FrameCodec::RawFallbackGroup => {
                let cat = decompress_zstd_bounded(
                    env.codec_body,
                    Some(env.total_raw),
                    self.limits.max_group_bytes,
                    self.limits.max_window_log,
                )?;
                let mut segs = Vec::with_capacity(env.members.len());
                let mut pos = 0usize;
                for &(_, raw_len, _) in &env.members {
                    let len =
                        usize::try_from(raw_len).map_err(|_| AppendPackError::SegmentTooLarge {
                            len: raw_len,
                            limit: usize::MAX as u64,
                        })?;
                    let slice = cat
                        .get(pos..pos.saturating_add(len))
                        .ok_or(AppendPackError::Truncated("fallback_segment_slice"))?;
                    let mut member = buffer(len)?;
                    member.extend_from_slice(slice);
                    segs.push(member);
                    pos += len;
                }
                segs
            }
            FrameCodec::LegacyZstd => {
                return Err(AppendPackError::InvalidFlags(FRAME_FLAG_LEGACY_ZSTD));
            }
        };

        if decoded_segs.len() != env.members.len() {
            return Err(AppendPackError::InvalidMemberCount(decoded_segs.len()));
        }

        // Mandatory per-member BLAKE3-256 verification (cannot be disabled).
        let mut members = Vec::with_capacity(decoded_segs.len());
        for ((fk, exp_len, exp_hash), bytes) in env.members.into_iter().zip(decoded_segs) {
            if bytes.len() as u64 != exp_len {
                return Err(AppendPackError::LengthMismatch {
                    expected: exp_len,
                    actual: bytes.len() as u64,
                });
            }
            if blake3::hash(&bytes) != exp_hash {
                return Err(AppendPackError::HashMismatch);
            }
            members.push(DecodedMember {
                file_kind: fk,
                bytes,
                hash: exp_hash,
            });
        }

        self.check_read()?;
        Ok(DecodedGroup {
            module: env.module,
            group_kind: env.group_kind,
            codec,
            members,
            disk_bytes_read,
            raw_bytes: env.total_raw,
        })
    }
}
