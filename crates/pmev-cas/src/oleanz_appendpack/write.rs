//! Append module groups and legacy frames, then seal the pack.

use std::io::Write;
use std::sync::PoisonError;

use blake3::Hash;

use super::file::buffer;
use super::frame::{build_pmpl_header, encode_group_envelope};
use super::index::{index_digest, GroupLoc, LegacyLoc};
use super::{
    check_members, compute_group_key_hash, AppendPackError, AppendStats, FrameCodec, GroupKind,
    GroupMemberInput, OleanzAppendPack, Result, DEFAULT_OLEANZ_ZSTD_LEVEL, FRAME_FLAG_LEGACY_ZSTD,
    FRAME_HEADER_LEN, MAX_MODULE_NAME_BYTES, TRAILER_LEN, TRAILER_MAGIC,
};
use crate::oleanz::{compress_with_window, compressor, encode_zstd, TransformMode, MAX_GROUP_SEGS};
use crate::packfile::FileKind;

impl OleanzAppendPack {
    /// Append a Per-Module `OleanzModuleGroup` using the default (`S4`, `zstd -4`).
    pub fn append_module_group_default(
        &self,
        module: &str,
        group_kind: GroupKind,
        members: &[GroupMemberInput<'_>],
    ) -> Result<AppendStats> {
        self.append_module_group(
            module,
            group_kind,
            members,
            TransformMode::S4,
            DEFAULT_OLEANZ_ZSTD_LEVEL,
        )
    }

    /// Encode and append a Per-Module `OleanzModuleGroup` (`1..=3` parts) directly into the
    /// `AppendPack` data stream, recording its exact offset/length index for O(1) reads.
    ///
    /// Applies the O(1) `(MPZ + SARR) > 50% || raw < 1024` structural pre-filter and falls
    /// back seamlessly to bounded `zstd` (`RawFallbackGroup`) when non-Lean or smaller.
    pub fn append_module_group(
        &self,
        module: &str,
        group_kind: GroupKind,
        members: &[GroupMemberInput<'_>],
        mode: TransformMode,
        zstd_level: i32,
    ) -> Result<AppendStats> {
        let writer_mu = self.writer.as_ref().ok_or(AppendPackError::ReadOnly)?;
        if module.is_empty() || module.len() > MAX_MODULE_NAME_BYTES {
            return Err(AppendPackError::InvalidMetadata("bad module name length"));
        }
        if members.is_empty() || members.len() > MAX_GROUP_SEGS {
            return Err(AppendPackError::InvalidMemberCount(members.len()));
        }

        let mut slices: Vec<&[u8]> = Vec::with_capacity(members.len());
        let mut member_meta: Vec<(FileKind, u64, Hash)> = Vec::with_capacity(members.len());
        let mut total_raw = 0u64;
        for m in members {
            let len = m.bytes.len() as u64;
            if len > self.limits.max_segment_bytes {
                return Err(AppendPackError::SegmentTooLarge {
                    len,
                    limit: self.limits.max_segment_bytes,
                });
            }
            total_raw = total_raw
                .checked_add(len)
                .ok_or(AppendPackError::GroupTooLarge {
                    len: u64::MAX,
                    limit: self.limits.max_group_bytes,
                })?;
            if total_raw > self.limits.max_group_bytes {
                return Err(AppendPackError::GroupTooLarge {
                    len: total_raw,
                    limit: self.limits.max_group_bytes,
                });
            }
            slices.push(m.bytes);
            member_meta.push((m.file_kind, len, blake3::hash(m.bytes)));
        }

        check_members(group_kind, &member_meta)?;
        let (codec, codec_body) = if let Some(frame) = compress_with_window(
            &slices,
            &[],
            mode,
            zstd_level,
            true,
            self.limits.max_window_log,
        )? {
            let codec = match mode {
                TransformMode::S4 => FrameCodec::OleanzS4,
                TransformMode::S11 => FrameCodec::OleanzS11,
            };
            (codec, frame)
        } else {
            let mut cat = buffer(total_raw as usize)?;
            for s in slices {
                cat.extend_from_slice(s);
            }
            let mut comp = compressor(zstd_level, self.limits.max_window_log)
                .map_err(AppendPackError::Zstd)?;
            (
                FrameCodec::RawFallbackGroup,
                encode_zstd(&mut comp, &cat).map_err(AppendPackError::Zstd)?,
            )
        };

        let payload_len = (9 + module.len() + 41 * member_meta.len() + codec_body.len()) as u64;
        if payload_len > self.limits.max_frame_bytes {
            return Err(AppendPackError::FrameTooLarge {
                len: payload_len,
                limit: self.limits.max_frame_bytes,
            });
        }
        let payload = encode_group_envelope(module, group_kind, &member_meta, &codec_body)?;
        let key_hash = compute_group_key_hash(module, group_kind, &member_meta);
        let hdr = build_pmpl_header(&key_hash, codec.to_flag(), &payload)?;
        let comp_len = payload.len() as u32;
        let frame_bytes = (FRAME_HEADER_LEN + payload.len()) as u64;

        let frame_offset = {
            let mut w = writer_mu.lock().unwrap_or_else(PoisonError::into_inner);
            let mut idx = self.index.write().unwrap_or_else(PoisonError::into_inner);
            if idx.sealed {
                return Err(AppendPackError::PackSealed);
            }
            let added = idx.check_insert(Some((module, group_kind)), &key_hash, self.limits)?;
            let off = w.append(&self.path, &hdr, &payload)?;
            idx.records_bytes += added;
            idx.insert_group(
                module.to_owned(),
                GroupLoc {
                    group_kind,
                    codec,
                    frame_offset: off,
                    comp_len,
                    raw_bytes: total_raw,
                },
            );
            idx.file_bytes = w.write_offset;
            off
        };

        Ok(AppendStats {
            key: Hash::from_bytes(key_hash),
            frame_offset,
            frame_bytes,
            raw_bytes: total_raw,
            codec,
        })
    }

    /// Append a legacy `PMPL` (`flags = 0x00`) single-blob `zstd` frame.
    pub fn append_legacy_zstd_frame(
        &self,
        key_hash: [u8; 32],
        raw: &[u8],
        zstd_level: i32,
    ) -> Result<AppendStats> {
        let writer_mu = self.writer.as_ref().ok_or(AppendPackError::ReadOnly)?;
        let raw_len = raw.len() as u64;
        if raw_len > self.limits.max_segment_bytes {
            return Err(AppendPackError::SegmentTooLarge {
                len: raw_len,
                limit: self.limits.max_segment_bytes,
            });
        }
        if raw.is_empty() || blake3::hash(raw).as_bytes() != &key_hash {
            return Err(AppendPackError::HashMismatch);
        }
        let mut comp =
            compressor(zstd_level, self.limits.max_window_log).map_err(AppendPackError::Zstd)?;
        let payload = encode_zstd(&mut comp, raw).map_err(AppendPackError::Zstd)?;
        if payload.len() as u64 > self.limits.max_frame_bytes {
            return Err(AppendPackError::FrameTooLarge {
                len: payload.len() as u64,
                limit: self.limits.max_frame_bytes,
            });
        }
        let hdr = build_pmpl_header(&key_hash, FRAME_FLAG_LEGACY_ZSTD, &payload)?;
        let comp_len = payload.len() as u32;
        let frame_bytes = (FRAME_HEADER_LEN + payload.len()) as u64;

        let frame_offset = {
            let mut w = writer_mu.lock().unwrap_or_else(PoisonError::into_inner);
            let mut idx = self.index.write().unwrap_or_else(PoisonError::into_inner);
            if idx.sealed {
                return Err(AppendPackError::PackSealed);
            }
            let added = idx.check_insert(None, &key_hash, self.limits)?;
            let off = w.append(&self.path, &hdr, &payload)?;
            idx.records_bytes += added;
            idx.insert_legacy(
                key_hash,
                LegacyLoc {
                    frame_offset: off,
                    comp_len,
                },
            );
            idx.file_bytes = w.write_offset;
            off
        };

        Ok(AppendStats {
            key: Hash::from_bytes(key_hash),
            frame_offset,
            frame_bytes,
            raw_bytes: raw_len,
            codec: FrameCodec::LegacyZstd,
        })
    }

    /// Flush and `sync_data()` pending writes without sealing the pack.
    pub fn sync(&self) -> Result<()> {
        let writer_mu = self.writer.as_ref().ok_or(AppendPackError::ReadOnly)?;
        let mut w = writer_mu.lock().unwrap_or_else(PoisonError::into_inner);
        w.file.flush()?;
        w.file.sync_data()?;
        Ok(())
    }

    /// Seal the pack by appending a CRC32-protected `PMIX` footer index + 24-byte `PMAPTRL1`
    /// trailer and calling `sync_data()`. Opening reads the index without scanning frames.
    pub fn seal_index(&self) -> Result<u64> {
        let writer_mu = self.writer.as_ref().ok_or(AppendPackError::ReadOnly)?;
        let mut w = writer_mu.lock().unwrap_or_else(PoisonError::into_inner);
        let footer = {
            let idx = self.index.read().unwrap_or_else(PoisonError::into_inner);
            if idx.sealed {
                return Err(AppendPackError::PackSealed);
            }
            idx.encode_footer()?
        };
        if footer.len() as u64 > self.limits.max_index_bytes {
            return Err(AppendPackError::IndexTooLarge {
                len: footer.len() as u64,
                limit: self.limits.max_index_bytes,
            });
        }
        let idx_off = w.write_offset;
        let idx_len = footer.len() as u64;
        let mut trailer = [0u8; TRAILER_LEN];
        trailer[0..8].copy_from_slice(&TRAILER_MAGIC);
        trailer[8..16].copy_from_slice(&idx_off.to_le_bytes());
        trailer[16..24].copy_from_slice(&idx_len.to_le_bytes());

        w.append(&self.path, &footer, &trailer)?;
        w.file.sync_data()?;
        let mut idx = self.index.write().unwrap_or_else(PoisonError::into_inner);
        idx.digest = Some(index_digest(&footer, &trailer));
        idx.file_bytes = w.write_offset;
        idx.sealed = true;
        Ok(idx_len)
    }
}
