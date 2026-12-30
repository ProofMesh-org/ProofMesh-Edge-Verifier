//! PMIX offset index, sealed footer validation and recovery by PMPL scan.

use std::collections::HashMap;
use std::fs::File;
use std::io;

use blake3::Hash;

use super::file::{buffer, read_bytes, read_exact_at};
use super::frame::{parse_group_envelope, parse_pmpl_header, SliceReader};
use super::{
    compute_group_key_hash, crc32_ieee, AppendPackError, FrameCodec, GroupKind, PackLimits, Result,
    FRAME_FLAG_LEGACY_ZSTD, FRAME_HEADER_LEN, INDEX_MAGIC, MAX_MODULE_NAME_BYTES, TRAILER_LEN,
    TRAILER_MAGIC,
};

const INDEX_VERSION: u8 = 1;
// Bound local recovery work as well as the in-memory representation of PMIX.
const MAX_RECORDS: usize = 262_144;

#[derive(Clone, Debug)]
pub(super) struct GroupLoc {
    pub(super) group_kind: GroupKind,
    pub(super) codec: FrameCodec,
    pub(super) frame_offset: u64,
    pub(super) comp_len: u32,
    pub(super) raw_bytes: u64,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct LegacyLoc {
    pub(super) frame_offset: u64,
    pub(super) comp_len: u32,
}

#[derive(Default)]
pub(super) struct PackIndex {
    /// `module_name -> list of distinct GroupKind frames` (typically `.olean*` + `.ir*`).
    pub(super) modules: HashMap<String, Vec<GroupLoc>>,
    /// Legacy `PMPL` (`flags = 0x00`) single-blob offset table keyed by 32-byte digest.
    pub(super) legacy_blobs: HashMap<[u8; 32], LegacyLoc>,
    pub(super) group_count: usize,
    pub(super) file_bytes: u64,
    pub(super) sealed: bool,
    // PMIX bytes before the fixed header and CRC.
    pub(super) records_bytes: u64,
    pub(super) digest: Option<Hash>,
}

impl PackIndex {
    pub(super) fn check_insert(
        &self,
        module: Option<(&str, GroupKind)>,
        key: &[u8; 32],
        limits: PackLimits,
    ) -> Result<u64> {
        let extra = if let Some((name, kind)) = module {
            if let Some(groups) = self.modules.get(name) {
                if groups.iter().any(|g| g.group_kind == kind) {
                    return Err(AppendPackError::InvalidMetadata("duplicate module group"));
                }
                22
            } else {
                3 + name.len() as u64 + 22
            }
        } else {
            if self.legacy_blobs.contains_key(key) {
                return Err(AppendPackError::InvalidMetadata("duplicate legacy key"));
            }
            44
        };
        let len = self.records_bytes + extra + 20;
        if len > limits.max_index_bytes || self.group_count + self.legacy_blobs.len() >= MAX_RECORDS
        {
            return Err(AppendPackError::IndexTooLarge {
                len,
                limit: limits.max_index_bytes,
            });
        }
        Ok(extra)
    }

    pub(super) fn insert_group(&mut self, module: String, loc: GroupLoc) {
        self.modules.entry(module).or_default().push(loc);
        self.group_count += 1;
    }

    pub(super) fn insert_legacy(&mut self, key: [u8; 32], loc: LegacyLoc) {
        self.legacy_blobs.insert(key, loc);
    }

    pub(super) fn encode_footer(&self) -> Result<Vec<u8>> {
        let mut out = buffer(20 + self.records_bytes as usize)?;
        out.extend_from_slice(&INDEX_MAGIC);
        out.push(INDEX_VERSION);
        out.extend_from_slice(&[0u8; 3]);
        let mod_cnt = u32::try_from(self.modules.len())
            .map_err(|_| AppendPackError::InvalidMetadata("module count exceeds u32"))?;
        let leg_cnt = u32::try_from(self.legacy_blobs.len())
            .map_err(|_| AppendPackError::InvalidMetadata("legacy count exceeds u32"))?;
        out.extend_from_slice(&mod_cnt.to_le_bytes());
        out.extend_from_slice(&leg_cnt.to_le_bytes());

        // Deterministic sorted emission so sealed packs are reproducible.
        let mut mod_keys: Vec<&String> = self.modules.keys().collect();
        mod_keys.sort();
        for name in mod_keys {
            if let Some(groups) = self.modules.get(name) {
                let nlen = u16::try_from(name.len())
                    .map_err(|_| AppendPackError::InvalidMetadata("module name exceeds u16"))?;
                out.extend_from_slice(&nlen.to_le_bytes());
                out.extend_from_slice(name.as_bytes());
                out.push(groups.len() as u8);
                for g in groups {
                    out.push(g.group_kind.to_u8());
                    out.push(g.codec.to_flag());
                    out.extend_from_slice(&g.frame_offset.to_le_bytes());
                    out.extend_from_slice(&g.comp_len.to_le_bytes());
                    out.extend_from_slice(&g.raw_bytes.to_le_bytes());
                }
            }
        }

        let mut leg_keys: Vec<[u8; 32]> = self.legacy_blobs.keys().copied().collect();
        leg_keys.sort_unstable();
        for key in leg_keys {
            if let Some(loc) = self.legacy_blobs.get(&key) {
                out.extend_from_slice(&key);
                out.extend_from_slice(&loc.frame_offset.to_le_bytes());
                out.extend_from_slice(&loc.comp_len.to_le_bytes());
            }
        }

        let crc = crc32_ieee(&[&out]);
        out.extend_from_slice(&crc.to_le_bytes());
        Ok(out)
    }

    fn decode_footer(bytes: &[u8], data_end_offset: u64, limits: PackLimits) -> Result<Self> {
        if bytes.len() < 20 {
            return Err(AppendPackError::Truncated("index_header"));
        }
        let body_len = bytes.len() - 4;
        let expected_crc = u32::from_le_bytes([
            bytes[body_len],
            bytes[body_len + 1],
            bytes[body_len + 2],
            bytes[body_len + 3],
        ]);
        let actual_crc = crc32_ieee(&[&bytes[..body_len]]);
        if actual_crc != expected_crc {
            return Err(AppendPackError::CrcMismatch {
                expected: expected_crc,
                actual: actual_crc,
            });
        }
        let mut r = SliceReader(&bytes[..body_len]);
        if r.array::<4>("index_magic")? != INDEX_MAGIC {
            return Err(AppendPackError::InvalidMagic);
        }
        let ver = r.u8("index_version")?;
        if ver != INDEX_VERSION {
            return Err(AppendPackError::UnsupportedVersion(ver));
        }
        if r.array::<3>("index_reserved")? != [0, 0, 0] {
            return Err(AppendPackError::InvalidReserved);
        }
        let mod_cnt = r.u32("index_mod_count")? as usize;
        let leg_cnt = r.u32("index_leg_count")? as usize;
        // Each module needs at least one name byte and one 22-byte group.
        let minimum = mod_cnt
            .checked_mul(26)
            .and_then(|v| v.checked_add(leg_cnt.checked_mul(44)?));
        if minimum.is_none_or(|v| v > r.0.len()) || mod_cnt.saturating_add(leg_cnt) > MAX_RECORDS {
            return Err(AppendPackError::InvalidMetadata("impossible index counts"));
        }
        let mut idx = PackIndex::default();
        idx.modules.try_reserve(mod_cnt).map_err(io::Error::other)?;
        idx.legacy_blobs
            .try_reserve(leg_cnt)
            .map_err(io::Error::other)?;
        let mut ranges = buffer((mod_cnt * 2 + leg_cnt).min(MAX_RECORDS))?;
        for _ in 0..mod_cnt {
            let nlen = usize::from(r.u16("index_mod_name_len")?);
            if nlen == 0 || nlen > MAX_MODULE_NAME_BYTES {
                return Err(AppendPackError::InvalidMetadata(
                    "bad index module name len",
                ));
            }
            let name = std::str::from_utf8(r.take(nlen, "index_mod_name")?)
                .map_err(|_| AppendPackError::InvalidMetadata("index module name not UTF-8"))?
                .to_owned();
            let gcnt = usize::from(r.u8("index_group_count")?);
            if idx.modules.contains_key(&name) || gcnt == 0 || gcnt > 2 || gcnt * 22 > r.0.len() {
                return Err(AppendPackError::InvalidMetadata("bad index group count"));
            }
            for _ in 0..gcnt {
                let group_kind = GroupKind::from_u8(r.u8("index.group_kind")?)?;
                let codec = FrameCodec::from_flag(r.u8("index.codec")?)?;
                if codec == FrameCodec::LegacyZstd {
                    return Err(AppendPackError::InvalidFlags(FRAME_FLAG_LEGACY_ZSTD));
                }
                let frame_offset = r.u64("index.frame_offset")?;
                let comp_len = r.u32("index.comp_len")?;
                let raw_bytes = r.u64("index.raw_bytes")?;
                let frame_end = frame_offset
                    .checked_add(FRAME_HEADER_LEN as u64)
                    .and_then(|v| v.checked_add(u64::from(comp_len)))
                    .ok_or(AppendPackError::Truncated("index_frame_bounds"))?;
                if comp_len == 0 || u64::from(comp_len) > limits.max_frame_bytes {
                    return Err(AppendPackError::FrameTooLarge {
                        len: u64::from(comp_len),
                        limit: limits.max_frame_bytes,
                    });
                }
                if frame_end > data_end_offset {
                    return Err(AppendPackError::Truncated("index_frame_out_of_bounds"));
                }
                if raw_bytes == 0 || raw_bytes > limits.max_group_bytes {
                    return Err(AppendPackError::GroupTooLarge {
                        len: raw_bytes,
                        limit: limits.max_group_bytes,
                    });
                }
                idx.records_bytes +=
                    idx.check_insert(Some((&name, group_kind)), &[0; 32], limits)?;
                ranges.push((frame_offset, frame_end));
                idx.insert_group(
                    name.clone(),
                    GroupLoc {
                        group_kind,
                        codec,
                        frame_offset,
                        comp_len,
                        raw_bytes,
                    },
                );
            }
        }

        for _ in 0..leg_cnt {
            let key = r.array::<32>("index.legacy_key")?;
            let frame_offset = r.u64("index.legacy_offset")?;
            let comp_len = r.u32("index.legacy_comp_len")?;
            let frame_end = frame_offset
                .checked_add(FRAME_HEADER_LEN as u64)
                .and_then(|v| v.checked_add(u64::from(comp_len)))
                .ok_or(AppendPackError::Truncated("index_legacy_bounds"))?;
            if comp_len == 0 || u64::from(comp_len) > limits.max_frame_bytes {
                return Err(AppendPackError::FrameTooLarge {
                    len: u64::from(comp_len),
                    limit: limits.max_frame_bytes,
                });
            }
            if frame_end > data_end_offset {
                return Err(AppendPackError::Truncated("index_legacy_out_of_bounds"));
            }
            idx.records_bytes += idx.check_insert(None, &key, limits)?;
            ranges.push((frame_offset, frame_end));
            idx.insert_legacy(
                key,
                LegacyLoc {
                    frame_offset,
                    comp_len,
                },
            );
        }
        r.finish()?;
        ranges.sort_unstable();
        let mut next = 0;
        for (start, end) in ranges {
            if start != next {
                return Err(AppendPackError::InvalidMetadata(
                    "gap or overlap in frame ranges",
                ));
            }
            next = end;
        }
        if next != data_end_offset {
            return Err(AppendPackError::InvalidMetadata(
                "unindexed data before PMIX",
            ));
        }
        Ok(idx)
    }
}

pub(super) fn index_digest(index: &[u8], trailer: &[u8]) -> Hash {
    blake3::Hasher::new()
        .update(index)
        .update(trailer)
        .finalize()
}

pub(super) fn load_sealed_index(
    file: &File,
    file_len: u64,
    limits: PackLimits,
    expected: Option<Hash>,
) -> Result<PackIndex> {
    let trailer_at = file_len
        .checked_sub(TRAILER_LEN as u64)
        .ok_or(AppendPackError::Truncated("trailer"))?;
    let mut trailer = [0; TRAILER_LEN];
    read_exact_at(file, trailer_at, &mut trailer)?;
    let mut r = SliceReader(&trailer);
    if r.array::<8>("trailer.magic")? != TRAILER_MAGIC {
        return Err(AppendPackError::InvalidMagic);
    }
    let offset = r.u64("trailer.offset")?;
    let len = r.u64("trailer.len")?;
    if len > limits.max_index_bytes {
        return Err(AppendPackError::IndexTooLarge {
            len,
            limit: limits.max_index_bytes,
        });
    }
    if len < 20 || offset.checked_add(len) != Some(trailer_at) {
        return Err(AppendPackError::InvalidMetadata(
            "index does not end at trailer",
        ));
    }
    let bytes = read_bytes(file, offset, len as usize)?;
    let digest = index_digest(&bytes, &trailer);
    if expected.is_some_and(|h| h != digest) {
        return Err(AppendPackError::HashMismatch);
    }
    let mut idx = PackIndex::decode_footer(&bytes, offset, limits)?;
    idx.digest = Some(digest);
    idx.file_bytes = file_len;
    idx.sealed = true;
    Ok(idx)
}

/// Sequential crash-tolerant `PMPL` scan (supports both legacy `0x00` and OleanZ `0x01..=0x03`).
/// Stops cleanly at the first incomplete or CRC-failing tail frame and returns `(index, valid_end)`.
pub(super) fn scan_pmpl_frames(
    file: &File,
    file_len: u64,
    limits: PackLimits,
) -> Result<(PackIndex, u64)> {
    let mut idx = PackIndex::default();
    let mut offset = 0u64;
    let mut hdr = [0u8; FRAME_HEADER_LEN];

    while offset.saturating_add(FRAME_HEADER_LEN as u64) <= file_len {
        read_exact_at(file, offset, &mut hdr)?;
        // Stop cleanly if we encounter a sealed PMIX footer after the last PMPL frame.
        if hdr[0..4] == INDEX_MAGIC {
            break;
        }
        let (key_hash, codec, comp_len, expected_crc) = match parse_pmpl_header(&hdr, limits) {
            Ok(header) => header,
            Err(e @ AppendPackError::FrameTooLarge { .. }) => return Err(e),
            Err(_) => break,
        };
        let Some(body_off) = offset.checked_add(FRAME_HEADER_LEN as u64) else {
            break;
        };
        let Some(next_off) = body_off.checked_add(u64::from(comp_len)) else {
            break;
        };
        if next_off > file_len {
            break;
        }
        let body = read_bytes(file, body_off, comp_len as usize)?;
        let actual_crc = crc32_ieee(&[&hdr[4..44], &body]);
        if actual_crc != expected_crc {
            break;
        }

        match codec {
            FrameCodec::LegacyZstd => {
                idx.records_bytes += idx.check_insert(None, &key_hash, limits)?;
                idx.insert_legacy(
                    key_hash,
                    LegacyLoc {
                        frame_offset: offset,
                        comp_len,
                    },
                );
            }
            FrameCodec::OleanzS4 | FrameCodec::OleanzS11 | FrameCodec::RawFallbackGroup => {
                let env = parse_group_envelope(&body, limits)?;
                if compute_group_key_hash(&env.module, env.group_kind, &env.members) != key_hash {
                    return Err(AppendPackError::HashMismatch);
                }
                idx.records_bytes +=
                    idx.check_insert(Some((&env.module, env.group_kind)), &key_hash, limits)?;
                idx.insert_group(
                    env.module,
                    GroupLoc {
                        group_kind: env.group_kind,
                        codec,
                        frame_offset: offset,
                        comp_len,
                        raw_bytes: env.total_raw,
                    },
                );
            }
        }
        offset = next_off;
    }

    idx.file_bytes = offset;
    idx.sealed = false;
    Ok((idx, offset))
}
