//! PMPL headers, group envelopes and their integrity checks.

use blake3::Hash;

use super::file::buffer;
use super::{
    AppendPackError, FrameCodec, GroupKind, PackLimits, Result, FRAME_HEADER_LEN, FRAME_MAGIC,
    MAX_MODULE_NAME_BYTES,
};
use crate::oleanz::MAX_GROUP_SEGS;
use crate::packfile::FileKind;

const GROUP_ENVELOPE_VERSION: u8 = 1;
const GROUP_KEY_DOMAIN: &[u8] = b"pmev.oleanz_appendpack.group.v1";

fn file_kind_to_u8(kind: FileKind) -> u8 {
    match kind {
        FileKind::Olean => 0,
        FileKind::OleanServer => 1,
        FileKind::OleanPrivate => 2,
        FileKind::Ir => 3,
        FileKind::IrSig => 4,
    }
}

fn file_kind_from_u8(tag: u8) -> Result<FileKind> {
    match tag {
        0 => Ok(FileKind::Olean),
        1 => Ok(FileKind::OleanServer),
        2 => Ok(FileKind::OleanPrivate),
        3 => Ok(FileKind::Ir),
        4 => Ok(FileKind::IrSig),
        _ => Err(AppendPackError::InvalidMetadata("unknown FileKind tag")),
    }
}

/// Pure-Rust IEEE 802.3 CRC32 (matches `pmev-store::payload::crc32_ieee` bit-for-bit).
pub(crate) fn crc32_ieee(chunks: &[&[u8]]) -> u32 {
    const fn make_table() -> [u32; 256] {
        let mut table = [0u32; 256];
        let mut i = 0;
        while i < 256 {
            let mut c = i as u32;
            let mut j = 0;
            while j < 8 {
                c = if (c & 1) != 0 {
                    0xEDB8_8320 ^ (c >> 1)
                } else {
                    c >> 1
                };
                j += 1;
            }
            table[i] = c;
            i += 1;
        }
        table
    }
    const TABLE: [u32; 256] = make_table();
    let mut crc = 0xFFFF_FFFFu32;
    for chunk in chunks {
        for &b in *chunk {
            crc = TABLE[((crc ^ u32::from(b)) & 0xFF) as usize] ^ (crc >> 8);
        }
    }
    !crc
}

pub(super) struct SliceReader<'a>(pub(super) &'a [u8]);

impl<'a> SliceReader<'a> {
    pub(super) fn take(&mut self, len: usize, what: &'static str) -> Result<&'a [u8]> {
        let (head, rest) = self
            .0
            .split_at_checked(len)
            .ok_or(AppendPackError::Truncated(what))?;
        self.0 = rest;
        Ok(head)
    }

    pub(super) fn array<const N: usize>(&mut self, what: &'static str) -> Result<[u8; N]> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.take(N, what)?);
        Ok(out)
    }

    pub(super) fn u8(&mut self, what: &'static str) -> Result<u8> {
        Ok(self.array::<1>(what)?[0])
    }

    pub(super) fn u16(&mut self, what: &'static str) -> Result<u16> {
        Ok(u16::from_le_bytes(self.array(what)?))
    }

    pub(super) fn u32(&mut self, what: &'static str) -> Result<u32> {
        Ok(u32::from_le_bytes(self.array(what)?))
    }

    pub(super) fn u64(&mut self, what: &'static str) -> Result<u64> {
        Ok(u64::from_le_bytes(self.array(what)?))
    }

    pub(super) fn finish(&self) -> Result<()> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(AppendPackError::TrailingBytes(self.0.len()))
        }
    }
}

pub(crate) fn compute_group_key_hash(
    module: &str,
    group_kind: GroupKind,
    members: &[(FileKind, u64, Hash)],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(GROUP_KEY_DOMAIN);
    hasher.update(&(module.len() as u32).to_le_bytes());
    hasher.update(module.as_bytes());
    hasher.update(&[group_kind.to_u8(), members.len() as u8]);
    for &(fk, len, h) in members {
        hasher.update(&[file_kind_to_u8(fk)]);
        hasher.update(&len.to_le_bytes());
        hasher.update(h.as_bytes());
    }
    *hasher.finalize().as_bytes()
}

pub(super) struct ParsedGroupEnvelope<'a> {
    pub(super) module: String,
    pub(super) group_kind: GroupKind,
    pub(super) members: Vec<(FileKind, u64, Hash)>,
    pub(super) total_raw: u64,
    pub(super) codec_body: &'a [u8],
}

pub(crate) fn check_members(family: GroupKind, members: &[(FileKind, u64, Hash)]) -> Result<()> {
    use FileKind::*;
    let valid = matches!(
        (family, members),
        (
            GroupKind::Olean,
            [(Olean, ..)]
                | [(Olean, ..), (OleanServer, ..)]
                | [(Olean, ..), (OleanServer, ..), (OleanPrivate, ..)]
        ) | (GroupKind::Ir, [(Ir, ..)] | [(IrSig, ..), (Ir, ..)])
    );
    if !valid || members.iter().any(|m| m.1 == 0) {
        return Err(AppendPackError::InvalidMetadata(
            "invalid member kind, order or length",
        ));
    }
    Ok(())
}

pub(super) fn encode_group_envelope(
    module: &str,
    group_kind: GroupKind,
    members: &[(FileKind, u64, Hash)],
    codec_body: &[u8],
) -> Result<Vec<u8>> {
    let name_len = u16::try_from(module.len())
        .map_err(|_| AppendPackError::InvalidMetadata("module name exceeds u16"))?;
    let body_len = u32::try_from(codec_body.len()).map_err(|_| AppendPackError::FrameTooLarge {
        len: codec_body.len() as u64,
        limit: u32::MAX as u64,
    })?;
    let cap = 1 + 1 + 2 + module.len() + 1 + members.len() * (1 + 8 + 32) + 4 + codec_body.len();
    let mut out = buffer(cap)?;
    out.push(GROUP_ENVELOPE_VERSION);
    out.push(group_kind.to_u8());
    out.extend_from_slice(&name_len.to_le_bytes());
    out.extend_from_slice(module.as_bytes());
    out.push(members.len() as u8);
    for &(fk, raw_len, hash) in members {
        out.push(file_kind_to_u8(fk));
        out.extend_from_slice(&raw_len.to_le_bytes());
        out.extend_from_slice(hash.as_bytes());
    }
    out.extend_from_slice(&body_len.to_le_bytes());
    out.extend_from_slice(codec_body);
    Ok(out)
}

pub(super) fn parse_group_envelope<'a>(
    payload: &'a [u8],
    limits: PackLimits,
) -> Result<ParsedGroupEnvelope<'a>> {
    let mut r = SliceReader(payload);
    let ver = r.u8("envelope_version")?;
    if ver != GROUP_ENVELOPE_VERSION {
        return Err(AppendPackError::UnsupportedVersion(ver));
    }
    let group_kind = GroupKind::from_u8(r.u8("group_kind")?)?;
    let name_len = usize::from(r.u16("module_name_len")?);
    if name_len == 0 || name_len > MAX_MODULE_NAME_BYTES {
        return Err(AppendPackError::InvalidMetadata("bad module name length"));
    }
    let name_bytes = r.take(name_len, "module_name")?;
    let module = std::str::from_utf8(name_bytes)
        .map_err(|_| AppendPackError::InvalidMetadata("module name not UTF-8"))?
        .to_owned();
    let member_count = usize::from(r.u8("member_count")?);
    if member_count == 0 || member_count > MAX_GROUP_SEGS {
        return Err(AppendPackError::InvalidMemberCount(member_count));
    }
    let mut members = Vec::with_capacity(member_count);
    let mut total_raw = 0u64;
    for _ in 0..member_count {
        let fk = file_kind_from_u8(r.u8("member.file_kind")?)?;
        let raw_len = r.u64("member.raw_len")?;
        if raw_len > limits.max_segment_bytes {
            return Err(AppendPackError::SegmentTooLarge {
                len: raw_len,
                limit: limits.max_segment_bytes,
            });
        }
        total_raw = total_raw
            .checked_add(raw_len)
            .ok_or(AppendPackError::GroupTooLarge {
                len: u64::MAX,
                limit: limits.max_group_bytes,
            })?;
        if total_raw > limits.max_group_bytes {
            return Err(AppendPackError::GroupTooLarge {
                len: total_raw,
                limit: limits.max_group_bytes,
            });
        }
        let hash = Hash::from_bytes(r.array::<32>("member.blake3")?);
        members.push((fk, raw_len, hash));
    }
    check_members(group_kind, &members)?;
    let body_len = r.u32("codec_body_len")? as usize;
    let codec_body = r.take(body_len, "codec_body")?;
    r.finish()?;
    Ok(ParsedGroupEnvelope {
        module,
        group_kind,
        members,
        total_raw,
        codec_body,
    })
}

pub(super) fn build_pmpl_header(
    key_hash: &[u8; 32],
    flag: u8,
    payload: &[u8],
) -> Result<[u8; FRAME_HEADER_LEN]> {
    let comp_len = u32::try_from(payload.len()).map_err(|_| AppendPackError::FrameTooLarge {
        len: payload.len() as u64,
        limit: u32::MAX as u64,
    })?;
    let mut hdr = [0u8; FRAME_HEADER_LEN];
    hdr[0..4].copy_from_slice(&FRAME_MAGIC);
    hdr[4..36].copy_from_slice(key_hash);
    hdr[36] = flag;
    // hdr[37..40] = reserved zeroes
    hdr[40..44].copy_from_slice(&comp_len.to_le_bytes());
    let crc = crc32_ieee(&[&hdr[4..44], payload]);
    hdr[44..48].copy_from_slice(&crc.to_le_bytes());
    Ok(hdr)
}

pub(super) fn parse_pmpl_header(
    hdr: &[u8; FRAME_HEADER_LEN],
    limits: PackLimits,
) -> Result<([u8; 32], FrameCodec, u32, u32)> {
    if hdr[0..4] != FRAME_MAGIC {
        return Err(AppendPackError::InvalidMagic);
    }
    if hdr[37..40] != [0, 0, 0] {
        return Err(AppendPackError::InvalidReserved);
    }
    let codec = FrameCodec::from_flag(hdr[36])?;
    let mut key_hash = [0u8; 32];
    key_hash.copy_from_slice(&hdr[4..36]);
    let comp_len = u32::from_le_bytes([hdr[40], hdr[41], hdr[42], hdr[43]]);
    if comp_len == 0 || u64::from(comp_len) > limits.max_frame_bytes {
        return Err(AppendPackError::FrameTooLarge {
            len: u64::from(comp_len),
            limit: limits.max_frame_bytes,
        });
    }
    let crc = u32::from_le_bytes([hdr[44], hdr[45], hdr[46], hdr[47]]);
    Ok((key_hash, codec, comp_len, crc))
}
