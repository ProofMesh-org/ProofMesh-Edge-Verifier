//! Non-solid PMPL frames, one per module family. PMIX v1 indexes offsets
//! and lengths. A fixed 24-byte PMAPTRL1 trailer must end the file.
//!
//! CRC32 covers the PMPL header (bytes 4..44) and payload, and separately
//! covers the index. These checks and the embedded member hashes only detect
//! corruption. For distributed data, authenticate transport bytes and supply
//! independent index and group digests to [`OleanzAppendPack::open_verified`]
//! and [`OleanzAppendPack::read_module_group_verified`]. Only local writers
//! may recover an interrupted append.

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{self, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, PoisonError, RwLock};

use blake3::Hash;

use crate::inflight_gate::{GateError, InflightRawGate};
use crate::local_store::{LocalStore, Pinned, StoreError};
use crate::oleanz::{
    compress_with_window, compressor, decode_zstd, decompress_group, encode_zstd, DecodeLimits,
    OleanzError, TransformMode, MAX_GROUP_RAW_LEN, MAX_GROUP_SEGS, MAX_ZSTD_WINDOW_LOG,
};
use crate::packfile::{open_no_follow, FileKind, MAX_FILE_LEN};

/// 4-byte frame magic.
pub const FRAME_MAGIC: [u8; 4] = *b"PMPL";
/// Fixed 48-byte `PMPL` frame header length.
pub const FRAME_HEADER_LEN: usize = 48;

/// Legacy AppendPack plain `zstd` single-blob frame (`flags = 0x00`).
pub const FRAME_FLAG_LEGACY_ZSTD: u8 = 0x00;
/// Per-Module `OleanzModuleGroup` (`TransformMode::S4`) frame (`flags = 0x01`).
pub const FRAME_FLAG_OLEANZ_GROUP_S4: u8 = 0x01;
/// Per-Module `OleanzModuleGroup` (`TransformMode::S11`) frame (`flags = 0x02`).
pub const FRAME_FLAG_OLEANZ_GROUP_S11: u8 = 0x02;
/// Per-Module `OleanzModuleGroup` plain-`zstd` fallback frame (`flags = 0x03`).
pub const FRAME_FLAG_RAW_FALLBACK_GROUP: u8 = 0x03;

/// Sealed footer index magic (`PMIX`).
pub const INDEX_MAGIC: [u8; 4] = *b"PMIX";
const INDEX_VERSION: u8 = 1;
/// 8-byte trailer magic placed at `file_len - 24` when the pack is sealed.
pub const TRAILER_MAGIC: [u8; 8] = *b"PMAPTRL1";
/// Fixed 24-byte trailer (`[TRAILER_MAGIC: 8B][index_offset: u64 LE][index_len: u64 LE]`).
pub const TRAILER_LEN: usize = 24;

const GROUP_ENVELOPE_VERSION: u8 = 1;
const GROUP_KEY_DOMAIN: &[u8] = b"pmev.oleanz_appendpack.group.v1";
const MAX_MODULE_NAME_BYTES: usize = 4096;
// Bound local recovery work as well as the in-memory representation of PMIX.
const MAX_PACK_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const MAX_RECORDS: usize = 262_144;

/// Default zstd compression level.
pub const DEFAULT_OLEANZ_ZSTD_LEVEL: i32 = 4;
/// Default maximum single compressed frame length (`512 MiB`).
pub const DEFAULT_MAX_FRAME_BYTES: u64 = 512 * 1024 * 1024;
/// Default maximum sealed footer index length (`32 MiB`).
pub const DEFAULT_MAX_INDEX_BYTES: u64 = 32 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum AppendPackError {
    #[error(transparent)]
    Admission(#[from] GateError),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("appendpack i/o: {0}")]
    Io(#[from] io::Error),
    #[error("invalid frame or index magic")]
    InvalidMagic,
    #[error("unsupported envelope or index version {0}")]
    UnsupportedVersion(u8),
    #[error("unknown frame flags 0x{0:02x}")]
    InvalidFlags(u8),
    #[error("non-zero reserved header bytes")]
    InvalidReserved,
    #[error("frame or index CRC32 mismatch (expected 0x{expected:08x}, got 0x{actual:08x})")]
    CrcMismatch { expected: u32, actual: u32 },
    #[error("truncated frame or payload while reading {0}")]
    Truncated(&'static str),
    #[error("{0} trailing bytes in group envelope")]
    TrailingBytes(usize),
    #[error("frame length {len} exceeds limit {limit}")]
    FrameTooLarge { len: u64, limit: u64 },
    #[error("index length {len} exceeds limit {limit}")]
    IndexTooLarge { len: u64, limit: u64 },
    #[error("segment raw length {len} exceeds limit {limit}")]
    SegmentTooLarge { len: u64, limit: u64 },
    #[error("group raw length {len} exceeds limit {limit}")]
    GroupTooLarge { len: u64, limit: u64 },
    #[error("decompression bomb: output exceeded declared limit {limit} bytes")]
    DecompressionBomb { limit: u64 },
    #[error("decoded length mismatch: expected {expected} bytes, got {actual}")]
    LengthMismatch { expected: u64, actual: u64 },
    #[error("BLAKE3 member digest mismatch")]
    HashMismatch,
    #[error("module not found in pack: {0}")]
    ModuleNotFound(String),
    #[error("module group not found: {module} ({group_kind:?})")]
    GroupNotFound {
        module: String,
        group_kind: GroupKind,
    },
    #[error("legacy PMPL blob not found")]
    LegacyBlobNotFound,
    #[error("invalid UTF-8 module name or invalid file kind tag")]
    InvalidMetadata(&'static str),
    #[error("group must contain 1..={MAX_GROUP_SEGS} members, got {0}")]
    InvalidMemberCount(usize),
    #[error("pack is already sealed; further appends are disallowed")]
    PackSealed,
    #[error("pack was opened read-only")]
    ReadOnly,
    #[error("oleanz codec error: {0}")]
    Oleanz(#[from] OleanzError),
    #[error("zstd codec error: {0}")]
    Zstd(io::Error),
}

pub type Result<T> = std::result::Result<T, AppendPackError>;

// ---------------------------------------------------------------- Public Types

/// Hard safety and memory bounds enforced before allocating or decompressing any frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PackLimits {
    pub max_frame_bytes: u64,
    pub max_segment_bytes: u64,
    pub max_group_bytes: u64,
    pub max_index_bytes: u64,
    pub max_window_log: u32,
}

impl Default for PackLimits {
    fn default() -> Self {
        Self {
            max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
            max_segment_bytes: MAX_FILE_LEN,
            max_group_bytes: MAX_GROUP_RAW_LEN,
            max_index_bytes: DEFAULT_MAX_INDEX_BYTES,
            max_window_log: MAX_ZSTD_WINDOW_LOG,
        }
    }
}

impl PackLimits {
    fn bounded(self) -> Self {
        Self {
            max_frame_bytes: self.max_frame_bytes.min(DEFAULT_MAX_FRAME_BYTES),
            max_index_bytes: self.max_index_bytes.min(DEFAULT_MAX_INDEX_BYTES),
            max_segment_bytes: self
                .max_segment_bytes
                .min(MAX_FILE_LEN)
                .min(self.max_group_bytes),
            max_group_bytes: self.max_group_bytes.min(MAX_GROUP_RAW_LEN),
            max_window_log: self.max_window_log.min(MAX_ZSTD_WINDOW_LOG),
        }
    }

    /// Tighter compressed-frame limit for low-RAM machines.
    pub fn constrained_edge() -> Self {
        Self {
            max_frame_bytes: 128 * 1024 * 1024,
            max_segment_bytes: 256 * 1024 * 1024,
            max_group_bytes: 256 * 1024 * 1024,
            max_index_bytes: DEFAULT_MAX_INDEX_BYTES,
            max_window_log: MAX_ZSTD_WINDOW_LOG,
        }
    }

    fn decode_limits(self) -> DecodeLimits {
        DecodeLimits {
            max_segment_bytes: self.max_segment_bytes,
            max_group_bytes: self.max_group_bytes,
            max_window_log: self.max_window_log,
        }
    }
}

/// Logical compacted-region group family within a Lean module.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum GroupKind {
    /// `.olean` + optional `.olean.server` + `.olean.private` 3-part module bundle.
    Olean = 0,
    /// `.ir.sig` + `.ir` 2-part IR module bundle.
    Ir = 1,
}

impl GroupKind {
    fn to_u8(self) -> u8 {
        match self {
            Self::Olean => 0,
            Self::Ir => 1,
        }
    }

    fn from_u8(v: u8) -> Result<Self> {
        match v {
            0 => Ok(Self::Olean),
            1 => Ok(Self::Ir),

            _ => Err(AppendPackError::InvalidMetadata("unknown group kind tag")),
        }
    }
}

/// On-disk frame encoding kind stored in `PMPL` header byte 36 (`flags`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameCodec {
    /// legacy single-blob `zstd` frame (`flags = 0x00`).
    LegacyZstd,
    /// Per-Module `OleanzModuleGroup (S4)` (`flags = 0x01`).
    OleanzS4,
    /// Per-Module `OleanzModuleGroup (S11)` (`flags = 0x02`).
    OleanzS11,
    /// Per-Module `zstd` fallback (`flags = 0x03`, e.g. opaque MPZ/SARR or sub-1 KiB).
    RawFallbackGroup,
}

impl FrameCodec {
    fn to_flag(self) -> u8 {
        match self {
            Self::LegacyZstd => FRAME_FLAG_LEGACY_ZSTD,
            Self::OleanzS4 => FRAME_FLAG_OLEANZ_GROUP_S4,
            Self::OleanzS11 => FRAME_FLAG_OLEANZ_GROUP_S11,
            Self::RawFallbackGroup => FRAME_FLAG_RAW_FALLBACK_GROUP,
        }
    }

    fn from_flag(flag: u8) -> Result<Self> {
        match flag {
            FRAME_FLAG_LEGACY_ZSTD => Ok(Self::LegacyZstd),
            FRAME_FLAG_OLEANZ_GROUP_S4 => Ok(Self::OleanzS4),
            FRAME_FLAG_OLEANZ_GROUP_S11 => Ok(Self::OleanzS11),
            FRAME_FLAG_RAW_FALLBACK_GROUP => Ok(Self::RawFallbackGroup),
            other => Err(AppendPackError::InvalidFlags(other)),
        }
    }
}

/// Input member slice passed to [`OleanzAppendPack::append_module_group`].
#[derive(Clone, Copy, Debug)]
pub struct GroupMemberInput<'a> {
    pub file_kind: FileKind,
    pub bytes: &'a [u8],
}

/// Decoded and BLAKE3-verified module member returned on read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedMember {
    pub file_kind: FileKind,
    pub bytes: Vec<u8>,
    pub hash: Hash,
}

/// Decoded module group returned by [`OleanzAppendPack::read_module`] / `read_module_group`.
#[derive(Clone, Debug)]
pub struct DecodedGroup {
    pub module: String,
    pub group_kind: GroupKind,
    pub codec: FrameCodec,
    pub members: Vec<DecodedMember>,
    /// Exact on-disk bytes read for this frame (`48 + comp_len`, `1.000x` read amp).
    pub disk_bytes_read: u64,
    /// Total decoded uncompressed bytes across all members.
    pub raw_bytes: u64,
}

/// Receipt returned after appending a frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AppendStats {
    /// BLAKE3 of the ordered group metadata (or legacy blob).
    pub key: Hash,
    pub frame_offset: u64,
    pub frame_bytes: u64,
    pub raw_bytes: u64,
    pub codec: FrameCodec,
}

/// High-level container summary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PackSummary {
    pub module_count: usize,
    pub group_count: usize,
    pub legacy_blob_count: usize,
    pub file_bytes: u64,
    pub sealed: bool,
}

// ---------------------------------------------------------------- Internal Helpers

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

/// Safe positioned exact read (`pread` on Unix, `seek_read` on Windows, zero `unsafe`).
#[cfg(unix)]
fn read_exact_at(file: &File, offset: u64, buf: &mut [u8]) -> io::Result<()> {
    use std::os::unix::fs::FileExt;
    let mut done = 0usize;
    while done < buf.len() {
        let pos = offset
            .checked_add(done as u64)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "read offset overflow"))?;
        let n = file.read_at(&mut buf[done..], pos)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "unexpected EOF during positioned read",
            ));
        }
        done += n;
    }
    Ok(())
}

/// Safe positioned exact read (`seek_read` on Windows, zero `unsafe`).
#[cfg(windows)]
fn read_exact_at(file: &File, offset: u64, buf: &mut [u8]) -> io::Result<()> {
    use std::os::windows::fs::FileExt;
    let mut done = 0usize;
    while done < buf.len() {
        let pos = offset
            .checked_add(done as u64)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "read offset overflow"))?;
        let n = file.seek_read(&mut buf[done..], pos)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "unexpected EOF during positioned read",
            ));
        }
        done += n;
    }
    Ok(())
}

struct SliceReader<'a>(&'a [u8]);

impl<'a> SliceReader<'a> {
    fn take(&mut self, len: usize, what: &'static str) -> Result<&'a [u8]> {
        let (head, rest) = self
            .0
            .split_at_checked(len)
            .ok_or(AppendPackError::Truncated(what))?;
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

    fn u16(&mut self, what: &'static str) -> Result<u16> {
        Ok(u16::from_le_bytes(self.array(what)?))
    }

    fn u32(&mut self, what: &'static str) -> Result<u32> {
        Ok(u32::from_le_bytes(self.array(what)?))
    }

    fn u64(&mut self, what: &'static str) -> Result<u64> {
        Ok(u64::from_le_bytes(self.array(what)?))
    }

    fn finish(&self) -> Result<()> {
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

pub(crate) struct VerifiedPmozGroup {
    pub members: Vec<(FileKind, u64, Hash)>,
    pub frame: Vec<u8>,
    pub disk_bytes: u64,
}

struct ParsedGroupEnvelope<'a> {
    module: String,
    group_kind: GroupKind,
    members: Vec<(FileKind, u64, Hash)>,
    total_raw: u64,
    codec_body: &'a [u8],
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

fn buffer<T>(capacity: usize) -> Result<Vec<T>> {
    let mut out = Vec::new();
    out.try_reserve_exact(capacity).map_err(io::Error::other)?;
    Ok(out)
}

fn read_bytes(file: &File, offset: u64, len: usize) -> Result<Vec<u8>> {
    let mut bytes = buffer(len)?;
    bytes.resize(len, 0);
    read_exact_at(file, offset, &mut bytes)?;
    Ok(bytes)
}

fn encode_group_envelope(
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

fn parse_group_envelope<'a>(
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

/// Bounded streaming zstd decompress with hard `window_log_max` and `.take(limit + 1)` bomb guard.
fn decompress_zstd_bounded(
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

fn build_pmpl_header(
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

fn parse_pmpl_header(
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

// ---------------------------------------------------------------- In-Memory Offset Index

#[derive(Clone, Debug)]
struct GroupLoc {
    group_kind: GroupKind,
    codec: FrameCodec,
    frame_offset: u64,
    comp_len: u32,
    raw_bytes: u64,
}

#[derive(Clone, Copy, Debug)]
struct LegacyLoc {
    frame_offset: u64,
    comp_len: u32,
}

#[derive(Default)]
struct PackIndex {
    /// `module_name -> list of distinct GroupKind frames` (typically `.olean*` + `.ir*`).
    modules: HashMap<String, Vec<GroupLoc>>,
    /// Legacy `PMPL` (`flags = 0x00`) single-blob offset table keyed by 32-byte digest.
    legacy_blobs: HashMap<[u8; 32], LegacyLoc>,
    group_count: usize,
    file_bytes: u64,
    sealed: bool,
    // PMIX bytes before the fixed header and CRC.
    records_bytes: u64,
    digest: Option<Hash>,
}

impl PackIndex {
    fn check_insert(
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

    fn insert_group(&mut self, module: String, loc: GroupLoc) {
        self.modules.entry(module).or_default().push(loc);
        self.group_count += 1;
    }

    fn insert_legacy(&mut self, key: [u8; 32], loc: LegacyLoc) {
        self.legacy_blobs.insert(key, loc);
    }

    fn encode_footer(&self) -> Result<Vec<u8>> {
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

fn index_digest(index: &[u8], trailer: &[u8]) -> Hash {
    blake3::Hasher::new()
        .update(index)
        .update(trailer)
        .finalize()
}

fn load_sealed_index(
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
fn scan_pmpl_frames(file: &File, file_len: u64, limits: PackLimits) -> Result<(PackIndex, u64)> {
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

// ---------------------------------------------------------------- OleanzAppendPack

struct WriteState {
    file: File,
    write_offset: u64,
}

impl Drop for WriteState {
    fn drop(&mut self) {
        // A concurrently spawned child can hold a duplicate until exec.
        // Closing our descriptors alone would leave the writer lock held.
        let _ = fs4::FileExt::unlock(&self.file);
    }
}

impl WriteState {
    fn append(&mut self, path: &Path, first: &[u8], second: &[u8]) -> Result<u64> {
        let offset = self.write_offset;
        check_file(path, &self.file, Some(offset))?;
        let end = offset
            .checked_add(first.len() as u64)
            .and_then(|v| v.checked_add(second.len() as u64))
            .filter(|v| *v <= MAX_PACK_BYTES)
            .ok_or(AppendPackError::InvalidMetadata("pack exceeds size limit"))?;
        self.file.seek(SeekFrom::Start(offset))?;
        self.file.write_all(first)?;
        self.file.write_all(second)?;
        self.file.flush()?;
        check_file(path, &self.file, Some(end))?;
        self.write_offset = end;
        Ok(offset)
    }
}

fn check_file(path: &Path, file: &File, expected_len: Option<u64>) -> Result<u64> {
    let handle = file.metadata()?;
    let named = std::fs::symlink_metadata(path)?;
    #[cfg(unix)]
    let same = {
        use std::os::unix::fs::MetadataExt;
        (handle.dev(), handle.ino()) == (named.dev(), named.ino())
    };
    #[cfg(not(unix))]
    let same = handle.created()? == named.created()?;
    if !same
        || !handle.is_file()
        || !named.is_file()
        || expected_len.is_some_and(|n| n != handle.len() || n != named.len())
    {
        return Err(AppendPackError::InvalidMetadata("pack replaced or resized"));
    }
    if handle.len() > MAX_PACK_BYTES {
        return Err(AppendPackError::FrameTooLarge {
            len: handle.len(),
            limit: MAX_PACK_BYTES,
        });
    }
    Ok(handle.len())
}

/// Independent PMPL frames with positioned reads and serialized appends.
pub struct OleanzAppendPack {
    path: PathBuf,
    /// File handle for lock-free concurrent positioned reads.
    read_file: File,
    /// Present only when opened writable via [`Self::create`].
    writer: Option<Mutex<WriteState>>,
    index: RwLock<PackIndex>,
    limits: PackLimits,
}

impl OleanzAppendPack {
    /// Exclusively create a new pack. Never overwrite or repair an existing path.
    pub fn create(path: impl AsRef<Path>, limits: PackLimits) -> Result<Self> {
        let path = path.as_ref();
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(path)?;
        Self::writer(path, file, limits.bounded(), false)
    }

    /// Resume an owned local file after an interrupted write. This may remove a
    /// partial frame or incomplete footer. Never use on downloaded data.
    pub fn recover_local(path: impl AsRef<Path>, limits: PackLimits) -> Result<Self> {
        let path = path.as_ref();
        Self::writer(path, open_no_follow(path, true)?, limits.bounded(), true)
    }

    fn writer(path: &Path, file: File, limits: PackLimits, recover: bool) -> Result<Self> {
        fs4::FileExt::try_lock(&file).map_err(io::Error::other)?;
        let mut writer = WriteState {
            file,
            write_offset: 0,
        };
        let file = &writer.file;
        let idx = if recover {
            let len = check_file(path, file, None)?;
            if load_sealed_index(file, len, PackLimits::default(), None).is_ok() {
                return Err(AppendPackError::PackSealed);
            }
            let (idx, end) = scan_pmpl_frames(file, len, limits)?;
            check_file(path, file, Some(len))?;
            if end < len {
                file.set_len(end)?;
                file.sync_data()?;
            }
            writer.write_offset = end;
            idx
        } else {
            check_file(path, file, Some(0))?;
            PackIndex::default()
        };
        Ok(Self {
            path: path.into(),
            read_file: file.try_clone()?,
            writer: Some(Mutex::new(writer)),
            index: RwLock::new(idx),
            limits,
        })
    }

    /// Strict sealed open for local data. Never scans a valid prefix on error.
    pub fn open_readonly(path: impl AsRef<Path>, limits: PackLimits) -> Result<Self> {
        Self::open(path.as_ref(), limits.bounded(), None)
    }

    /// Additionally check an independently trusted BLAKE3 of PMIX || PMAPTRL1
    /// (including both little-endian trailer fields). This binds the index only.
    pub fn open_verified(
        path: impl AsRef<Path>,
        limits: PackLimits,
        expected: Hash,
    ) -> Result<Self> {
        Self::open(path.as_ref(), limits.bounded(), Some(expected))
    }

    fn open(path: &Path, limits: PackLimits, expected: Option<Hash>) -> Result<Self> {
        let read_file = open_no_follow(path, false)?;
        let len = check_file(path, &read_file, None)?;
        let idx = load_sealed_index(&read_file, len, limits, expected)?;
        check_file(path, &read_file, Some(len))?;
        Ok(Self {
            path: path.into(),
            read_file,
            writer: None,
            index: RwLock::new(idx),
            limits,
        })
    }

    /// Digest to retain separately after sealing a trusted local pack.
    pub fn index_digest(&self) -> Option<Hash> {
        self.index
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .digest
    }

    fn check_read(&self) -> Result<()> {
        let idx = self.index.read().unwrap_or_else(PoisonError::into_inner);
        check_file(
            &self.path,
            &self.read_file,
            idx.sealed.then_some(idx.file_bytes),
        )?;
        Ok(())
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn limits(&self) -> PackLimits {
        self.limits
    }

    pub fn summary(&self) -> PackSummary {
        let idx = self.index.read().unwrap_or_else(PoisonError::into_inner);
        PackSummary {
            module_count: idx.modules.len(),
            group_count: idx.group_count,
            legacy_blob_count: idx.legacy_blobs.len(),
            file_bytes: idx.file_bytes,
            sealed: idx.sealed,
        }
    }

    pub fn module_names(&self) -> Vec<String> {
        let idx = self.index.read().unwrap_or_else(PoisonError::into_inner);
        let mut names: Vec<String> = idx.modules.keys().cloned().collect();
        names.sort();
        names
    }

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

    /// Decode and check the embedded hashes of one module family
    /// from local data. Only that frame is read.
    pub fn read_module_group(&self, module: &str, group_kind: GroupKind) -> Result<DecodedGroup> {
        self.read_group(module, group_kind, None)
    }

    /// Also bind module, family, count, ordered kinds, lengths and hashes to
    /// the original writer's trusted [`AppendStats::key`].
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use tempfile::tempdir;

    use crate::oleanz::tests::make_synthetic_olean;
    #[test]
    fn hydrate_verified_appendpack_holds_budget_and_publishes_only_trusted_bytes() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("local.pmap");
        let pack = OleanzAppendPack::create(&path, PackLimits::default()).unwrap();
        let bytes = crate::packfile::testing::valid_olean_region(
            crate::packfile::BASE_WINDOW.start,
            1200,
            None,
        );
        let stats = pack
            .append_module_group_default(
                "M",
                GroupKind::Olean,
                &[GroupMemberInput {
                    file_kind: FileKind::Olean,
                    bytes: &bytes,
                }],
            )
            .unwrap();
        pack.seal_index().unwrap();
        let digest = pack.index_digest().unwrap();
        drop(pack);
        let pack = OleanzAppendPack::open_verified(&path, PackLimits::default(), digest).unwrap();
        let store = LocalStore::open(dir.path().join("cas"), stats.raw_bytes).unwrap();
        let gate = InflightRawGate::new(stats.raw_bytes - 1);
        let hydrate = |key, cancel| {
            pack.hydrate_into_local_store(
                "M",
                GroupKind::Olean,
                key,
                &store,
                &gate,
                &AtomicBool::new(cancel),
            )
        };
        assert!(matches!(
            hydrate(stats.key, true),
            Err(AppendPackError::Admission(GateError::Cancelled))
        ));
        assert!(matches!(
            hydrate(blake3::hash(b"wrong"), false),
            Err(AppendPackError::HashMismatch)
        ));
        assert_eq!(gate.active_workers(), 0);
        assert_eq!(store.usage().used, 0);
        let pins = hydrate(stats.key, false).unwrap();
        assert_eq!(gate.inflight_bytes(), 0);
        assert_eq!(store.shrink_to(0), stats.raw_bytes);
        let path = pins[0].path();
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
        drop(pins);
        crate::local_store::remove(&path).unwrap();
        std::fs::write(&path, vec![0; bytes.len()]).unwrap();
        crate::local_store::set_read_only(&path).unwrap();
        let repaired = hydrate(stats.key, false).unwrap();
        assert_eq!(std::fs::read(repaired[0].path()).unwrap(), bytes);
        drop(repaired);
        assert_eq!(store.shrink_to(0), 0);
    }

    #[test]
    fn oleanz_s4_and_s11_multi_module_roundtrip_and_sealed_open() {
        let dir = tempdir().unwrap();
        let pack_path = dir.path().join("mathlib_subset.pmap");
        let pack = OleanzAppendPack::create(&pack_path, PackLimits::default()).unwrap();

        type ExpectedFrames = HashMap<(String, GroupKind), (u64, Vec<Vec<u8>>)>;
        let mut expected_frames = ExpectedFrames::new();
        for i in 0..6u64 {
            let name = format!("Mathlib.Bridge.Mod{i}");
            let base = 0x10_0000_0000u64 + i * 0x0100_0000;
            let olean = make_synthetic_olean(base, 1200 + (i as usize) * 80, 0);
            let server = make_synthetic_olean(base + 0x20_0000, 400, 0);
            let priv_ = make_synthetic_olean(base + 0x40_0000, 600, 0);
            let ir_sig = make_synthetic_olean(base + 0x60_0000, 200, 0);
            let ir = make_synthetic_olean(base + 0x80_0000, 500, 0);

            let mode = if i % 2 == 0 {
                TransformMode::S4
            } else {
                TransformMode::S11
            };
            let st_o = pack
                .append_module_group(
                    &name,
                    GroupKind::Olean,
                    &[
                        GroupMemberInput {
                            file_kind: FileKind::Olean,
                            bytes: &olean,
                        },
                        GroupMemberInput {
                            file_kind: FileKind::OleanServer,
                            bytes: &server,
                        },
                        GroupMemberInput {
                            file_kind: FileKind::OleanPrivate,
                            bytes: &priv_,
                        },
                    ],
                    mode,
                    DEFAULT_OLEANZ_ZSTD_LEVEL,
                )
                .unwrap();
            assert_eq!(
                st_o.codec,
                if mode == TransformMode::S4 {
                    FrameCodec::OleanzS4
                } else {
                    FrameCodec::OleanzS11
                }
            );
            assert!(st_o.frame_bytes * 2 < st_o.raw_bytes);
            expected_frames.insert(
                (name.clone(), GroupKind::Olean),
                (st_o.frame_bytes, vec![olean, server, priv_]),
            );

            let st_ir = pack
                .append_module_group_default(
                    &name,
                    GroupKind::Ir,
                    &[
                        GroupMemberInput {
                            file_kind: FileKind::IrSig,
                            bytes: &ir_sig,
                        },
                        GroupMemberInput {
                            file_kind: FileKind::Ir,
                            bytes: &ir,
                        },
                    ],
                )
                .unwrap();
            assert_eq!(st_ir.codec, FrameCodec::OleanzS4);
            expected_frames.insert((name, GroupKind::Ir), (st_ir.frame_bytes, vec![ir_sig, ir]));
        }

        let idx_len = pack.seal_index().unwrap();
        assert!(idx_len > 16);
        assert!(matches!(
            pack.seal_index(),
            Err(AppendPackError::PackSealed)
        ));

        // Reopen read-only -> must hit sealed footer index.
        let ro = OleanzAppendPack::open_readonly(&pack_path, PackLimits::default()).unwrap();
        let sum = ro.summary();
        assert!(sum.sealed);
        assert_eq!(sum.module_count, 6);
        assert_eq!(sum.group_count, 12);

        // Random single-module O(1) read -> 1.000x exact frame read amp & bit-exact content.
        for i in [4u64, 1, 5, 0, 3, 2] {
            let name = format!("Mathlib.Bridge.Mod{i}");
            let groups = ro.read_module(&name).unwrap();
            assert_eq!(groups.len(), 2);
            for g in groups {
                let (exp_frame_bytes, exp_segs) = &expected_frames[&(name.clone(), g.group_kind)];
                assert_eq!(
                    g.disk_bytes_read, *exp_frame_bytes,
                    "1.000x read amp violated: read {} vs frame {}",
                    g.disk_bytes_read, exp_frame_bytes
                );
                assert_eq!(g.members.len(), exp_segs.len());
                for (m, exp) in g.members.iter().zip(exp_segs.iter()) {
                    assert_eq!(&m.bytes, exp);
                    assert_eq!(m.hash, blake3::hash(exp));
                }
            }
        }
    }

    #[test]
    fn legacy_pmpl_v0_backward_compatibility_and_mixed_pack() {
        let dir = tempdir().unwrap();
        let pack_path = dir.path().join("mixed_legacy_and_oleanz.pmap");

        // 1. Hand-craft a raw PMPL (flags=0x00) frame directly on disk matching
        // `pmev-store/src/payload.rs` byte-for-byte.
        let legacy_payload_raw = b"theorem goldbach_demo : 2 + 2 = 4 := rfl\n".repeat(64);
        let legacy_hash = blake3::hash(&legacy_payload_raw);
        let legacy_comp = zstd::bulk::compress(&legacy_payload_raw, 3).unwrap();
        let mut raw_hdr = [0u8; FRAME_HEADER_LEN];
        raw_hdr[0..4].copy_from_slice(b"PMPL");
        raw_hdr[4..36].copy_from_slice(legacy_hash.as_bytes());
        raw_hdr[36] = 0; // legacy flags = 0
        raw_hdr[40..44].copy_from_slice(&(legacy_comp.len() as u32).to_le_bytes());
        let crc = crc32_ieee(&[&raw_hdr[4..44], &legacy_comp]);
        raw_hdr[44..48].copy_from_slice(&crc.to_le_bytes());
        {
            let mut f = File::create(&pack_path).unwrap();
            f.write_all(&raw_hdr).unwrap();
            f.write_all(&legacy_comp).unwrap();
            f.sync_all().unwrap();
        }

        // 2. Open with OleanzAppendPack -> must recover legacy frame & allow appending OleanZ!
        let pack = OleanzAppendPack::recover_local(&pack_path, PackLimits::default()).unwrap();
        assert_eq!(pack.summary().legacy_blob_count, 1);
        assert_eq!(
            pack.read_legacy_blob(legacy_hash.as_bytes()).unwrap(),
            legacy_payload_raw
        );

        let olean = make_synthetic_olean(0x10_0000_0000, 900, 0);
        pack.append_module_group_default(
            "Mixed.Mod",
            GroupKind::Olean,
            &[GroupMemberInput {
                file_kind: FileKind::Olean,
                bytes: &olean,
            }],
        )
        .unwrap();
        let second_legacy = b"legacy-second-blob-bytes".repeat(16);
        let second_hash = blake3::hash(&second_legacy);
        pack.append_legacy_zstd_frame(*second_hash.as_bytes(), &second_legacy, 3)
            .unwrap();
        pack.seal_index().unwrap();

        // 3. Reopen read-only via sealed index -> both legacy blobs AND OleanZ group work!
        let ro = OleanzAppendPack::open_readonly(&pack_path, PackLimits::default()).unwrap();
        assert_eq!(ro.summary().legacy_blob_count, 2);
        assert_eq!(ro.summary().module_count, 1);
        assert_eq!(
            ro.read_legacy_blob(legacy_hash.as_bytes()).unwrap(),
            legacy_payload_raw
        );
        assert_eq!(
            ro.read_legacy_blob(second_hash.as_bytes()).unwrap(),
            second_legacy
        );
        let decoded = ro.read_module_group("Mixed.Mod", GroupKind::Olean).unwrap();
        assert_eq!(decoded.members[0].bytes, olean);
    }

    #[test]
    fn prefilter_opaque_and_sub1k_fallback_still_roundtrips_cleanly() {
        let dir = tempdir().unwrap();
        let pack_path = dir.path().join("prefilter_fallback.pmap");
        let pack = OleanzAppendPack::create(&pack_path, PackLimits::default()).unwrap();

        let tiny = make_synthetic_olean(0x10_0000_0000, 8, 0);
        assert!(tiny.len() < 1024);
        let st_tiny = pack
            .append_module_group_default(
                "Tiny.Mod",
                GroupKind::Olean,
                &[GroupMemberInput {
                    file_kind: FileKind::Olean,
                    bytes: &tiny,
                }],
            )
            .unwrap();
        assert_eq!(st_tiny.codec, FrameCodec::RawFallbackGroup);

        let opaque = make_synthetic_olean(0x10_0000_0000, 10, 64 * 1024);
        let st_opaque = pack
            .append_module_group_default(
                "Opaque.BigSarr",
                GroupKind::Olean,
                &[GroupMemberInput {
                    file_kind: FileKind::Olean,
                    bytes: &opaque,
                }],
            )
            .unwrap();
        assert_eq!(st_opaque.codec, FrameCodec::RawFallbackGroup);

        assert_eq!(
            pack.read_module_group("Tiny.Mod", GroupKind::Olean)
                .unwrap()
                .members[0]
                .bytes,
            tiny
        );
        assert_eq!(
            pack.read_module_group("Opaque.BigSarr", GroupKind::Olean)
                .unwrap()
                .members[0]
                .bytes,
            opaque
        );
    }

    #[test]
    fn crash_recovery_truncates_incomplete_and_corrupt_tail() {
        let dir = tempdir().unwrap();
        let pack_path = dir.path().join("crash_tail.pmap");
        let m1 = make_synthetic_olean(0x10_0000_0000, 600, 0);
        let m2 = make_synthetic_olean(0x10_0100_0000, 700, 0);
        let valid_len = {
            let pack = OleanzAppendPack::create(&pack_path, PackLimits::default()).unwrap();
            pack.append_module_group_default(
                "Crash.M1",
                GroupKind::Olean,
                &[GroupMemberInput {
                    file_kind: FileKind::Olean,
                    bytes: &m1,
                }],
            )
            .unwrap();
            pack.append_module_group_default(
                "Crash.M2",
                GroupKind::Olean,
                &[GroupMemberInput {
                    file_kind: FileKind::Olean,
                    bytes: &m2,
                }],
            )
            .unwrap();
            pack.summary().file_bytes
        };

        // Simulate power-loss half-written trailing frame.
        {
            let mut f = OpenOptions::new().append(true).open(&pack_path).unwrap();
            f.write_all(b"PMPL").unwrap();
            f.write_all(&[0xDEu8; 77]).unwrap();
            f.sync_all().unwrap();
        }
        assert!(std::fs::metadata(&pack_path).unwrap().len() > valid_len);

        let recovered = OleanzAppendPack::recover_local(&pack_path, PackLimits::default()).unwrap();
        assert_eq!(recovered.summary().file_bytes, valid_len);
        assert_eq!(std::fs::metadata(&pack_path).unwrap().len(), valid_len);
        assert_eq!(
            recovered
                .read_module_group("Crash.M1", GroupKind::Olean)
                .unwrap()
                .members[0]
                .bytes,
            m1
        );
        assert_eq!(
            recovered
                .read_module_group("Crash.M2", GroupKind::Olean)
                .unwrap()
                .members[0]
                .bytes,
            m2
        );
    }

    #[test]
    fn corrupt_crc_and_member_blake3_tamper_rejected() {
        let dir = tempdir().unwrap();
        let pack_path = dir.path().join("tamper.pmap");
        let seg = make_synthetic_olean(0x10_0000_0000, 500, 0);
        let st = {
            let pack = OleanzAppendPack::create(&pack_path, PackLimits::default()).unwrap();
            let s = pack
                .append_module_group_default(
                    "Tamper.Mod",
                    GroupKind::Olean,
                    &[GroupMemberInput {
                        file_kind: FileKind::Olean,
                        bytes: &seg,
                    }],
                )
                .unwrap();
            pack.seal_index().unwrap();
            s
        };

        // 1. Flip a compressed payload byte -> caught by CRC32 mismatch on positioned read.
        {
            let mut f = OpenOptions::new()
                .read(true)
                .write(true)
                .open(&pack_path)
                .unwrap();
            let flip_pos = st.frame_offset + FRAME_HEADER_LEN as u64 + 12;
            f.seek(SeekFrom::Start(flip_pos)).unwrap();
            let mut b = [0u8; 1];
            f.read_exact(&mut b).unwrap();
            b[0] ^= 0xFF;
            f.seek(SeekFrom::Start(flip_pos)).unwrap();
            f.write_all(&b).unwrap();
            f.sync_all().unwrap();
        }
        let ro = OleanzAppendPack::open_readonly(&pack_path, PackLimits::default()).unwrap();
        assert!(matches!(
            ro.read_module_group("Tamper.Mod", GroupKind::Olean),
            Err(AppendPackError::CrcMismatch { .. })
        ));

        // 2. Forged frame with valid CRC32 + matching hdr key_hash, but tampered member BLAKE3.
        let forged_path = dir.path().join("forged_b3.pmap");
        let fake_raw = b"authentic-bytes-but-wrong-blake3-hash".repeat(4);
        let wrong_hash = blake3::hash(b"different-content");
        let zst_body = zstd::bulk::compress(&fake_raw, 3).unwrap();
        let meta = vec![(FileKind::Olean, fake_raw.len() as u64, wrong_hash)];
        let env = encode_group_envelope("Forged.Mod", GroupKind::Olean, &meta, &zst_body).unwrap();
        let key = compute_group_key_hash("Forged.Mod", GroupKind::Olean, &meta);
        let hdr = build_pmpl_header(&key, FRAME_FLAG_RAW_FALLBACK_GROUP, &env).unwrap();
        {
            let mut f = File::create(&forged_path).unwrap();
            f.write_all(&hdr).unwrap();
            f.write_all(&env).unwrap();
        }
        let ro2 = OleanzAppendPack::recover_local(&forged_path, PackLimits::default()).unwrap();
        assert!(matches!(
            ro2.read_module_group("Forged.Mod", GroupKind::Olean),
            Err(AppendPackError::HashMismatch)
        ));
    }

    #[test]
    fn bomb_and_hostile_window_log_27_rejected_without_oom() {
        let dir = tempdir().unwrap();

        // 1. Legacy PMPL (flags=0x00) 4,600x decompression bomb (32 MiB zeroes > 64 KiB cap).
        let bomb_path = dir.path().join("legacy_bomb.pmap");
        let bomb_zst = zstd::bulk::compress(&vec![0u8; 32 * 1024 * 1024], 3).unwrap();
        let key = [0x11u8; 32];
        let hdr = build_pmpl_header(&key, FRAME_FLAG_LEGACY_ZSTD, &bomb_zst).unwrap();
        {
            let mut f = File::create(&bomb_path).unwrap();
            f.write_all(&hdr).unwrap();
            f.write_all(&bomb_zst).unwrap();
        }
        let mut tight = PackLimits::constrained_edge();
        tight.max_segment_bytes = 64 * 1024;
        tight.max_group_bytes = 64 * 1024;
        let ro_bomb = OleanzAppendPack::recover_local(&bomb_path, tight).unwrap();
        assert!(matches!(
            ro_bomb.read_legacy_blob(&key),
            Err(AppendPackError::DecompressionBomb { limit: 65536 })
        ));

        // 2. Hostile zstd window_log = 27 (> MAX_ZSTD_WINDOW_LOG = 24) in RawFallbackGroup.
        let win_path = dir.path().join("hostile_window.pmap");
        let plain = vec![0x42u8; 4096];
        let mut enc = zstd::stream::write::Encoder::new(Vec::new(), 3).unwrap();
        enc.window_log(27).unwrap();
        enc.write_all(&plain).unwrap();
        let hostile_zst = enc.finish().unwrap();
        let meta = vec![(FileKind::Olean, plain.len() as u64, blake3::hash(&plain))];
        let env =
            encode_group_envelope("Hostile.Win27", GroupKind::Olean, &meta, &hostile_zst).unwrap();
        let gkey = compute_group_key_hash("Hostile.Win27", GroupKind::Olean, &meta);
        let ghdr = build_pmpl_header(&gkey, FRAME_FLAG_RAW_FALLBACK_GROUP, &env).unwrap();
        {
            let mut f = File::create(&win_path).unwrap();
            f.write_all(&ghdr).unwrap();
            f.write_all(&env).unwrap();
        }
        let ro_win = OleanzAppendPack::recover_local(&win_path, PackLimits::default()).unwrap();
        assert!(matches!(
            ro_win.read_module_group("Hostile.Win27", GroupKind::Olean),
            Err(AppendPackError::Zstd(_))
        ));
    }

    #[test]
    fn corrupt_footer_rejected_except_explicit_local_recovery() {
        let dir = tempdir().unwrap();
        let pack_path = dir.path().join("bad_footer.pmap");
        let seg = make_synthetic_olean(0x10_0000_0000, 400, 0);
        {
            let pack = OleanzAppendPack::create(&pack_path, PackLimits::default()).unwrap();
            pack.append_module_group_default(
                "Fallback.Mod",
                GroupKind::Olean,
                &[GroupMemberInput {
                    file_kind: FileKind::Olean,
                    bytes: &seg,
                }],
            )
            .unwrap();
            pack.seal_index().unwrap();
        }
        // Simulate an interrupted footer write.
        {
            let len = std::fs::metadata(&pack_path).unwrap().len();
            let mut f = OpenOptions::new()
                .read(true)
                .write(true)
                .open(&pack_path)
                .unwrap();
            f.seek(SeekFrom::Start(len - TRAILER_LEN as u64 - 2))
                .unwrap();
            let mut b = [0u8; 1];
            f.read_exact(&mut b).unwrap();
            b[0] ^= 0x55;
            f.seek(SeekFrom::Start(len - TRAILER_LEN as u64 - 2))
                .unwrap();
            f.write_all(&b).unwrap();
            f.sync_all().unwrap();
        }
        assert!(matches!(
            OleanzAppendPack::open_readonly(&pack_path, PackLimits::default()),
            Err(AppendPackError::CrcMismatch { .. })
        ));
        let ro = OleanzAppendPack::recover_local(&pack_path, PackLimits::default()).unwrap();
        assert!(!ro.summary().sealed);
        assert_eq!(ro.summary().module_count, 1);
        assert_eq!(
            ro.read_module_group("Fallback.Mod", GroupKind::Olean)
                .unwrap()
                .members[0]
                .bytes,
            seg
        );
    }

    #[test]
    fn constrained_edge_limits_enforced() {
        let dir = tempdir().unwrap();
        let pack_path = dir.path().join("edge_limits.pmap");
        let mut limits = PackLimits::constrained_edge();
        limits.max_segment_bytes = 2048;
        limits.max_group_bytes = 2048;

        let pack = OleanzAppendPack::create(&pack_path, limits).unwrap();
        let too_big = make_synthetic_olean(0x10_0000_0000, 200, 0);
        assert!(too_big.len() > 2048);
        assert!(matches!(
            pack.append_module_group_default(
                "Edge.TooBig",
                GroupKind::Olean,
                &[GroupMemberInput {
                    file_kind: FileKind::Olean,
                    bytes: &too_big,
                }],
            ),
            Err(AppendPackError::SegmentTooLarge { .. })
        ));
    }

    #[test]
    fn forged_footer_raw_bytes_mismatch_blocked_before_decode() {
        let dir = tempdir().unwrap();
        let pack_path = dir.path().join("forged_gate_bypass.pmap");
        let seg = make_synthetic_olean(0x10_0000_0000, 600, 0);
        let st = {
            let pack = OleanzAppendPack::create(&pack_path, PackLimits::default()).unwrap();
            pack.append_module_group_default(
                "Gate.Target",
                GroupKind::Olean,
                &[GroupMemberInput {
                    file_kind: FileKind::Olean,
                    bytes: &seg,
                }],
            )
            .unwrap()
        };

        // Craft a CRC-valid PMIX footer understating the decoded size.
        let mut fake_idx = PackIndex::default();
        fake_idx.insert_group(
            "Gate.Target".to_owned(),
            GroupLoc {
                group_kind: GroupKind::Olean,
                codec: st.codec,
                frame_offset: st.frame_offset,
                comp_len: (st.frame_bytes - FRAME_HEADER_LEN as u64) as u32,
                raw_bytes: 8,
            },
        );
        let footer = fake_idx.encode_footer().unwrap();
        let idx_off = std::fs::metadata(&pack_path).unwrap().len();
        let mut trailer = [0u8; TRAILER_LEN];
        trailer[0..8].copy_from_slice(&TRAILER_MAGIC);
        trailer[8..16].copy_from_slice(&idx_off.to_le_bytes());
        trailer[16..24].copy_from_slice(&(footer.len() as u64).to_le_bytes());
        {
            let mut f = OpenOptions::new().append(true).open(&pack_path).unwrap();
            f.write_all(&footer).unwrap();
            f.write_all(&trailer).unwrap();
            f.sync_all().unwrap();
        }

        let ro = OleanzAppendPack::open_readonly(&pack_path, PackLimits::default()).unwrap();
        assert!(ro.summary().sealed);
        assert!(matches!(
            ro.read_module_group("Gate.Target", GroupKind::Olean),
            Err(AppendPackError::LengthMismatch { expected: 8, .. })
        ));
    }

    #[test]
    fn forged_footer_module_alias_blocked() {
        let dir = tempdir().unwrap();
        let pack_path = dir.path().join("forged_alias.pmap");
        let seg = make_synthetic_olean(0x10_0000_0000, 400, 0);
        let st = {
            let pack = OleanzAppendPack::create(&pack_path, PackLimits::default()).unwrap();
            pack.append_module_group_default(
                "Real.ModuleB",
                GroupKind::Olean,
                &[GroupMemberInput {
                    file_kind: FileKind::Olean,
                    bytes: &seg,
                }],
            )
            .unwrap()
        };

        // Craft a valid-CRC sealed footer aliasing `"Victim.ModuleA"` to `"Real.ModuleB"`'s frame.
        let mut fake_idx = PackIndex::default();
        fake_idx.insert_group(
            "Victim.ModuleA".to_owned(),
            GroupLoc {
                group_kind: GroupKind::Olean,
                codec: st.codec,
                frame_offset: st.frame_offset,
                comp_len: (st.frame_bytes - FRAME_HEADER_LEN as u64) as u32,
                raw_bytes: st.raw_bytes,
            },
        );
        let footer = fake_idx.encode_footer().unwrap();
        let idx_off = std::fs::metadata(&pack_path).unwrap().len();
        let mut trailer = [0u8; TRAILER_LEN];
        trailer[0..8].copy_from_slice(&TRAILER_MAGIC);
        trailer[8..16].copy_from_slice(&idx_off.to_le_bytes());
        trailer[16..24].copy_from_slice(&(footer.len() as u64).to_le_bytes());
        {
            let mut f = OpenOptions::new().append(true).open(&pack_path).unwrap();
            f.write_all(&footer).unwrap();
            f.write_all(&trailer).unwrap();
            f.sync_all().unwrap();
        }

        let ro = OleanzAppendPack::open_readonly(&pack_path, PackLimits::default()).unwrap();
        assert!(matches!(
            ro.read_module_group("Victim.ModuleA", GroupKind::Olean),
            Err(AppendPackError::InvalidMetadata(_))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn dropping_writer_releases_lock_even_with_an_inherited_fd() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("pack");
        let limits = PackLimits::default();
        let pack = OleanzAppendPack::create(&path, limits).unwrap();
        // Keep the same open file description alive as a child would before exec.
        let _inherited = pack.read_file.try_clone().unwrap();
        assert!(OleanzAppendPack::recover_local(&path, limits).is_err());
        drop(pack);
        OleanzAppendPack::recover_local(&path, limits).unwrap();
    }

    #[test]
    fn strict_seal_is_required_and_never_repaired() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("strict");
        let limits = PackLimits::default();
        let pack = OleanzAppendPack::create(&path, limits).unwrap();
        let opaque = 0xec30a437u32.to_le_bytes();
        let members = [GroupMemberInput {
            file_kind: FileKind::Olean,
            bytes: &opaque,
        }];
        pack.append_module_group_default("A", GroupKind::Olean, &members)
            .unwrap();
        assert!(OleanzAppendPack::create(&path, limits).is_err());
        assert!(OleanzAppendPack::recover_local(&path, limits).is_err());
        assert!(OleanzAppendPack::open_readonly(&path, limits).is_err());
        assert!(pack
            .append_module_group_default("A", GroupKind::Olean, &members)
            .is_err());
        assert!(pack
            .append_module_group_default("B", GroupKind::Ir, &members)
            .is_err());
        assert!(pack
            .append_module_group_default("B", GroupKind::Olean, &[members[0]; 2])
            .is_err());
        assert!(pack
            .append_module_group_default(
                "B",
                GroupKind::Olean,
                &[GroupMemberInput {
                    file_kind: FileKind::Olean,
                    bytes: &[]
                }]
            )
            .is_err());
        pack.seal_index().unwrap();
        drop(pack);
        assert!(matches!(
            OleanzAppendPack::recover_local(&path, limits),
            Err(AppendPackError::PackSealed)
        ));
        assert!(matches!(
            OleanzAppendPack::open_verified(&path, limits, blake3::hash(b"wrong")),
            Err(AppendPackError::HashMismatch)
        ));
        let ro = OleanzAppendPack::open_readonly(&path, limits).unwrap();
        assert_eq!(
            ro.read_module_group("A", GroupKind::Olean).unwrap().members[0].bytes,
            opaque
        );
        OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(&[1])
            .unwrap();
        let original = std::fs::read(&path).unwrap();
        assert!(ro.read_module_group("A", GroupKind::Olean).is_err());
        assert!(OleanzAppendPack::open_readonly(&path, limits).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), original);
    }

    #[cfg(unix)]
    #[test]
    fn reject_symlink_fifo_and_replaced_pack() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("pack");
        let limits = PackLimits::default();
        let pack = OleanzAppendPack::create(&path, limits).unwrap();
        let raw = b"legacy";
        let key = *blake3::hash(raw).as_bytes();
        pack.append_legacy_zstd_frame(key, raw, 4).unwrap();
        pack.seal_index().unwrap();
        drop(pack);
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        let fifo = dir.path().join("fifo");
        assert!(std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success());
        for p in [link, fifo] {
            assert!(OleanzAppendPack::open_readonly(&p, limits).is_err());
            assert!(OleanzAppendPack::recover_local(&p, limits).is_err());
        }
        let ro = OleanzAppendPack::open_readonly(&path, limits).unwrap();
        let replacement = dir.path().join("replacement");
        std::fs::copy(&path, &replacement).unwrap();
        std::fs::rename(replacement, &path).unwrap();
        assert!(ro.read_legacy_blob(&key).is_err());
    }

    #[test]
    fn fallback_and_legacy_window_and_exact_frame_boundaries() {
        let raw = [7; 4096];
        for log in 24..=31 {
            let mut encoder = zstd::stream::write::Encoder::new(Vec::new(), 4).unwrap();
            encoder.window_log(log).unwrap();
            encoder.write_all(&raw).unwrap();
            let frame = encoder.finish().unwrap();
            assert_eq!(frame[5] >> 3, log as u8 - 10);
            for expected in [None, Some(4096)] {
                let decode = |b: &[u8]| decompress_zstd_bounded(b, expected, 4096, 31);
                if log == 24 {
                    assert_eq!(decode(&frame).unwrap(), raw);
                    assert!(decode(&frame[..frame.len() - 1]).is_err());
                    let mut splice = frame.clone();
                    splice.extend(zstd::bulk::compress(&[], 4).unwrap());
                    assert!(decode(&splice).is_err());
                } else {
                    assert!(matches!(decode(&frame), Err(AppendPackError::Zstd(_))));
                }
            }
        }
    }
}
