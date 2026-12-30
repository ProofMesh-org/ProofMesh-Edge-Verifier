//! Non-solid PMPL frames, one per module family. PMIX v1 indexes offsets
//! and lengths. A fixed 24-byte PMAPTRL1 trailer must end the file.
//!
//! CRC32 covers the PMPL header (bytes 4..44) and payload, and separately
//! covers the index. These checks and the embedded member hashes only detect
//! corruption. For distributed data, authenticate transport bytes and supply
//! independent index and group digests to [`OleanzAppendPack::open_verified`]
//! and [`OleanzAppendPack::read_module_group_verified`]. Only local writers
//! may recover an interrupted append.

mod file;
mod frame;
mod index;
mod read;
mod write;

use std::fs::{File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError, RwLock};

use blake3::Hash;

use crate::inflight_gate::GateError;
use crate::local_store::StoreError;
use crate::oleanz::{
    DecodeLimits, OleanzError, MAX_GROUP_RAW_LEN, MAX_GROUP_SEGS, MAX_ZSTD_WINDOW_LOG,
};
use crate::packfile::{open_no_follow, FileKind, MAX_FILE_LEN};
use file::{check_file, WriteState};
pub(crate) use frame::{check_members, compute_group_key_hash, crc32_ieee};
use index::{load_sealed_index, scan_pmpl_frames, PackIndex};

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

/// 8-byte trailer magic placed at `file_len - 24` when the pack is sealed.
pub const TRAILER_MAGIC: [u8; 8] = *b"PMAPTRL1";
/// Fixed 24-byte trailer (`[TRAILER_MAGIC: 8B][index_offset: u64 LE][index_len: u64 LE]`).
pub const TRAILER_LEN: usize = 24;

const MAX_MODULE_NAME_BYTES: usize = 4096;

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

pub(crate) struct VerifiedPmozGroup {
    pub members: Vec<(FileKind, u64, Hash)>,
    pub frame: Vec<u8>,
    pub disk_bytes: u64,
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
}

#[cfg(test)]
mod tests;
