//! Non-solid PMPL frames, one per module family. PMIX v1 indexes offsets
//! and lengths. A fixed 24-byte PMAPTRL1 trailer must end the file.
//!
//! CRC32 covers the PMPL header (bytes 4..44) and payload, and separately
//! covers the index. These checks and the embedded member hashes only detect
//! corruption. For distributed data, authenticate transport bytes and supply
//! independent index and group digests to [`OleanzAppendPack::open_verified`]
//! and [`OleanzAppendPack::read_module_group_verified`]. Only local writers
//! may recover an interrupted append.

mod error;
mod file;
mod frame;
mod index;
mod limits;
mod open;
mod read;
mod write;

use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError, RwLock};

use blake3::Hash;

use crate::packfile::FileKind;
pub use error::{AppendPackError, Result};
use file::{check_file, WriteState};
pub(crate) use frame::{check_members, compute_group_key_hash, crc32_ieee};
use index::PackIndex;
pub use limits::{
    PackLimits, DEFAULT_MAX_FRAME_BYTES, DEFAULT_MAX_INDEX_BYTES, DEFAULT_OLEANZ_ZSTD_LEVEL,
};

#[cfg(test)]
use crate::inflight_gate::GateError;
#[cfg(test)]
use std::{fs::OpenOptions, io};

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
