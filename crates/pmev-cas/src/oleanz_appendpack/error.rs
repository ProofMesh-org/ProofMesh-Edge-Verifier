use super::GroupKind;
use crate::inflight_gate::GateError;
use crate::local_store::StoreError;
use crate::oleanz::{OleanzError, MAX_GROUP_SEGS};
use std::io;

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
