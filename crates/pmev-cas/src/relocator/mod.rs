//! Bounded relocation of Lean `.olean` groups and deterministic address slots.
//!
//! Checked against Lean v4.36.0 (`src/library/module.cpp`, `src/runtime/compact.cpp`,
//! `src/include/lean/lean.h`).
//!
//! A file is an 88-byte header, one root pointer, then tightly packed 8-byte aligned objects.
//! Every pointer equals `base_addr + file offset`, header included. The parts of one module
//! (`.olean`, `.olean.server`, `.olean.private`, and likewise `.ir.sig`, `.ir`) come from one
//! compactor: each later part starts at the next 64 KiB boundary after the previous one and may
//! point into any earlier part. A group therefore moves as a unit, by a single delta.
//!
//! The compactor emits children before parents, so a valid pointer always targets the start of
//! an object that was already scanned. Enforcing this bounds the walk and rules out cycles,
//! forward references, interior pointers and overlapping objects.

use thiserror::Error;

mod libraries;
mod module_data;
mod scan;
mod slots;

pub use libraries::LibraryReservations;
pub use module_data::{check_module_parts, module_imports};
use scan::scan;
pub use slots::{Slot, SlotError, SlotTable};

pub const HEADER_LEN: usize = 88;
/// Alignment of `base_addr`: the Windows mapping granularity, used by Lean on every platform.
pub const REGION_ALIGN: u64 = 1 << 16;
/// Upper bound for one file. The largest file in the Lean 4.36.0 toolchain is far below this.
pub const MAX_PART_BYTES: usize = 1 << 31;
pub const MAX_PARTS: usize = 3;

/// Address pool `[64 GiB, 448 GiB)` from the blueprint.
pub const POOL_START: u64 = 0x10_0000_0000;
pub const POOL_END: u64 = 0x70_0000_0000;
/// Never allocated. With 39-bit addresses arm64 loads PIE executables at
/// `2 * 2^39 / 3 = 0x55_5555_5554` plus up to 64 GiB of randomization, followed by the heap.
pub const POOL_HOLE_START: u64 = 0x55_0000_0000;
pub const POOL_HOLE_END: u64 = 0x66_0000_0000;

const MARKER: &[u8; 5] = b"olean";
const FORMAT_VERSION: u8 = 2;
const FLAG_GMP: u8 = 1;
const FIRST_OBJECT: usize = HEADER_LEN + 8;
/// Lean user space ends here on every supported platform; keeps all address sums in range.
const ADDRESS_LIMIT: u64 = 1 << 47;

const TAG_MAX_CTOR: u8 = 243;
const TAG_PROMISE: u8 = 244;
const TAG_CLOSURE: u8 = 245;
const TAG_ARRAY: u8 = 246;
const TAG_SCALAR_ARRAY: u8 = 248;
const TAG_STRING: u8 = 249;
const TAG_MPZ: u8 = 250;
const TAG_THUNK: u8 = 251;
const TAG_TASK: u8 = 252;
const TAG_REF: u8 = 253;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum OleanError {
    #[error("expected 1 to {MAX_PARTS} parts, got {0}")]
    PartCount(usize),
    #[error("part {0}: larger than {MAX_PART_BYTES} bytes")]
    PartTooLarge(usize),
    #[error("part {part}: truncated")]
    Truncated { part: usize },
    #[error("part {part}: missing olean marker")]
    BadMarker { part: usize },
    /// Includes version 3 snapshots, which carry closures and code pointers.
    #[error("part {part}: unsupported olean version {version}")]
    UnsupportedVersion { part: usize, version: u8 },
    #[error("part {part}: unsupported olean flags {flags:#x}")]
    UnsupportedFlags { part: usize, flags: u8 },
    #[error("part {part}: toolchain differs from the first part")]
    MixedToolchain { part: usize },
    /// The base is unaligned, out of range, or does not follow the previous part.
    #[error("part {part}: invalid base {base:#x}")]
    BadBase { part: usize, base: u64 },
    #[error("part {part}: object at {offset:#x}: {reason}")]
    BadObject {
        part: usize,
        offset: usize,
        reason: &'static str,
    },
    #[error("part {part}: invalid pointer {value:#x} at {offset:#x}")]
    BadPointer {
        part: usize,
        offset: usize,
        value: u64,
    },
    #[error("root object is not Lean.ModuleData")]
    NotModuleData,
    /// A `module` without its `.olean.server` or `.olean.private` part, or the reverse.
    #[error("isModule is {is_module} but {parts} part(s) are present; a module needs .olean, .olean.server and .olean.private")]
    IncompleteModule { is_module: bool, parts: usize },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub flags: u8,
    /// NUL padded, as stored.
    pub lean_version: [u8; 33],
    /// NUL padded, as stored.
    pub githash: [u8; 40],
    pub base_addr: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GroupInfo {
    /// `base_addr` of the first part.
    pub base: u64,
    /// Bytes from `base` to the end of the last part, rounded up to [`REGION_ALIGN`].
    pub span: u64,
    pub objects: u64,
    /// Pointers that depend on the base, root pointers included.
    pub pointers: u64,
}

fn u64_at(bytes: &[u8], at: usize) -> Option<u64> {
    let raw = bytes.get(at..at.checked_add(8)?)?;
    Some(u64::from_le_bytes(raw.try_into().ok()?))
}

/// Parses and checks one header. `part` is only used in errors.
pub fn parse_header(bytes: &[u8], part: usize) -> Result<Header, OleanError> {
    if bytes.len() < 5 || &bytes[..5] != MARKER {
        return Err(OleanError::BadMarker { part });
    }
    if bytes.len() < HEADER_LEN {
        return Err(OleanError::Truncated { part });
    }
    let version = bytes[5];
    if version != FORMAT_VERSION {
        return Err(OleanError::UnsupportedVersion { part, version });
    }
    let flags = bytes[6];
    if flags & !FLAG_GMP != 0 {
        return Err(OleanError::UnsupportedFlags { part, flags });
    }
    let mut lean_version = [0; 33];
    lean_version.copy_from_slice(&bytes[7..40]);
    let mut githash = [0; 40];
    githash.copy_from_slice(&bytes[40..80]);
    let base_addr = u64_at(bytes, 80).ok_or(OleanError::Truncated { part })?;
    if !base_addr.is_multiple_of(REGION_ALIGN) || base_addr >= ADDRESS_LIMIT {
        return Err(OleanError::BadBase {
            part,
            base: base_addr,
        });
    }
    Ok(Header {
        flags,
        lean_version,
        githash,
        base_addr,
    })
}

/// Validates every object and pointer of a group without copying it.
pub fn verify_group(parts: &[&[u8]]) -> Result<GroupInfo, OleanError> {
    scan(parts, |_, _, _| {})
}

/// Validates a group and returns copies whose first part is based at `new_base`.
///
/// Only the pointers and the `base_addr` fields change, so relocating back to the original base
/// restores the input byte for byte.
pub fn relocate_group(
    parts: &[&[u8]],
    new_base: u64,
) -> Result<(Vec<Vec<u8>>, GroupInfo), OleanError> {
    let bad_base = OleanError::BadBase {
        part: 0,
        base: new_base,
    };
    if !new_base.is_multiple_of(REGION_ALIGN) || new_base >= ADDRESS_LIMIT {
        return Err(bad_base);
    }
    if let Some(index) = parts.iter().position(|p| p.len() > MAX_PART_BYTES) {
        return Err(OleanError::PartTooLarge(index));
    }
    if parts.is_empty() || parts.len() > MAX_PARTS {
        return Err(OleanError::PartCount(parts.len()));
    }
    let old_base = parse_header(parts[0], 0)?.base_addr;
    // Two's complement delta: every checked pointer lies in `[old_base, old_base + span)`, and
    // the target range is checked below, so the wrapped sums are exact.
    let delta = new_base.wrapping_sub(old_base);
    let mut out: Vec<Vec<u8>> = parts.iter().map(|p| p.to_vec()).collect();
    let mut info = scan(parts, |part, at, value| {
        out[part][at..at + 8].copy_from_slice(&value.wrapping_add(delta).to_le_bytes());
    })?;
    if new_base + info.span > ADDRESS_LIMIT {
        return Err(bad_base);
    }
    for (index, bytes) in out.iter_mut().enumerate() {
        let base = parse_header(parts[index], index)?.base_addr;
        bytes[80..HEADER_LEN].copy_from_slice(&base.wrapping_add(delta).to_le_bytes());
    }
    info.base = new_base;
    Ok((out, info))
}

#[cfg(test)]
mod tests;
