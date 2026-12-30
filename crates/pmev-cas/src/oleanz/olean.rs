//! Lean 4 `.olean` / `.ir` v1/v2 compacted-region object scanner with
//! byte-composition telemetry (for the O(1) structural pre-filter) and
//! full GMP (24B header) + non-GMP (32B header, matching `relocator.rs`) `TAG_MPZ` framing.

use super::io_bits::{r_u16, r_u32, r_u64};

pub(crate) const OLEAN_MAGIC: &[u8; 5] = b"olean";
pub(crate) const TAG_MAX_CTOR: u8 = 243;
pub(crate) const TAG_ARRAY: u8 = 246;
pub(crate) const TAG_SCALAR_ARRAY: u8 = 248;
pub(crate) const TAG_STRING: u8 = 249;
pub(crate) const TAG_MPZ: u8 = 250;

#[derive(Clone, Copy, Debug)]
pub(crate) struct OleanHeader {
    pub(crate) version: u8,
    pub(crate) flags: u8,
    /// Excluding the 8-byte `root_ptr`.
    pub(crate) header_len: usize,
    pub(crate) base_addr: u64,
}

impl OleanHeader {
    pub(crate) fn parse(b: &[u8]) -> Option<Self> {
        if b.len() < 64 || &b[..5] != OLEAN_MAGIC {
            return None;
        }
        let version = b[5];
        let (header_len, flags) = match version {
            1 => (56usize, 1u8),
            2 => {
                if b.len() < 96 {
                    return None;
                }
                (88usize, b[6])
            }
            _ => return None,
        };
        if b.len() < header_len + 8 {
            return None;
        }
        let base_addr = r_u64(b, header_len - 8).ok()?;
        Some(Self {
            version,
            flags,
            header_len,
            base_addr,
        })
    }

    #[inline(always)]
    pub(crate) fn is_gmp(&self) -> bool {
        (self.flags & 1) != 0
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct ObjHeader {
    pub(crate) sz: u16,
    pub(crate) other: u8,
    pub(crate) tag: u8,
    pub(crate) raw_len: usize,
    pub(crate) aligned_len: usize,
    pub(crate) is_standard: bool,
}

#[inline(always)]
pub(crate) fn align8(n: usize) -> Option<usize> {
    n.checked_add(7).map(|x| x & !7)
}

/// Byte width of the `TAG_MPZ` prefix (header + metadata + `d` limb pointer) and metadata slice.
/// - GMP (`flags & 1 != 0`): 8B obj hdr + 8B `(alloc:u32, size:i32)` + 8B `d_ptr` = 24B prefix; 8B limbs.
/// - Non-GMP (`flags & 1 == 0`, Lean 4.36.0 `compact.cpp` / `relocator.rs:288-291`):
///   8B obj hdr + 16B `(sign:u64, digits:u64)` + 8B `d_ptr` = 32B prefix; 4B limbs.
#[inline(always)]
pub(crate) fn mpz_meta_len(gmp: bool) -> usize {
    if gmp {
        8
    } else {
        16
    }
}

#[inline(always)]
pub(crate) fn mpz_prefix_len(gmp: bool) -> usize {
    if gmp {
        24
    } else {
        32
    }
}

#[inline(always)]
pub(crate) fn mpz_limb_bytes(meta: &[u8], gmp: bool) -> Option<usize> {
    if gmp {
        if meta.len() < 8 {
            return None;
        }
        let cnt = i32::from_le_bytes([meta[4], meta[5], meta[6], meta[7]]);
        (cnt.unsigned_abs() as usize).checked_mul(8)
    } else {
        if meta.len() < 16 {
            return None;
        }
        let digits = u64::from_le_bytes([
            meta[8], meta[9], meta[10], meta[11], meta[12], meta[13], meta[14], meta[15],
        ]);
        usize::try_from(digits).ok()?.checked_mul(4)
    }
}

/// Inspect one 8-byte-aligned object at `at`. Returns `None` if framing cannot be guaranteed.
pub(crate) fn inspect_object(b: &[u8], at: usize, hdr: &OleanHeader) -> Option<ObjHeader> {
    let rem = b.len().checked_sub(at)?;
    if rem < 8 {
        return None;
    }
    let rc = r_u32(b, at).ok()?;
    let sz = r_u16(b, at + 4).ok()?;
    let other = b[at + 6];
    let tag = b[at + 7];

    let (raw_len, body_std) = if tag <= TAG_MAX_CTOR {
        let min_sz = 8usize + usize::from(other) * 8;
        let rl = usize::from(sz);
        if rl < min_sz || rl > rem {
            return None;
        }
        (rl, rc == 0)
    } else if tag == TAG_ARRAY {
        if rem < 24 {
            return None;
        }
        let n = usize::try_from(r_u64(b, at + 8).ok()?).ok()?;
        let cap = usize::try_from(r_u64(b, at + 16).ok()?).ok()?;
        if cap != n {
            return None;
        }
        let rl = 24usize.checked_add(n.checked_mul(8)?)?;
        if rl > rem {
            return None;
        }
        (rl, rc == 0 && sz == 1 && other == 0)
    } else if tag == TAG_SCALAR_ARRAY {
        if rem < 24 {
            return None;
        }
        let n = usize::try_from(r_u64(b, at + 8).ok()?).ok()?;
        let cap = usize::try_from(r_u64(b, at + 16).ok()?).ok()?;
        if cap != n {
            return None;
        }
        let rl = 24usize.checked_add(n.checked_mul(usize::from(other))?)?;
        if rl > rem {
            return None;
        }
        (rl, rc == 0 && sz == 1)
    } else if tag == TAG_STRING {
        if rem < 32 {
            return None;
        }
        let n = usize::try_from(r_u64(b, at + 8).ok()?).ok()?;
        let cap = usize::try_from(r_u64(b, at + 16).ok()?).ok()?;
        let chars = r_u64(b, at + 24).ok()?;
        if n == 0 || cap != n {
            return None;
        }
        let rl = 32usize.checked_add(n)?;
        if rl > rem {
            return None;
        }
        let slen = n - 1;
        let payload = &b[at + 32..at + 32 + slen];
        let nul_ok = b[at + 32 + slen] == 0;
        let chars_ok = if payload.is_ascii() {
            chars == slen as u64
        } else {
            match std::str::from_utf8(payload) {
                Ok(s) => chars == s.chars().count() as u64,
                Err(_) => false,
            }
        };
        (rl, rc == 0 && sz == 1 && other == 0 && nul_ok && chars_ok)
    } else if tag == TAG_MPZ {
        let gmp = hdr.is_gmp();
        let prefix = mpz_prefix_len(gmp);
        let meta_len = mpz_meta_len(gmp);
        if rem < prefix {
            return None;
        }
        let bl = mpz_limb_bytes(&b[at + 8..at + 8 + meta_len], gmp)?;
        let rl = prefix.checked_add(bl)?;
        if rl > rem {
            return None;
        }
        if hdr.version == 1 && rl != usize::from(sz) {
            return None;
        }
        let d_ptr = r_u64(b, at + 8 + meta_len).ok()?;
        let expected_d = hdr.base_addr.wrapping_add((at + prefix) as u64);
        let std = rc == 0 && sz == (rl as u16) && other == 0 && d_ptr == expected_d;
        (rl, std)
    } else {
        let rl = usize::from(sz);
        if rl < 8 || rl > rem {
            return None;
        }
        (rl, true)
    };

    let aligned_len = align8(raw_len)?;
    if aligned_len > rem {
        return None;
    }
    let pad_ok = b[at + raw_len..at + aligned_len].iter().all(|&x| x == 0);
    Some(ObjHeader {
        sz,
        other,
        tag,
        raw_len,
        aligned_len,
        is_standard: body_std && pad_ok,
    })
}

pub(crate) struct ScannedSegment {
    pub(crate) header: OleanHeader,
    pub(crate) len: usize,
    pub(crate) obj_count: u32,
    pub(crate) has_exceptions: bool,
    /// Bytes belonging to opaque numeric-blob objects (`ScalarArray + MPZ`),
    /// which defeat structural pointer compression and trigger the O(1) pre-filter
    /// when exceeding 50% of target bytes.
    pub(crate) opaque_bytes: u64,
    /// `addr_map[at >> 3] = obj_id + 1` (0 if not an object start).
    pub(crate) addr_map: Vec<u32>,
}

/// Scan an `.olean` / `.ir` segment and assign sequential object IDs starting at `*next_id`.
pub(crate) fn scan_segment(b: &[u8], next_id: &mut u32) -> Option<ScannedSegment> {
    if b.len() & 7 != 0 {
        return None;
    }
    let header = OleanHeader::parse(b)?;
    header.base_addr.checked_add(b.len() as u64)?;
    let mut addr_map = super::reserved(b.len() >> 3).ok()?;
    addr_map.resize(b.len() >> 3, 0u32);
    let mut at = header.header_len + 8;
    let start_id = *next_id;
    let mut has_exceptions = false;
    let mut opaque_bytes = 0u64;
    while at < b.len() {
        let id = *next_id;
        *next_id = id.checked_add(1)?;
        addr_map[at >> 3] = id.checked_add(1)?;
        let oh = inspect_object(b, at, &header)?;
        if !oh.is_standard {
            has_exceptions = true;
        }
        if matches!(oh.tag, TAG_SCALAR_ARRAY | TAG_MPZ) {
            opaque_bytes = opaque_bytes.saturating_add(oh.aligned_len as u64);
        }
        at += oh.aligned_len;
    }
    Some(ScannedSegment {
        header,
        len: b.len(),
        obj_count: *next_id - start_id,
        has_exceptions,
        opaque_bytes,
        addr_map,
    })
}
