//! Columnar structural transform (`S11` / `S4`) for Lean 4 `.olean` / `.ir` groups.
//!
//! After scanning, skip targets below 1024 bytes or with over half of their
//! bytes in MPZ and scalar arrays. References never influence this decision.

mod decode;
mod decode_meta;
mod encode;
mod encode_plan;
mod pointers;

pub(crate) use decode::decode;
pub(crate) use encode::encode;

use super::io_bits::r_u64;
use super::lean_hash::{RefVal, SemState};
use super::olean::{
    inspect_object, mpz_meta_len, mpz_prefix_len, ScannedSegment, TAG_MAX_CTOR, TAG_MPZ, TAG_STRING,
};
use super::{OleanzError, Result, TransformMode};
use pointers::{ptr_role, Mru};

pub(crate) const NUM_STREAMS: usize = 26;
const NUM_PTR_ROLES: usize = 9;
const HOT_K: usize = 4096;
const MRU_CAP_S11: usize = 64;
const MAX_SHAPES: usize = 216;
const APP_FOLD_BASE: u8 = 216;
const SHAPE_ESCAPE: u8 = 220;
const SC_SMALL: u64 = 8;
const OBJ_BASE: u64 = 2 + SC_SMALL;

pub(crate) const MIN_OLEANZ_BYTES: u64 = 1024;

pub(crate) struct EncodedStreams {
    pub(crate) has_exceptions: bool,
    pub(crate) streams: [Vec<u8>; NUM_STREAMS],
}

pub(crate) const STREAM_META: usize = 0;
pub(crate) const STREAM_TOKENS: usize = 1;
pub(crate) const STREAM_PTRS_BASE: usize = 2;
pub(crate) const STREAM_PTR_EXT: usize = 11;
pub(crate) const STREAM_TOP_BITS: usize = 12;
pub(crate) const STREAM_SHARED_BITS: usize = 13;
pub(crate) const STREAM_PRED_FLAGS: usize = 14;
pub(crate) const STREAM_EXTRA_BYTE: usize = 15;
pub(crate) const STREAM_SCALARS_8: usize = 16;
pub(crate) const STREAM_SCALARS_OTHER: usize = 17;
pub(crate) const STREAM_ARR_LENS: usize = 18;
pub(crate) const STREAM_STR_LENS: usize = 19;
pub(crate) const STREAM_STR_BYTES: usize = 20;
pub(crate) const STREAM_SARR: usize = 21;
pub(crate) const STREAM_MPZ: usize = 22;
pub(crate) const STREAM_OTHER_OBJ: usize = 23;
pub(crate) const STREAM_EXC_BITS: usize = 24;
pub(crate) const STREAM_EXC_BYTES: usize = 25;

impl TransformMode {
    #[inline(always)]
    fn mru_cap(self) -> usize {
        match self {
            Self::S11 => MRU_CAP_S11,
            Self::S4 => 0,
        }
    }

    #[inline(always)]
    fn use_delta_on_miss(self) -> bool {
        matches!(self, Self::S11)
    }
}

#[inline(always)]
fn resolve_ptr(scanned: &[ScannedSegment], p: u64, cur_id: u32) -> RefVal {
    if p & 1 == 1 {
        return RefVal::Scalar(p >> 1);
    }
    if p & 7 == 0 {
        for s in scanned {
            let off = p.wrapping_sub(s.header.base_addr);
            if off & 7 == 0 && off < s.len as u64 {
                let e = s.addr_map[(off >> 3) as usize];
                if e != 0 {
                    let tid = e - 1;
                    if tid < cur_id {
                        return RefVal::Obj(tid);
                    }
                }
            }
        }
    }
    RefVal::Ext(p)
}

fn populate_ref_semantics(
    ref_segs: &[&[u8]],
    scanned_refs: &[ScannedSegment],
    sem: &mut SemState,
    mut obj_addrs: Option<&mut Vec<u64>>,
) -> Result<()> {
    let mut refs_buf = Vec::with_capacity(16);
    let mut cur_id = 0u32;
    for (si, &b) in ref_segs.iter().enumerate() {
        let hdr = &scanned_refs[si].header;
        let mut at = hdr.header_len + 8;
        while at < b.len() {
            if let Some(addrs) = obj_addrs.as_deref_mut() {
                addrs.push(hdr.base_addr.wrapping_add(at as u64));
            }
            sem.push_empty();
            let oh = inspect_object(b, at, hdr)
                .ok_or(OleanzError::CorruptData("ref segment Framing changed"))?;
            if oh.tag <= TAG_MAX_CTOR {
                let nobj = oh.other;
                let sc_len = oh.sz - 8 - u16::from(nobj) * 8;
                refs_buf.clear();
                for i in 0..usize::from(nobj) {
                    let p = r_u64(b, at + 8 + i * 8)?;
                    refs_buf.push(resolve_ptr(scanned_refs, p, cur_id));
                }
                if sc_len == 8 || sc_len == 16 {
                    let (cands, nc) = sem.predict(oh.tag, nobj, sc_len, &refs_buf);
                    if nc > 0 {
                        let sc_off = at + 8 + usize::from(nobj) * 8;
                        let actual = r_u64(b, sc_off)?;
                        let pad_ok =
                            sc_len == 8 || b[sc_off + 9..sc_off + 16].iter().all(|&x| x == 0);
                        if pad_ok {
                            for &(k, v) in &cands[..nc] {
                                if v == actual {
                                    sem.flags[cur_id as usize] |= k;
                                    sem.val[cur_id as usize] = actual;
                                    break;
                                }
                            }
                        }
                    }
                }
                sem.record_aux_ctor(cur_id as usize, oh.tag, nobj, sc_len, &refs_buf);
            } else if oh.tag == TAG_STRING {
                let n = r_u64(b, at + 8)? as usize;
                let s = &b[at + 32..at + 32 + n - 1];
                sem.record_string(cur_id as usize, s);
            } else if oh.tag == TAG_MPZ {
                let gmp = hdr.is_gmp();
                let meta_len = mpz_meta_len(gmp);
                let prefix = mpz_prefix_len(gmp);
                let meta = &b[at + 8..at + 8 + meta_len];
                let limbs = &b[at + prefix..at + oh.raw_len];
                sem.record_mpz(cur_id as usize, gmp, meta, limbs);
            }
            at += oh.aligned_len;
            cur_id += 1;
        }
    }
    Ok(())
}

pub(super) fn skip_target(raw: u64, opaque: u64) -> bool {
    raw < MIN_OLEANZ_BYTES || opaque > raw / 2
}

// SemState, object addresses, stack and shared IDs use 42 bytes per
// object on decode. Also bound the external pointer table independently
// of the stream budget (a single byte can otherwise expand eightfold).
fn check_scratch(objects: usize, external: usize) -> Result<()> {
    if objects
        .saturating_mul(64)
        .saturating_add(external.saturating_mul(32))
        > 256 * 1024 * 1024
    {
        return Err(OleanzError::Allocation);
    }
    Ok(())
}
