//! Pointer roles, per-role MRU state and reference decoding.

use super::{OleanzError, RefVal, Result, OBJ_BASE, SC_SMALL};
use crate::oleanz::io_bits::{get_pv, get_uleb};

pub(super) struct Mru {
    buf: Vec<u32>,
    cap: usize,
}

impl Mru {
    pub(super) fn new(cap: usize) -> Self {
        Self {
            buf: Vec::with_capacity(cap),
            cap,
        }
    }

    #[inline]
    pub(super) fn find_and_touch(&mut self, id: u32) -> Option<usize> {
        if let Some(i) = self.buf.iter().position(|&x| x == id) {
            if i > 0 {
                self.buf.copy_within(0..i, 1);
                self.buf[0] = id;
            }
            return Some(i);
        }
        self.push(id);
        None
    }

    #[inline]
    fn get_and_touch(&mut self, idx: usize) -> Option<u32> {
        let id = *self.buf.get(idx)?;
        if idx > 0 {
            self.buf.copy_within(0..idx, 1);
            self.buf[0] = id;
        }
        Some(id)
    }

    #[inline]
    fn push(&mut self, id: u32) {
        if self.cap == 0 {
            return;
        }
        if self.buf.len() < self.cap {
            self.buf.insert(0, id);
        } else {
            self.buf.copy_within(0..self.cap - 1, 1);
            self.buf[0] = id;
        }
    }
}

#[inline(always)]
pub(super) fn ptr_role(tag: u8, nobj: u8, sc_len: u16, i: usize) -> usize {
    if tag == 5 && nobj == 2 && sc_len == 8 {
        if i == 0 {
            1
        } else {
            2
        }
    } else if (tag == 6 || tag == 7) && nobj == 3 && sc_len == 16 {
        3 + i
    } else if tag == 4 && nobj == 2 && sc_len == 8 {
        6
    } else if (tag == 1 || tag == 2) && nobj == 2 && sc_len == 8 {
        7
    } else {
        0
    }
}

pub(super) struct RefDecoder<'a> {
    pub(super) ext_s: &'a [u8],
    pub(super) ext_ptrs: &'a [u64],
    pub(super) hot_ids: &'a [u32],
    pub(super) mru_cap: usize,
    pub(super) delta_miss: bool,
}

impl RefDecoder<'_> {
    pub(super) fn decode(
        &self,
        cur_id: u32,
        sid_to_obj: &[u32],
        src: &[u8],
        pos: &mut usize,
        px: &mut usize,
        mru: &mut Mru,
    ) -> Result<RefVal> {
        let hot_n = self.hot_ids.len();
        let c = get_pv(src, pos)?;
        if c == 0 {
            let idx = usize::try_from(get_pv(self.ext_s, px)?)
                .map_err(|_| OleanzError::CorruptData("ext index overflow"))?;
            let w = *self
                .ext_ptrs
                .get(idx)
                .ok_or(OleanzError::CorruptData("ext pointer index out of range"))?;
            return Ok(RefVal::Ext(w));
        }
        if c <= SC_SMALL {
            return Ok(RefVal::Scalar(c - 1));
        }
        if c == SC_SMALL + 1 {
            let tail = get_uleb(src, pos)?;
            let v = SC_SMALL
                .checked_add(tail)
                .ok_or(OleanzError::CorruptData("scalar overflow"))?;
            if v > u64::MAX >> 1 {
                return Err(OleanzError::CorruptData("scalar overflow"));
            }
            return Ok(RefVal::Scalar(v));
        }
        let k = c - OBJ_BASE;
        if k < hot_n as u64 {
            let tid = self.hot_ids[k as usize];
            if tid >= cur_id {
                return Err(OleanzError::CorruptData("hot forward reference"));
            }
            Ok(RefVal::Obj(tid))
        } else if k < (hot_n + self.mru_cap) as u64 {
            let slot = (k as usize) - hot_n;
            let tid = mru
                .get_and_touch(slot)
                .ok_or(OleanzError::CorruptData("MRU slot out of range"))?;
            Ok(RefVal::Obj(tid))
        } else {
            let v = usize::try_from(k - (hot_n + self.mru_cap) as u64)
                .map_err(|_| OleanzError::CorruptData("shared id overflow"))?;
            let sid = if self.delta_miss {
                sid_to_obj
                    .len()
                    .checked_sub(1)
                    .and_then(|top| top.checked_sub(v))
                    .ok_or(OleanzError::CorruptData("shared delta out of range"))?
            } else {
                v
            };
            let tid = *sid_to_obj
                .get(sid)
                .ok_or(OleanzError::CorruptData("shared id out of range"))?;
            if self.mru_cap > 0 {
                mru.push(tid);
            }
            Ok(RefVal::Obj(tid))
        }
    }
}
