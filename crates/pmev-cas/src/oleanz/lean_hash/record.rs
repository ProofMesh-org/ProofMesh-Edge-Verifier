//! Record strings, natural numbers, level lists and literals for later predictions.

use super::{murmur64a, RefVal, SemState, F_LIT, F_LVL, F_LVLLIST, F_MPZ, F_STR};

impl SemState {
    #[inline(always)]
    pub(crate) fn record_string(&mut self, id: usize, bytes: &[u8]) {
        self.flags[id] |= F_STR;
        self.val[id] = murmur64a(bytes, 11);
    }

    #[inline(always)]
    pub(crate) fn record_mpz(&mut self, id: usize, gmp: bool, meta: &[u8], limbs: &[u8]) {
        let neg = if gmp {
            i32::from_le_bytes([meta[4], meta[5], meta[6], meta[7]]) < 0
        } else {
            u64::from_le_bytes([
                meta[0], meta[1], meta[2], meta[3], meta[4], meta[5], meta[6], meta[7],
            ]) != 0
        };
        if !neg {
            let mut buf = [0u8; 8];
            let k = limbs.len().min(8);
            buf[..k].copy_from_slice(&limbs[..k]);
            self.flags[id] |= F_MPZ;
            self.mpz_lo[id] = u64::from_le_bytes(buf);
            self.mpz_small[id] = limbs[k..].iter().all(|&x| x == 0);
        }
    }

    pub(crate) fn record_aux_ctor(
        &mut self,
        id: usize,
        tag: u8,
        nobj: u8,
        sc_len: u16,
        refs: &[RefVal],
    ) {
        if sc_len != 0 {
            return;
        }
        if tag == 1 && nobj == 2 {
            let hd = match refs[0] {
                RefVal::Scalar(0) => Some(u32::MAX),
                RefVal::Obj(i) if self.flags[i as usize] & F_LVL != 0 => Some(i),
                _ => None,
            };
            let tl = match refs[1] {
                RefVal::Scalar(0) => Some(u32::MAX),
                RefVal::Obj(i) if self.flags[i as usize] & F_LVLLIST != 0 => Some(i),
                _ => None,
            };
            if let (Some(h), Some(t)) = (hd, tl) {
                self.flags[id] |= F_LVLLIST;
                self.ll_head[id] = h;
                self.ll_tail[id] = t;
            }
        } else if tag == 0 && nobj == 1 {
            if let Some((v, _)) = self.get_nat_u64(refs[0]) {
                self.flags[id] |= F_LIT;
                self.val[id] = v;
            }
        } else if tag == 1 && nobj == 1 {
            if let RefVal::Obj(sid) = refs[0] {
                if self.flags[sid as usize] & F_STR != 0 {
                    self.flags[id] |= F_LIT;
                    self.val[id] = self.val[sid as usize];
                }
            }
        }
    }
}
