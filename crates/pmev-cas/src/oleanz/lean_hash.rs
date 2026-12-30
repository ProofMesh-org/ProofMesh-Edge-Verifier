//! Speculative bottom-up Lean 4 `Name` / `Level` / `Expr` cached hash and
//! metadata (`Data`) reconstruction (100% bit-exact lossless via 1-bit guards).

pub(crate) const F_STR: u8 = 1 << 0;
pub(crate) const F_NAME: u8 = 1 << 1;
pub(crate) const F_LVL: u8 = 1 << 2;
pub(crate) const F_LVLLIST: u8 = 1 << 3;
pub(crate) const F_EXPR: u8 = 1 << 4;
pub(crate) const F_LIT: u8 = 1 << 5;
pub(crate) const F_MPZ: u8 = 1 << 6;

const MIX_M: u64 = 0xc6a4_a793_5bd1_e995;

#[inline(always)]
pub(crate) fn mix_hash(mut h: u64, mut k: u64) -> u64 {
    k = k.wrapping_mul(MIX_M);
    k ^= k >> 47;
    k ^= MIX_M;
    h ^= k;
    h.wrapping_mul(MIX_M)
}

pub(crate) fn murmur64a(data: &[u8], seed: u64) -> u64 {
    let mut h = seed ^ (data.len() as u64).wrapping_mul(MIX_M);
    let mut i = 0;
    while i + 8 <= data.len() {
        let mut k = u64::from_le_bytes([
            data[i],
            data[i + 1],
            data[i + 2],
            data[i + 3],
            data[i + 4],
            data[i + 5],
            data[i + 6],
            data[i + 7],
        ]);
        k = k.wrapping_mul(MIX_M);
        k ^= k >> 47;
        k = k.wrapping_mul(MIX_M);
        h ^= k;
        h = h.wrapping_mul(MIX_M);
        i += 8;
    }
    let rem = data.len() - i;
    if rem > 0 {
        for j in (0..rem).rev() {
            h ^= u64::from(data[i + j]) << (j * 8);
        }
        h = h.wrapping_mul(MIX_M);
    }
    h ^= h >> 47;
    h = h.wrapping_mul(MIX_M);
    h ^= h >> 47;
    h
}

#[inline(always)]
fn mk_lvl(h: u64, d: u64, hm: bool, hp: bool) -> u64 {
    u64::from(h as u32) | (u64::from(hm) << 32) | (u64::from(hp) << 33) | ((d & 0x00ff_ffff) << 40)
}

#[inline(always)]
fn mk_ed(h: u64, br: u64, ad: u64, hf: bool, hem: bool, hlm: bool, hlp: bool) -> u64 {
    u64::from(h as u32)
        | (ad.min(255) << 32)
        | (u64::from(hf) << 40)
        | (u64::from(hem) << 41)
        | (u64::from(hlm) << 42)
        | (u64::from(hlp) << 43)
        | ((br & 0x000f_ffff) << 44)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RefVal {
    Scalar(u64),
    Obj(u32),
    Ext(u64),
}

#[derive(Default)]
pub(crate) struct SemState {
    pub(crate) flags: Vec<u8>,
    pub(crate) val: Vec<u64>,
    ll_head: Vec<u32>,
    ll_tail: Vec<u32>,
    mpz_lo: Vec<u64>,
    mpz_small: Vec<bool>,
}

impl SemState {
    pub(crate) fn with_capacity(n: usize) -> super::Result<Self> {
        Ok(Self {
            flags: super::reserved(n)?,
            val: super::reserved(n)?,
            ll_head: super::reserved(n)?,
            ll_tail: super::reserved(n)?,
            mpz_lo: super::reserved(n)?,
            mpz_small: super::reserved(n)?,
        })
    }

    #[inline(always)]
    pub(crate) fn push_empty(&mut self) {
        self.flags.push(0);
        self.val.push(0);
        self.ll_head.push(u32::MAX);
        self.ll_tail.push(u32::MAX);
        self.mpz_lo.push(0);
        self.mpz_small.push(false);
    }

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

    #[inline(always)]
    fn get_name_hash(&self, r: RefVal) -> Option<u64> {
        match r {
            RefVal::Scalar(0) => Some(1723),
            RefVal::Obj(id) if self.flags[id as usize] & F_NAME != 0 => Some(self.val[id as usize]),
            _ => None,
        }
    }

    #[inline(always)]
    fn get_lvl_data(&self, r: RefVal) -> Option<u64> {
        match r {
            RefVal::Scalar(0) => Some(mk_lvl(2221, 0, false, false)),
            RefVal::Obj(id) if self.flags[id as usize] & F_LVL != 0 => Some(self.val[id as usize]),
            _ => None,
        }
    }

    #[inline(always)]
    fn get_expr_data(&self, r: RefVal) -> Option<u64> {
        match r {
            RefVal::Obj(id) if self.flags[id as usize] & F_EXPR != 0 => Some(self.val[id as usize]),
            _ => None,
        }
    }

    #[inline(always)]
    fn get_nat_u64(&self, r: RefVal) -> Option<(u64, bool)> {
        match r {
            RefVal::Scalar(v) => Some((v, true)),
            RefVal::Obj(id) if self.flags[id as usize] & F_MPZ != 0 => {
                Some((self.mpz_lo[id as usize], self.mpz_small[id as usize]))
            }
            _ => None,
        }
    }

    fn eval_lvl_list(&self, r: RefVal) -> Option<(u64, bool, bool)> {
        let (mut h, mut hm, mut hp) = (7u64, false, false);
        let mut cur = match r {
            RefVal::Scalar(0) => return Some((h, hm, hp)),
            RefVal::Obj(id) if self.flags[id as usize] & F_LVLLIST != 0 => id,
            _ => return None,
        };
        for _ in 0..10_000 {
            let hd = self.ll_head[cur as usize];
            let ld = if hd == u32::MAX {
                mk_lvl(2221, 0, false, false)
            } else {
                self.val[hd as usize]
            };
            h = mix_hash(h, u64::from(ld as u32));
            hm |= (ld >> 32) & 1 != 0;
            hp |= (ld >> 33) & 1 != 0;
            let tl = self.ll_tail[cur as usize];
            if tl == u32::MAX {
                return Some((h, hm, hp));
            }
            cur = tl;
        }
        None
    }

    pub(crate) fn predict(
        &self,
        tag: u8,
        nobj: u8,
        sc_len: u16,
        refs: &[RefVal],
    ) -> ([(u8, u64); 2], usize) {
        let mut out = [(0u8, 0u64); 2];
        let mut n = 0usize;
        let mut push = |k: u8, v: u64| {
            out[n] = (k, v);
            n += 1;
        };
        match (tag, nobj, sc_len) {
            (1, 2, 8) => {
                if let (Some(nh), RefVal::Obj(sid)) = (self.get_name_hash(refs[0]), refs[1]) {
                    if self.flags[sid as usize] & F_STR != 0 {
                        push(F_NAME, mix_hash(nh, self.val[sid as usize]));
                    }
                }
            }
            (2, 2, 8) => {
                if let (Some(nh), Some((v, small))) =
                    (self.get_name_hash(refs[0]), self.get_nat_u64(refs[1]))
                {
                    push(F_NAME, mix_hash(nh, if small { v } else { 17 }));
                }
                if let (Some(d1), Some(d2)) =
                    (self.get_lvl_data(refs[0]), self.get_lvl_data(refs[1]))
                {
                    let h = mix_hash(2251, mix_hash(u64::from(d1 as u32), u64::from(d2 as u32)));
                    let dd = ((d1 >> 40) & 0x00ff_ffff).max((d2 >> 40) & 0x00ff_ffff) + 1;
                    push(
                        F_LVL,
                        mk_lvl(
                            h,
                            dd,
                            ((d1 | d2) >> 32) & 1 != 0,
                            ((d1 | d2) >> 33) & 1 != 0,
                        ),
                    );
                }
            }
            (1, 1, 8) => {
                if let Some(d) = self.get_lvl_data(refs[0]) {
                    let dd = ((d >> 40) & 0x00ff_ffff) + 1;
                    push(
                        F_LVL,
                        mk_lvl(
                            mix_hash(2243, u64::from(d as u32)),
                            dd,
                            (d >> 32) & 1 != 0,
                            (d >> 33) & 1 != 0,
                        ),
                    );
                }
                if let Some(nh) = self.get_name_hash(refs[0]) {
                    push(
                        F_EXPR,
                        mk_ed(mix_hash(13, nh), 0, 0, true, false, false, false),
                    );
                }
            }
            (3, 2, 8) => {
                if let (Some(d1), Some(d2)) =
                    (self.get_lvl_data(refs[0]), self.get_lvl_data(refs[1]))
                {
                    let h = mix_hash(2267, mix_hash(u64::from(d1 as u32), u64::from(d2 as u32)));
                    let dd = ((d1 >> 40) & 0x00ff_ffff).max((d2 >> 40) & 0x00ff_ffff) + 1;
                    push(
                        F_LVL,
                        mk_lvl(
                            h,
                            dd,
                            ((d1 | d2) >> 32) & 1 != 0,
                            ((d1 | d2) >> 33) & 1 != 0,
                        ),
                    );
                }
            }
            (4, 1, 8) => {
                if let Some(nh) = self.get_name_hash(refs[0]) {
                    push(F_LVL, mk_lvl(mix_hash(2239, nh), 0, false, true));
                }
            }
            (5, 1, 8) => {
                if let Some(nh) = self.get_name_hash(refs[0]) {
                    push(F_LVL, mk_lvl(mix_hash(2237, nh), 0, true, false));
                }
            }
            (0, 1, 8) => {
                if let RefVal::Scalar(idx) = refs[0] {
                    if idx < 1_048_575 {
                        push(
                            F_EXPR,
                            mk_ed(mix_hash(7, idx), idx + 1, 0, false, false, false, false),
                        );
                    }
                }
            }
            (2, 1, 8) => {
                if let Some(nh) = self.get_name_hash(refs[0]) {
                    push(
                        F_EXPR,
                        mk_ed(mix_hash(17, nh), 0, 0, false, true, false, false),
                    );
                }
            }
            (3, 1, 8) => {
                if let Some(ld) = self.get_lvl_data(refs[0]) {
                    push(
                        F_EXPR,
                        mk_ed(
                            mix_hash(11, u64::from(ld as u32)),
                            0,
                            0,
                            false,
                            false,
                            (ld >> 32) & 1 != 0,
                            (ld >> 33) & 1 != 0,
                        ),
                    );
                }
            }
            (4, 2, 8) => {
                if let (Some(nh), Some((lh, hm, hp))) =
                    (self.get_name_hash(refs[0]), self.eval_lvl_list(refs[1]))
                {
                    push(
                        F_EXPR,
                        mk_ed(mix_hash(5, mix_hash(nh, lh)), 0, 0, false, false, hm, hp),
                    );
                }
            }
            (5, 2, 8) => {
                if let (Some(fd), Some(ad)) =
                    (self.get_expr_data(refs[0]), self.get_expr_data(refs[1]))
                {
                    let d = (((fd >> 32) & 255).max((ad >> 32) & 255) + 1).min(255);
                    let r = (fd >> 44).max(ad >> 44);
                    let h = u64::from(mix_hash(fd, ad) as u32);
                    push(
                        F_EXPR,
                        ((fd | ad) & (15u64 << 40)) | h | (d << 32) | (r << 44),
                    );
                }
            }
            (6, 3, 16) | (7, 3, 16) => {
                if let (Some(td), Some(bd)) =
                    (self.get_expr_data(refs[1]), self.get_expr_data(refs[2]))
                {
                    let d = ((td >> 32) & 255).max((bd >> 32) & 255) + 1;
                    let h = mix_hash(d, mix_hash(u64::from(td as u32), u64::from(bd as u32)));
                    let br = (td >> 44).max((bd >> 44).saturating_sub(1));
                    let fl = (td | bd) >> 40;
                    push(
                        F_EXPR,
                        mk_ed(h, br, d, fl & 1 != 0, fl & 2 != 0, fl & 4 != 0, fl & 8 != 0),
                    );
                }
            }
            (8, 4, 16) => {
                if let (Some(td), Some(vd), Some(bd)) = (
                    self.get_expr_data(refs[1]),
                    self.get_expr_data(refs[2]),
                    self.get_expr_data(refs[3]),
                ) {
                    let d = ((td >> 32) & 255)
                        .max((vd >> 32) & 255)
                        .max((bd >> 32) & 255)
                        + 1;
                    let h = mix_hash(
                        d,
                        mix_hash(
                            u64::from(td as u32),
                            mix_hash(u64::from(vd as u32), u64::from(bd as u32)),
                        ),
                    );
                    let br = (td >> 44).max(vd >> 44).max((bd >> 44).saturating_sub(1));
                    let fl = (td | vd | bd) >> 40;
                    push(
                        F_EXPR,
                        mk_ed(h, br, d, fl & 1 != 0, fl & 2 != 0, fl & 4 != 0, fl & 8 != 0),
                    );
                }
            }
            (9, 1, 8) => {
                if let RefVal::Obj(lid) = refs[0] {
                    if self.flags[lid as usize] & F_LIT != 0 {
                        push(
                            F_EXPR,
                            mk_ed(
                                mix_hash(3, self.val[lid as usize]),
                                0,
                                0,
                                false,
                                false,
                                false,
                                false,
                            ),
                        );
                    }
                }
            }
            (10, 2, 8) => {
                if let Some(ed) = self.get_expr_data(refs[1]) {
                    let d = ((ed >> 32) & 255) + 1;
                    let h = mix_hash(d, u64::from(ed as u32));
                    let fl = ed >> 40;
                    push(
                        F_EXPR,
                        mk_ed(
                            h,
                            ed >> 44,
                            d,
                            fl & 1 != 0,
                            fl & 2 != 0,
                            fl & 4 != 0,
                            fl & 8 != 0,
                        ),
                    );
                }
            }
            (11, 3, 8) => {
                if let (Some(nh), Some((idx, _)), Some(ed)) = (
                    self.get_name_hash(refs[0]),
                    self.get_nat_u64(refs[1]),
                    self.get_expr_data(refs[2]),
                ) {
                    let d = ((ed >> 32) & 255) + 1;
                    let h = mix_hash(d, mix_hash(nh, mix_hash(idx, u64::from(ed as u32))));
                    let fl = ed >> 40;
                    push(
                        F_EXPR,
                        mk_ed(
                            h,
                            ed >> 44,
                            d,
                            fl & 1 != 0,
                            fl & 2 != 0,
                            fl & 4 != 0,
                            fl & 8 != 0,
                        ),
                    );
                }
            }
            _ => {}
        }
        (out, n)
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
