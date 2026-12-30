//! Speculative bottom-up Lean 4 `Name` / `Level` / `Expr` cached hash and
//! metadata (`Data`) reconstruction (100% bit-exact lossless via 1-bit guards).

mod prediction;
mod record;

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
}
