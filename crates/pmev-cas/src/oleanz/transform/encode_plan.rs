//! Count non-stack references and assign the two hot pointer tiers.

use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasherDefault, Hasher};

use crate::oleanz::olean::TAG_ARRAY;
use crate::oleanz::reserved;

use super::{
    check_scratch, inspect_object, r_u64, resolve_ptr, OleanzError, RefVal, Result, ScannedSegment,
    HOT_K, OBJ_BASE, TAG_MAX_CTOR,
};

#[derive(Default)]
pub(super) struct FxHasher(u64);

impl Hasher for FxHasher {
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = (self.0.rotate_left(5) ^ u64::from(b)).wrapping_mul(0x517c_c1b7_2722_0a95);
        }
    }

    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.0 = (self.0.rotate_left(5) ^ i).wrapping_mul(0x517c_c1b7_2722_0a95);
    }

    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }
}

pub(super) type FxHashMap<K, V> = HashMap<K, V, BuildHasherDefault<FxHasher>>;
type FxHashSet<K> = HashSet<K, BuildHasherDefault<FxHasher>>;

pub(super) struct PointerPlan {
    pub(super) nontop_cnt: Vec<u32>,
    pub(super) ext_ptrs: Vec<u64>,
    pub(super) t0: Vec<u32>,
    pub(super) t1: Vec<u32>,
    pub(super) hot_slot: Vec<u32>,
}

pub(super) fn plan_pointers(
    segs: &[&[u8]],
    scanned: &[ScannedSegment],
    ref_count: usize,
    n_ref_objs: usize,
    n_total_objs: usize,
    mru_cap: usize,
) -> Result<PointerPlan> {
    check_scratch(n_total_objs, 0)?;
    // Pass 1b: simulate DFS stack on target segments to count non-top references
    // and collect unique external pointers.
    let mut nontop_cnt = reserved(n_total_objs)?;
    nontop_cnt.resize(n_total_objs, 0u32);
    let mut ext_set: FxHashSet<u64> = FxHashSet::default();
    let mut stack_sim: Vec<u32> = reserved(n_total_objs)?;
    {
        let mut cur_id = n_ref_objs as u32;
        for (si, &b) in segs.iter().enumerate() {
            stack_sim.clear();
            let hdr = &scanned[ref_count + si].header;
            let mut at = hdr.header_len + 8;
            while at < b.len() {
                let oh = inspect_object(b, at, hdr)
                    .ok_or(OleanzError::CorruptData("segment framing changed"))?;
                if oh.tag <= TAG_MAX_CTOR {
                    for i in (0..usize::from(oh.other)).rev() {
                        match resolve_ptr(scanned, r_u64(b, at + 8 + i * 8)?, cur_id) {
                            RefVal::Obj(tid) => {
                                if stack_sim.last() == Some(&tid) {
                                    stack_sim.pop();
                                } else {
                                    nontop_cnt[tid as usize] += 1;
                                }
                            }
                            RefVal::Ext(w) => {
                                check_scratch(n_total_objs, ext_set.len() + 1)?;
                                ext_set
                                    .try_reserve(1)
                                    .map_err(|_| OleanzError::Allocation)?;
                                ext_set.insert(w);
                            }
                            RefVal::Scalar(_) => {}
                        }
                    }
                } else if oh.tag == TAG_ARRAY {
                    let n = r_u64(b, at + 8)? as usize;
                    for i in (0..n).rev() {
                        match resolve_ptr(scanned, r_u64(b, at + 24 + i * 8)?, cur_id) {
                            RefVal::Obj(tid) => {
                                if stack_sim.last() == Some(&tid) {
                                    stack_sim.pop();
                                } else {
                                    nontop_cnt[tid as usize] += 1;
                                }
                            }
                            RefVal::Ext(w) => {
                                check_scratch(n_total_objs, ext_set.len() + 1)?;
                                ext_set
                                    .try_reserve(1)
                                    .map_err(|_| OleanzError::Allocation)?;
                                ext_set.insert(w);
                            }
                            RefVal::Scalar(_) => {}
                        }
                    }
                }
                stack_sim.push(cur_id);
                at += oh.aligned_len;
                cur_id += 1;
            }
        }
    }

    drop(stack_sim);
    let mut ext_ptrs = reserved(ext_set.len())?;
    ext_ptrs.extend(ext_set);
    ext_ptrs.sort_unstable();

    let mut cands = reserved(n_total_objs)?;
    cands.extend(
        nontop_cnt
            .iter()
            .enumerate()
            .filter_map(|(id, &c)| (c >= 3).then_some((c, id as u32))),
    );
    cands.sort_unstable_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    cands.truncate(HOT_K);
    let t0_cap = (192usize - OBJ_BASE as usize - mru_cap).min(cands.len());
    let mut t0: Vec<u32> = cands[..t0_cap].iter().map(|&(_, id)| id).collect();
    let mut t1: Vec<u32> = cands[t0_cap..].iter().map(|&(_, id)| id).collect();
    t0.sort_unstable();
    t1.sort_unstable();

    let count = if cands.is_empty() { 0 } else { n_total_objs };
    let mut hot_slot = reserved(count)?;
    hot_slot.resize(count, u32::MAX);
    drop(cands);
    for (k, &id) in t0.iter().chain(t1.iter()).enumerate() {
        hot_slot[id as usize] = k as u32;
        nontop_cnt[id as usize] = 0;
    }

    Ok(PointerPlan {
        nontop_cnt,
        ext_ptrs,
        t0,
        t1,
        hot_slot,
    })
}
