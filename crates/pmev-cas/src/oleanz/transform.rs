//! Columnar structural transform (`S11` / `S4`) for Lean 4 `.olean` / `.ir` groups.
//!
//! After scanning, skip targets below 1024 bytes or with over half of their
//! bytes in MPZ and scalar arrays. References never influence this decision.

use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasherDefault, Hasher};

use super::io_bits::{
    get_pv, get_uleb, put_pv, put_uleb, r_u64, take_slice, take_u8, BitReader, BitWriter, Cursor,
};
use super::lean_hash::{RefVal, SemState};
use super::olean::{
    align8, inspect_object, mpz_limb_bytes, mpz_meta_len, mpz_prefix_len, scan_segment,
    OleanHeader, ScannedSegment, TAG_ARRAY, TAG_MAX_CTOR, TAG_MPZ, TAG_SCALAR_ARRAY, TAG_STRING,
};
use super::{OleanzError, Result, TransformMode};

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

#[derive(Default)]
struct FxHasher(u64);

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

type FxHashMap<K, V> = HashMap<K, V, BuildHasherDefault<FxHasher>>;
type FxHashSet<K> = HashSet<K, BuildHasherDefault<FxHasher>>;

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

struct Mru {
    buf: Vec<u32>,
    cap: usize,
}

impl Mru {
    fn new(cap: usize) -> Self {
        Self {
            buf: Vec::with_capacity(cap),
            cap,
        }
    }

    #[inline]
    fn find_and_touch(&mut self, id: u32) -> Option<usize> {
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
fn ptr_role(tag: u8, nobj: u8, sc_len: u16, i: usize) -> usize {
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

pub(crate) fn encode(
    segs: &[&[u8]],
    ref_segs: &[&[u8]],
    mode: TransformMode,
    enable_prefilter: bool,
) -> Result<Option<EncodedStreams>> {
    let mut scanned = Vec::with_capacity(ref_segs.len() + segs.len());
    let mut next_id = 0u32;

    // Red Line #1: `--ref` context segments ALWAYS scan in full; pre-filter NEVER runs on them.
    for &r in ref_segs {
        let Some(sc) = scan_segment(r, &mut next_id) else {
            return Err(OleanzError::InvalidRef);
        };
        scanned.push(sc);
    }
    let n_ref_objs = next_id as usize;

    let mut has_exceptions = false;
    let mut target_raw_bytes = 0u64;
    let mut target_opaque_bytes = 0u64;
    for &b in segs {
        let Some(sc) = scan_segment(b, &mut next_id) else {
            return Ok(None);
        };
        has_exceptions |= sc.has_exceptions;
        target_raw_bytes = target_raw_bytes.saturating_add(sc.len as u64);
        target_opaque_bytes = target_opaque_bytes.saturating_add(sc.opaque_bytes);
        scanned.push(sc);
    }

    if enable_prefilter && skip_target(target_raw_bytes, target_opaque_bytes) {
        return Ok(None);
    }

    let n_total_objs = next_id as usize;

    check_scratch(n_total_objs, 0)?;
    // Pass 1b: simulate DFS stack on target segments to count non-top references
    // and collect unique external pointers.
    let mut nontop_cnt = super::reserved(n_total_objs)?;
    nontop_cnt.resize(n_total_objs, 0u32);
    let mut ext_set: FxHashSet<u64> = FxHashSet::default();
    let mut stack_sim: Vec<u32> = super::reserved(n_total_objs)?;
    {
        let mut cur_id = n_ref_objs as u32;
        for (si, &b) in segs.iter().enumerate() {
            stack_sim.clear();
            let hdr = &scanned[ref_segs.len() + si].header;
            let mut at = hdr.header_len + 8;
            while at < b.len() {
                let oh = inspect_object(b, at, hdr)
                    .ok_or(OleanzError::CorruptData("segment framing changed"))?;
                if oh.tag <= TAG_MAX_CTOR {
                    for i in (0..usize::from(oh.other)).rev() {
                        match resolve_ptr(&scanned, r_u64(b, at + 8 + i * 8)?, cur_id) {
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
                        match resolve_ptr(&scanned, r_u64(b, at + 24 + i * 8)?, cur_id) {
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
    let mut ext_ptrs = super::reserved(ext_set.len())?;
    ext_ptrs.extend(ext_set);
    ext_ptrs.sort_unstable();

    let mru_cap = mode.mru_cap();
    let mut cands = super::reserved(n_total_objs)?;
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
    let mut hot_slot = super::reserved(count)?;
    hot_slot.resize(count, u32::MAX);
    drop(cands);
    let hot_n = t0.len() + t1.len();
    for (k, &id) in t0.iter().chain(t1.iter()).enumerate() {
        hot_slot[id as usize] = k as u32;
        nontop_cnt[id as usize] = 0;
    }

    let mut streams: [Vec<u8>; NUM_STREAMS] = std::array::from_fn(|_| Vec::new());

    {
        let meta = &mut streams[STREAM_META];
        for (si, &b) in segs.iter().enumerate() {
            let sc = &scanned[ref_segs.len() + si];
            let hlen = sc.header.header_len;
            put_uleb(meta, hlen as u64);
            meta.extend_from_slice(&b[..hlen + 8]);
            put_uleb(meta, u64::from(sc.obj_count));
        }
        put_uleb(meta, ext_ptrs.len() as u64);
        let mut prev_ext = 0u64;
        for &w in &ext_ptrs {
            put_uleb(meta, w - prev_ext);
            prev_ext = w;
        }
        for tier in [&t0, &t1] {
            put_uleb(meta, tier.len() as u64);
            let mut prev = 0u32;
            for &id in tier {
                put_uleb(meta, u64::from(id - prev));
                prev = id;
            }
        }
    }

    let mut sem = SemState::with_capacity(n_total_objs)?;
    populate_ref_semantics(ref_segs, &scanned[..ref_segs.len()], &mut sem, None)?;

    let mut bw_pred = BitWriter::new();
    let mut bw_top = BitWriter::new();
    let mut bw_shared = BitWriter::new();
    let mut bw_exc = BitWriter::new();

    let mut obj_sid = super::reserved(n_total_objs)?;
    obj_sid.resize(n_total_objs, u32::MAX);
    let mut cur_sid = 0u32;
    for id in 0..n_ref_objs {
        let is_sh = nontop_cnt[id] > 0;
        bw_shared.push(is_sh);
        if is_sh {
            obj_sid[id] = cur_sid;
            cur_sid += 1;
        }
    }

    let mut shape_map: FxHashMap<(u8, u8, u16), u8> = FxHashMap::default();
    let mut shape_list: Vec<(u8, u8, u16)> = Vec::new();
    let mut stack: Vec<u32> = super::reserved(n_total_objs)?;
    let mut mrus: Vec<Mru> = (0..NUM_PTR_ROLES).map(|_| Mru::new(mru_cap)).collect();
    let mut refs_buf = Vec::with_capacity(16);
    let mut top_buf = Vec::with_capacity(16);
    let delta_miss = mode.use_delta_on_miss();

    let enc_ref = |r: RefVal,
                   cur_sid: u32,
                   obj_sid: &[u32],
                   dst: &mut Vec<u8>,
                   ptr_ext: &mut Vec<u8>,
                   mru: &mut Mru|
     -> Result<()> {
        match r {
            RefVal::Ext(w) => {
                dst.push(0);
                let idx = ext_ptrs
                    .binary_search(&w)
                    .map_err(|_| OleanzError::CorruptData("missing ext ptr"))?;
                put_pv(ptr_ext, idx as u64);
            }
            RefVal::Scalar(v) => {
                if v < SC_SMALL {
                    dst.push(1 + v as u8);
                } else {
                    dst.push(1 + SC_SMALL as u8);
                    put_uleb(dst, v - SC_SMALL);
                }
            }
            RefVal::Obj(tid) => {
                if hot_n > 0 {
                    let hs = hot_slot[tid as usize];
                    if hs != u32::MAX {
                        put_pv(dst, OBJ_BASE + u64::from(hs));
                        return Ok(());
                    }
                }
                if mru_cap > 0 {
                    if let Some(slot) = mru.find_and_touch(tid) {
                        put_pv(dst, OBJ_BASE + (hot_n + slot) as u64);
                        return Ok(());
                    }
                }
                let sid = obj_sid[tid as usize];
                if sid == u32::MAX {
                    return Err(OleanzError::CorruptData("unassigned shared id"));
                }
                let v = if delta_miss {
                    u64::from(cur_sid - sid - 1)
                } else {
                    u64::from(sid)
                };
                put_pv(dst, OBJ_BASE + (hot_n + mru_cap) as u64 + v);
            }
        }
        Ok(())
    };

    let mut cur_id = n_ref_objs as u32;
    for (si, &b) in segs.iter().enumerate() {
        stack.clear();
        let hdr = &scanned[ref_segs.len() + si].header;
        let mut at = hdr.header_len + 8;
        while at < b.len() {
            sem.push_empty();
            let oh = inspect_object(b, at, hdr)
                .ok_or(OleanzError::CorruptData("segment framing changed"))?;
            let is_exc = !oh.is_standard;
            if has_exceptions {
                bw_exc.push(is_exc);
            }
            let pad = &b[at + oh.raw_len..at + oh.aligned_len];

            if oh.tag <= TAG_MAX_CTOR {
                let nobj = oh.other;
                let sc_len = oh.sz - 8 - u16::from(nobj) * 8;
                refs_buf.clear();
                for i in 0..usize::from(nobj) {
                    refs_buf.push(resolve_ptr(&scanned, r_u64(b, at + 8 + i * 8)?, cur_id));
                }
                top_buf.clear();
                top_buf.resize(usize::from(nobj), false);
                for i in (0..usize::from(nobj)).rev() {
                    if let RefVal::Obj(tid) = refs_buf[i] {
                        if stack.last() == Some(&tid) {
                            stack.pop();
                            top_buf[i] = true;
                        }
                    }
                }
                if oh.tag == 5 && nobj == 2 && sc_len == 8 {
                    let mask = u8::from(top_buf[1]) | (u8::from(top_buf[0]) << 1);
                    streams[STREAM_TOKENS].push(APP_FOLD_BASE + mask);
                } else {
                    let code = if let Some(&c) = shape_map.get(&(oh.tag, nobj, sc_len)) {
                        c
                    } else if shape_list.len() < MAX_SHAPES {
                        let c = shape_list.len() as u8;
                        shape_list.push((oh.tag, nobj, sc_len));
                        shape_map.insert((oh.tag, nobj, sc_len), c);
                        c
                    } else {
                        SHAPE_ESCAPE
                    };
                    let tok = &mut streams[STREAM_TOKENS];
                    tok.push(code);
                    if code == SHAPE_ESCAPE {
                        tok.push(oh.tag);
                        tok.push(nobj);
                        put_uleb(tok, u64::from(sc_len));
                    }
                    for i in (0..usize::from(nobj)).rev() {
                        bw_top.push(top_buf[i]);
                    }
                }
                for i in (0..usize::from(nobj)).rev() {
                    if top_buf[i] {
                        continue;
                    }
                    let role = ptr_role(oh.tag, nobj, sc_len, i);
                    let (left, right) = streams.split_at_mut(STREAM_PTR_EXT);
                    enc_ref(
                        refs_buf[i],
                        cur_sid,
                        &obj_sid,
                        &mut left[STREAM_PTRS_BASE + role],
                        &mut right[0],
                        &mut mrus[role],
                    )?;
                }
                let sc = &b[at + 8 + usize::from(nobj) * 8..at + usize::from(oh.sz)];
                let mut handled = false;
                if sc_len == 8 || sc_len == 16 {
                    let (cands, nc) = sem.predict(oh.tag, nobj, sc_len, &refs_buf);
                    if nc > 0 {
                        let actual = u64::from_le_bytes([
                            sc[0], sc[1], sc[2], sc[3], sc[4], sc[5], sc[6], sc[7],
                        ]);
                        let zpad_ok = sc_len == 8 || sc[9..16].iter().all(|&x| x == 0);
                        let mut matched = None;
                        if zpad_ok {
                            for (ci, &(_, v)) in cands[..nc].iter().enumerate() {
                                if v == actual {
                                    matched = Some(ci);
                                    break;
                                }
                            }
                        }
                        if let Some(ci) = matched {
                            bw_pred.push(true);
                            if nc == 2 {
                                bw_pred.push(ci == 1);
                            }
                            if sc_len == 16 {
                                streams[STREAM_EXTRA_BYTE].push(sc[8]);
                            }
                            sem.flags[cur_id as usize] |= cands[ci].0;
                            sem.val[cur_id as usize] = actual;
                            handled = true;
                        } else {
                            bw_pred.push(false);
                        }
                    }
                }
                if !handled && sc_len > 0 {
                    let dst_idx = if sc_len == 8 {
                        STREAM_SCALARS_8
                    } else {
                        STREAM_SCALARS_OTHER
                    };
                    streams[dst_idx].extend_from_slice(sc);
                }
                sem.record_aux_ctor(cur_id as usize, oh.tag, nobj, sc_len, &refs_buf);
                if is_exc {
                    let exc = &mut streams[STREAM_EXC_BYTES];
                    exc.extend_from_slice(&b[at..at + 8]);
                    exc.extend_from_slice(pad);
                }
            } else if oh.tag == TAG_ARRAY {
                let n = r_u64(b, at + 8)? as usize;
                streams[STREAM_TOKENS].push(TAG_ARRAY);
                put_uleb(&mut streams[STREAM_ARR_LENS], n as u64);
                for i in (0..n).rev() {
                    let r = resolve_ptr(&scanned, r_u64(b, at + 24 + i * 8)?, cur_id);
                    if let RefVal::Obj(tid) = r {
                        if stack.last() == Some(&tid) {
                            stack.pop();
                            bw_top.push(true);
                            continue;
                        }
                    }
                    bw_top.push(false);
                    let (left, right) = streams.split_at_mut(STREAM_PTR_EXT);
                    enc_ref(
                        r,
                        cur_sid,
                        &obj_sid,
                        &mut left[STREAM_PTRS_BASE + 8],
                        &mut right[0],
                        &mut mrus[8],
                    )?;
                }
                if is_exc {
                    streams[STREAM_EXC_BYTES].extend_from_slice(&b[at..at + 8]);
                }
            } else if oh.tag == TAG_SCALAR_ARRAY {
                let n = r_u64(b, at + 8)? as usize;
                streams[STREAM_TOKENS].push(TAG_SCALAR_ARRAY);
                let sa = &mut streams[STREAM_SARR];
                sa.push(oh.other);
                put_uleb(sa, n as u64);
                sa.extend_from_slice(&b[at + 24..at + oh.raw_len]);
                if is_exc {
                    let exc = &mut streams[STREAM_EXC_BYTES];
                    exc.extend_from_slice(&b[at..at + 8]);
                    exc.extend_from_slice(pad);
                }
            } else if oh.tag == TAG_STRING {
                let n = r_u64(b, at + 8)? as usize;
                let slen = n - 1;
                streams[STREAM_TOKENS].push(TAG_STRING);
                put_uleb(&mut streams[STREAM_STR_LENS], slen as u64);
                let s = &b[at + 32..at + 32 + slen];
                streams[STREAM_STR_BYTES].extend_from_slice(s);
                sem.record_string(cur_id as usize, s);
                if is_exc {
                    let chars = r_u64(b, at + 24)?;
                    let nul = b[at + 32 + slen];
                    let exc = &mut streams[STREAM_EXC_BYTES];
                    exc.extend_from_slice(&b[at..at + 8]);
                    put_uleb(exc, chars);
                    exc.push(nul);
                    exc.extend_from_slice(pad);
                }
            } else if oh.tag == TAG_MPZ {
                let gmp = hdr.is_gmp();
                let meta_len = mpz_meta_len(gmp);
                let prefix = mpz_prefix_len(gmp);
                streams[STREAM_TOKENS].push(TAG_MPZ);
                let meta = &b[at + 8..at + 8 + meta_len];
                let limbs = &b[at + prefix..at + oh.raw_len];
                let mz = &mut streams[STREAM_MPZ];
                mz.extend_from_slice(meta);
                mz.extend_from_slice(limbs);
                sem.record_mpz(cur_id as usize, gmp, meta, limbs);
                if is_exc {
                    let exc = &mut streams[STREAM_EXC_BYTES];
                    exc.extend_from_slice(&b[at..at + 8]);
                    exc.extend_from_slice(&b[at + 8 + meta_len..at + prefix]);
                    exc.extend_from_slice(pad);
                }
            } else {
                streams[STREAM_TOKENS].push(oh.tag);
                let oo = &mut streams[STREAM_OTHER_OBJ];
                put_uleb(oo, oh.raw_len as u64);
                oo.extend_from_slice(&b[at..at + oh.raw_len]);
                if is_exc {
                    streams[STREAM_EXC_BYTES].extend_from_slice(pad);
                }
            }

            let is_sh = nontop_cnt[cur_id as usize] > 0;
            bw_shared.push(is_sh);
            if is_sh {
                obj_sid[cur_id as usize] = cur_sid;
                cur_sid += 1;
            }
            stack.push(cur_id);
            at += oh.aligned_len;
            cur_id += 1;
        }
    }

    streams[STREAM_PRED_FLAGS] = bw_pred.finish();
    streams[STREAM_TOP_BITS] = bw_top.finish();
    streams[STREAM_SHARED_BITS] = bw_shared.finish();
    if has_exceptions {
        streams[STREAM_EXC_BITS] = bw_exc.finish();
    }
    let meta = &mut streams[STREAM_META];
    put_uleb(meta, shape_list.len() as u64);
    for (t, no, sc) in shape_list {
        meta.push(t);
        meta.push(no);
        put_uleb(meta, u64::from(sc));
    }

    Ok(Some(EncodedStreams {
        has_exceptions,
        streams,
    }))
}

// Validate the aligned end before reserving space, including exception padding.
fn reserve_object(out: &mut Vec<u8>, raw_len: usize, limit: usize) -> Result<()> {
    let end = align8(raw_len)
        .and_then(|n| out.len().checked_add(n))
        .filter(|&end| end <= limit)
        .ok_or(OleanzError::CorruptData("object exceeds segment length"))?;
    if end > out.capacity() {
        let next = limit.min(end.max(out.capacity().saturating_mul(2)));
        out.try_reserve_exact(next - out.len())
            .map_err(|_| OleanzError::Allocation)?;
    }
    Ok(())
}

pub(crate) fn decode(
    streams: &[Vec<u8>; NUM_STREAMS],
    expected_seg_lens: &[usize],
    ref_segs: &[&[u8]],
    mode: TransformMode,
    has_exceptions: bool,
) -> Result<Vec<Vec<u8>>> {
    if !has_exceptions
        && (!streams[STREAM_EXC_BITS].is_empty() || !streams[STREAM_EXC_BYTES].is_empty())
    {
        return Err(OleanzError::CorruptData(
            "unexpected exception stream bytes",
        ));
    }

    let mut scanned_refs = Vec::with_capacity(ref_segs.len());
    let mut next_ref_id = 0u32;
    for &r in ref_segs {
        let Some(sc) = scan_segment(r, &mut next_ref_id) else {
            return Err(OleanzError::InvalidRef);
        };
        scanned_refs.push(sc);
    }
    let n_ref_objs = next_ref_id as usize;

    let mut mc = Cursor::new(&streams[STREAM_META]);
    let nsegs = expected_seg_lens.len();
    let mut seg_headers: Vec<(OleanHeader, usize, usize)> = Vec::with_capacity(nsegs);
    let mut outs: Vec<Vec<u8>> = Vec::with_capacity(nsegs);
    let mut total_enc_objs = 0usize;

    for &exp_len in expected_seg_lens {
        if exp_len & 7 != 0 {
            return Err(OleanzError::CorruptData(
                "segment length not 8-byte aligned",
            ));
        }
        let hlen = mc.read_uleb_usize("header_len")?;
        if hlen != 56 && hlen != 88 {
            return Err(OleanzError::CorruptData("invalid olean header length"));
        }
        let prefix_len = hlen + 8;
        if prefix_len > exp_len {
            return Err(OleanzError::CorruptData(
                "olean header exceeds segment length",
            ));
        }
        let hdr_bytes = mc.read_exact(prefix_len, "olean header")?;
        let hdr = OleanHeader::parse(hdr_bytes)
            .ok_or(OleanzError::CorruptData("invalid embedded olean header"))?;
        if hdr.header_len != hlen {
            return Err(OleanzError::CorruptData(
                "olean version/header_len mismatch",
            ));
        }
        let cnt = mc.read_uleb_usize("obj_count")?;
        let max_objs = (exp_len - prefix_len) / 8;
        if cnt > max_objs {
            return Err(OleanzError::CorruptData(
                "obj_count exceeds segment capacity",
            ));
        }
        total_enc_objs = total_enc_objs
            .checked_add(cnt)
            .ok_or(OleanzError::CorruptData("total object count overflow"))?;
        hdr.base_addr
            .checked_add(exp_len as u64)
            .ok_or(OleanzError::CorruptData("segment address overflow"))?;
        let init_cap = exp_len
            .min(super::MAX_INIT_STREAM_ALLOC)
            .min(prefix_len.saturating_add(cnt.saturating_mul(64)));
        let mut out = super::reserved(init_cap)?;
        out.extend_from_slice(hdr_bytes);
        outs.push(out);
        seg_headers.push((hdr, cnt, exp_len));
    }

    let n_total_objs = n_ref_objs
        .checked_add(total_enc_objs)
        .ok_or(OleanzError::CorruptData("total object count overflow"))?;
    if total_enc_objs > streams[STREAM_TOKENS].len() {
        return Err(OleanzError::CorruptData(
            "obj_count exceeds token stream length",
        ));
    }

    let ext_n = mc.read_uleb_usize("ext_ptrs_len")?;
    if ext_n > mc.remaining() {
        return Err(OleanzError::UnexpectedEof("ext_ptrs"));
    }
    check_scratch(n_total_objs, ext_n)?;
    if ext_n > expected_seg_lens.iter().sum::<usize>() / 8
        || streams[STREAM_SHARED_BITS].len() != n_total_objs.div_ceil(8)
    {
        return Err(OleanzError::CorruptData(
            "invalid pointer or shared table size",
        ));
    }
    let mut ext_ptrs = super::reserved(ext_n)?;
    let mut prev_ext = 0u64;
    for _ in 0..ext_n {
        let d = mc.read_uleb()?;
        prev_ext = prev_ext
            .checked_add(d)
            .ok_or(OleanzError::CorruptData("ext_ptr overflow"))?;
        ext_ptrs.push(prev_ext);
    }

    let mut hot_ids = Vec::new();
    for _ in 0..2 {
        let tn = mc.read_uleb_usize("hot_tier_len")?;
        if tn > HOT_K || hot_ids.len() + tn > HOT_K || tn > mc.remaining() {
            return Err(OleanzError::CorruptData("invalid hot table length"));
        }
        let mut prev = 0u32;
        for _ in 0..tn {
            let d = mc.read_uleb()?;
            let d32 = u32::try_from(d).map_err(|_| OleanzError::CorruptData("hot id overflow"))?;
            prev = prev
                .checked_add(d32)
                .ok_or(OleanzError::CorruptData("hot id overflow"))?;
            if prev as usize >= n_total_objs {
                return Err(OleanzError::CorruptData("hot id out of range"));
            }
            hot_ids.push(prev);
        }
    }

    let nshapes = mc.read_uleb_usize("nshapes")?;
    if nshapes > MAX_SHAPES {
        return Err(OleanzError::CorruptData("shape dictionary exceeds maximum"));
    }
    let mut shapes = Vec::with_capacity(nshapes);
    for _ in 0..nshapes {
        let t = mc.read_u8("shape.tag")?;
        let no = mc.read_u8("shape.nobj")?;
        let sc =
            u16::try_from(mc.read_uleb()?).map_err(|_| OleanzError::CorruptData("shape.sc_len"))?;
        shapes.push((t, no, sc));
    }
    mc.finish()?;

    let mut obj_addrs = super::reserved(n_total_objs)?;
    let mut sem = SemState::with_capacity(n_total_objs)?;
    populate_ref_semantics(ref_segs, &scanned_refs, &mut sem, Some(&mut obj_addrs))?;

    let mut br_pred = BitReader::new(&streams[STREAM_PRED_FLAGS]);
    let mut br_top = BitReader::new(&streams[STREAM_TOP_BITS]);
    let mut br_shared = BitReader::new(&streams[STREAM_SHARED_BITS]);
    let mut br_exc = BitReader::new(&streams[STREAM_EXC_BITS]);

    let mut sid_to_obj = super::reserved(n_total_objs)?;
    for id in 0..n_ref_objs {
        if br_shared.next("shared_bits(ref)")? {
            sid_to_obj.push(id as u32);
        }
    }

    let mru_cap = mode.mru_cap();
    let delta_miss = mode.use_delta_on_miss();
    let hot_n = hot_ids.len();
    let mut mrus: Vec<Mru> = (0..NUM_PTR_ROLES).map(|_| Mru::new(mru_cap)).collect();
    let mut stack: Vec<u32> = super::reserved(n_total_objs)?;
    let mut refs_buf = Vec::with_capacity(16);

    let tok_s = &streams[STREAM_TOKENS];
    let ext_s = &streams[STREAM_PTR_EXT];
    let eb_s = &streams[STREAM_EXTRA_BYTE];
    let s8_s = &streams[STREAM_SCALARS_8];
    let so_s = &streams[STREAM_SCALARS_OTHER];
    let al_s = &streams[STREAM_ARR_LENS];
    let sl_s = &streams[STREAM_STR_LENS];
    let sb_s = &streams[STREAM_STR_BYTES];
    let sa_s = &streams[STREAM_SARR];
    let mz_s = &streams[STREAM_MPZ];
    let oo_s = &streams[STREAM_OTHER_OBJ];
    let ex_s = &streams[STREAM_EXC_BYTES];

    let mut tp = 0usize;
    let mut pp = [0usize; NUM_PTR_ROLES];
    let mut px = 0usize;
    let mut ep = 0usize;
    let mut s8p = 0usize;
    let mut sop = 0usize;
    let mut alp = 0usize;
    let mut slp = 0usize;
    let mut sbp = 0usize;
    let mut sap = 0usize;
    let mut mzp = 0usize;
    let mut oop = 0usize;
    let mut exp = 0usize;

    let dec_ref = |cur_id: u32,
                   sid_to_obj: &[u32],
                   src: &[u8],
                   pos: &mut usize,
                   px: &mut usize,
                   mru: &mut Mru|
     -> Result<RefVal> {
        let c = get_pv(src, pos)?;
        if c == 0 {
            let idx = usize::try_from(get_pv(ext_s, px)?)
                .map_err(|_| OleanzError::CorruptData("ext index overflow"))?;
            let w = *ext_ptrs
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
            let tid = hot_ids[k as usize];
            if tid >= cur_id {
                return Err(OleanzError::CorruptData("hot forward reference"));
            }
            Ok(RefVal::Obj(tid))
        } else if k < (hot_n + mru_cap) as u64 {
            let slot = (k as usize) - hot_n;
            let tid = mru
                .get_and_touch(slot)
                .ok_or(OleanzError::CorruptData("MRU slot out of range"))?;
            Ok(RefVal::Obj(tid))
        } else {
            let v = usize::try_from(k - (hot_n + mru_cap) as u64)
                .map_err(|_| OleanzError::CorruptData("shared id overflow"))?;
            let sid = if delta_miss {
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
            if mru_cap > 0 {
                mru.push(tid);
            }
            Ok(RefVal::Obj(tid))
        }
    };

    let mut saw_exception = false;
    let mut cur_id = n_ref_objs as u32;
    for ((hdr, cnt, exp_len), out) in seg_headers.into_iter().zip(&mut outs) {
        stack.clear();
        for _ in 0..cnt {
            let at = out.len();
            let addr = hdr.base_addr.wrapping_add(at as u64);
            obj_addrs.push(addr);
            sem.push_empty();
            let is_exc = if has_exceptions {
                br_exc.next("exc_bits")?
            } else {
                false
            };
            saw_exception |= is_exc;
            let code = take_u8(tok_s, &mut tp, "tokens")?;
            let raw_len: usize;

            if code <= SHAPE_ESCAPE {
                let ((tag, nobj, sc_len), app_mask) =
                    if (APP_FOLD_BASE..SHAPE_ESCAPE).contains(&code) {
                        ((5u8, 2u8, 8u16), Some(code - APP_FOLD_BASE))
                    } else if code < SHAPE_ESCAPE {
                        let sh = *shapes
                            .get(usize::from(code))
                            .ok_or(OleanzError::CorruptData("shape code out of range"))?;
                        (sh, None)
                    } else {
                        let t = take_u8(tok_s, &mut tp, "esc.tag")?;
                        let no = take_u8(tok_s, &mut tp, "esc.nobj")?;
                        let sc = u16::try_from(get_uleb(tok_s, &mut tp)?)
                            .map_err(|_| OleanzError::CorruptData("esc.sc_len"))?;
                        ((t, no, sc), None)
                    };
                if tag > TAG_MAX_CTOR {
                    return Err(OleanzError::CorruptData("ctor tag > 243"));
                }
                let sz_usize = 8usize + usize::from(nobj) * 8 + usize::from(sc_len);
                if sz_usize > usize::from(u16::MAX) {
                    return Err(OleanzError::CorruptData("ctor size overflow"));
                }
                raw_len = sz_usize;
                reserve_object(out, raw_len, exp_len)?;
                if is_exc {
                    out.extend_from_slice(take_slice(ex_s, &mut exp, 8, "exc.ctor_hdr")?);
                } else {
                    out.extend_from_slice(&0u32.to_le_bytes());
                    out.extend_from_slice(&(sz_usize as u16).to_le_bytes());
                    out.push(nobj);
                    out.push(tag);
                }
                refs_buf.resize(usize::from(nobj), RefVal::Scalar(0));
                let mut is_top = [false; 256];
                if let Some(m) = app_mask {
                    is_top[1] = m & 1 != 0;
                    is_top[0] = m & 2 != 0;
                } else {
                    for i in (0..usize::from(nobj)).rev() {
                        is_top[i] = br_top.next("top_bits")?;
                    }
                }
                for i in (0..usize::from(nobj)).rev() {
                    if is_top[i] {
                        let tid = stack
                            .pop()
                            .ok_or(OleanzError::CorruptData("DFS stack underflow"))?;
                        refs_buf[i] = RefVal::Obj(tid);
                    } else {
                        let role = ptr_role(tag, nobj, sc_len, i);
                        refs_buf[i] = dec_ref(
                            cur_id,
                            &sid_to_obj,
                            &streams[STREAM_PTRS_BASE + role],
                            &mut pp[role],
                            &mut px,
                            &mut mrus[role],
                        )?;
                    }
                }
                for &r in &refs_buf {
                    let w = match r {
                        RefVal::Ext(w) => w,
                        RefVal::Scalar(v) => (v << 1) | 1,
                        RefVal::Obj(tid) => obj_addrs[tid as usize],
                    };
                    out.extend_from_slice(&w.to_le_bytes());
                }
                let mut handled = false;
                if sc_len == 8 || sc_len == 16 {
                    let (cands, nc) = sem.predict(tag, nobj, sc_len, &refs_buf);
                    if nc > 0 && br_pred.next("pred_flags")? {
                        let ci = if nc == 2 && br_pred.next("pred_flags2")? {
                            1
                        } else {
                            0
                        };
                        let (k, pred) = cands[ci];
                        out.extend_from_slice(&pred.to_le_bytes());
                        if sc_len == 16 {
                            out.push(take_u8(eb_s, &mut ep, "extra_byte")?);
                            out.extend_from_slice(&[0u8; 7]);
                        }
                        sem.flags[cur_id as usize] |= k;
                        sem.val[cur_id as usize] = pred;
                        handled = true;
                    }
                }
                if !handled && sc_len > 0 {
                    let sl = usize::from(sc_len);
                    if sc_len == 8 {
                        out.extend_from_slice(take_slice(s8_s, &mut s8p, 8, "scalars_8")?);
                    } else {
                        out.extend_from_slice(take_slice(so_s, &mut sop, sl, "scalars_other")?);
                    }
                }
                sem.record_aux_ctor(cur_id as usize, tag, nobj, sc_len, &refs_buf);
            } else if code == TAG_ARRAY {
                let n = usize::try_from(get_uleb(al_s, &mut alp)?)
                    .map_err(|_| OleanzError::CorruptData("array len overflow"))?;
                if n > streams[STREAM_TOP_BITS].len().saturating_mul(8) {
                    return Err(OleanzError::CorruptData(
                        "array len exceeds top_bits capacity",
                    ));
                }
                let payload_bytes = n
                    .checked_mul(8)
                    .ok_or(OleanzError::CorruptData("array byte overflow"))?;
                raw_len = 24usize
                    .checked_add(payload_bytes)
                    .ok_or(OleanzError::CorruptData("array size overflow"))?;
                reserve_object(out, raw_len, exp_len)?;
                if is_exc {
                    out.extend_from_slice(take_slice(ex_s, &mut exp, 8, "exc.arr_hdr")?);
                } else {
                    out.extend_from_slice(&[0, 0, 0, 0, 1, 0, 0, TAG_ARRAY]);
                }
                out.extend_from_slice(&(n as u64).to_le_bytes());
                out.extend_from_slice(&(n as u64).to_le_bytes());
                let bp = out.len();
                out.resize(bp + payload_bytes, 0);
                for i in (0..n).rev() {
                    let r = if br_top.next("top_bits(arr)")? {
                        RefVal::Obj(
                            stack
                                .pop()
                                .ok_or(OleanzError::CorruptData("DFS stack underflow(arr)"))?,
                        )
                    } else {
                        dec_ref(
                            cur_id,
                            &sid_to_obj,
                            &streams[STREAM_PTRS_BASE + 8],
                            &mut pp[8],
                            &mut px,
                            &mut mrus[8],
                        )?
                    };
                    let w = match r {
                        RefVal::Ext(w) => w,
                        RefVal::Scalar(v) => (v << 1) | 1,
                        RefVal::Obj(tid) => obj_addrs[tid as usize],
                    };
                    out[bp + i * 8..bp + i * 8 + 8].copy_from_slice(&w.to_le_bytes());
                }
            } else if code == TAG_SCALAR_ARRAY {
                let elem_sz = take_u8(sa_s, &mut sap, "sarr.elem_sz")?;
                let n = usize::try_from(get_uleb(sa_s, &mut sap)?)
                    .map_err(|_| OleanzError::CorruptData("sarr len overflow"))?;
                let bl = n
                    .checked_mul(usize::from(elem_sz))
                    .ok_or(OleanzError::CorruptData("sarr byte overflow"))?;
                raw_len = 24usize
                    .checked_add(bl)
                    .ok_or(OleanzError::CorruptData("sarr size overflow"))?;
                reserve_object(out, raw_len, exp_len)?;
                let data = take_slice(sa_s, &mut sap, bl, "sarr.data")?;
                if is_exc {
                    out.extend_from_slice(take_slice(ex_s, &mut exp, 8, "exc.sarr_hdr")?);
                } else {
                    out.extend_from_slice(&[0, 0, 0, 0, 1, 0, elem_sz, TAG_SCALAR_ARRAY]);
                }
                out.extend_from_slice(&(n as u64).to_le_bytes());
                out.extend_from_slice(&(n as u64).to_le_bytes());
                out.extend_from_slice(data);
            } else if code == TAG_STRING {
                let slen = usize::try_from(get_uleb(sl_s, &mut slp)?)
                    .map_err(|_| OleanzError::CorruptData("str len overflow"))?;
                raw_len = 33usize
                    .checked_add(slen)
                    .ok_or(OleanzError::CorruptData("str size overflow"))?;
                reserve_object(out, raw_len, exp_len)?;
                let s = take_slice(sb_s, &mut sbp, slen, "str_bytes")?;
                if is_exc {
                    out.extend_from_slice(take_slice(ex_s, &mut exp, 8, "exc.str_hdr")?);
                    let chars = get_uleb(ex_s, &mut exp)?;
                    let nul = take_u8(ex_s, &mut exp, "exc.str_nul")?;
                    out.extend_from_slice(&((slen + 1) as u64).to_le_bytes());
                    out.extend_from_slice(&((slen + 1) as u64).to_le_bytes());
                    out.extend_from_slice(&chars.to_le_bytes());
                    out.extend_from_slice(s);
                    out.push(nul);
                } else {
                    let chars = if s.is_ascii() {
                        slen as u64
                    } else {
                        std::str::from_utf8(s)
                            .map_err(|_| {
                                OleanzError::CorruptData("non-UTF-8 string without exception")
                            })?
                            .chars()
                            .count() as u64
                    };
                    out.extend_from_slice(&[0, 0, 0, 0, 1, 0, 0, TAG_STRING]);
                    out.extend_from_slice(&((slen + 1) as u64).to_le_bytes());
                    out.extend_from_slice(&((slen + 1) as u64).to_le_bytes());
                    out.extend_from_slice(&chars.to_le_bytes());
                    out.extend_from_slice(s);
                    out.push(0);
                }
                sem.record_string(cur_id as usize, s);
            } else if code == TAG_MPZ {
                let gmp = hdr.is_gmp();
                let meta_len = mpz_meta_len(gmp);
                let prefix = mpz_prefix_len(gmp);
                let meta = take_slice(mz_s, &mut mzp, meta_len, "mpz.meta")?;
                let bl = mpz_limb_bytes(meta, gmp)
                    .ok_or(OleanzError::CorruptData("mpz limb overflow"))?;
                raw_len = prefix
                    .checked_add(bl)
                    .ok_or(OleanzError::CorruptData("mpz size overflow"))?;
                reserve_object(out, raw_len, exp_len)?;
                let limbs = take_slice(mz_s, &mut mzp, bl, "mpz.limbs")?;
                if is_exc {
                    out.extend_from_slice(take_slice(ex_s, &mut exp, 8, "exc.mpz_hdr")?);
                    let d_ptr = take_slice(ex_s, &mut exp, 8, "exc.mpz_d")?;
                    out.extend_from_slice(meta);
                    out.extend_from_slice(d_ptr);
                } else {
                    out.extend_from_slice(&0u32.to_le_bytes());
                    out.extend_from_slice(&(raw_len as u16).to_le_bytes());
                    out.push(0);
                    out.push(TAG_MPZ);
                    out.extend_from_slice(meta);
                    out.extend_from_slice(&addr.wrapping_add(prefix as u64).to_le_bytes());
                }
                out.extend_from_slice(limbs);
                sem.record_mpz(cur_id as usize, gmp, meta, limbs);
            } else {
                if code < 244 {
                    return Err(OleanzError::CorruptData("reserved token code"));
                }
                let sz = usize::try_from(get_uleb(oo_s, &mut oop)?)
                    .map_err(|_| OleanzError::CorruptData("other_obj len overflow"))?;
                if sz < 8 || sz > usize::from(u16::MAX) {
                    return Err(OleanzError::CorruptData("other object size"));
                }
                raw_len = sz;
                reserve_object(out, raw_len, exp_len)?;
                out.extend_from_slice(take_slice(oo_s, &mut oop, sz, "other_obj")?);
            }

            let pad_len = (8 - (raw_len & 7)) & 7;
            if pad_len > 0 {
                if is_exc {
                    out.extend_from_slice(take_slice(ex_s, &mut exp, pad_len, "exc.pad")?);
                } else {
                    out.extend_from_slice(&[0u8; 7][..pad_len]);
                }
            }

            if br_shared.next("shared_bits")? {
                sid_to_obj.push(cur_id);
            }
            stack.push(cur_id);
            cur_id += 1;
        }
        if out.len() != exp_len {
            return Err(OleanzError::CorruptData(
                "decoded segment shorter than expected",
            ));
        }
    }

    if saw_exception != has_exceptions
        || tp != tok_s.len()
        || px != ext_s.len()
        || ep != eb_s.len()
        || s8p != s8_s.len()
        || sop != so_s.len()
        || alp != al_s.len()
        || slp != sl_s.len()
        || sbp != sb_s.len()
        || sap != sa_s.len()
        || mzp != mz_s.len()
        || oop != oo_s.len()
        || exp != ex_s.len()
    {
        return Err(OleanzError::CorruptData(
            "unconsumed bytes in auxiliary stream",
        ));
    }
    for (r, pos) in pp.iter().enumerate() {
        if *pos != streams[STREAM_PTRS_BASE + r].len() {
            return Err(OleanzError::CorruptData(
                "unconsumed bytes in pointer stream",
            ));
        }
    }
    br_pred.finish("trailing bits in pred_flags")?;
    br_top.finish("trailing bits in top_bits")?;
    br_shared.finish("trailing bits in shared_bits")?;
    if has_exceptions {
        br_exc.finish("trailing bits in exc_bits")?;
    }

    Ok(outs)
}
