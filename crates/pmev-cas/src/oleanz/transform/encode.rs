use super::encode_plan::{plan_pointers, FxHashMap, PointerPlan};
use super::*;
use crate::oleanz::io_bits::{put_pv, put_uleb, BitWriter};
use crate::oleanz::olean::{scan_segment, TAG_ARRAY, TAG_SCALAR_ARRAY};
use crate::oleanz::reserved;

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

    let mru_cap = mode.mru_cap();
    let PointerPlan {
        nontop_cnt,
        ext_ptrs,
        t0,
        t1,
        hot_slot,
    } = plan_pointers(
        segs,
        &scanned,
        ref_segs.len(),
        n_ref_objs,
        n_total_objs,
        mru_cap,
    )?;
    let hot_n = t0.len() + t1.len();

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

    let mut obj_sid = reserved(n_total_objs)?;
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
    let mut stack: Vec<u32> = reserved(n_total_objs)?;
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
