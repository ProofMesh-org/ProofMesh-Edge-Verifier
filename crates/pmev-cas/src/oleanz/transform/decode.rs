use super::decode_meta::{read_meta, DecodeMeta};
use super::pointers::RefDecoder;
use super::*;
use crate::oleanz::io_bits::{get_uleb, take_slice, take_u8, BitReader};
use crate::oleanz::olean::{align8, mpz_limb_bytes, scan_segment, TAG_ARRAY, TAG_SCALAR_ARRAY};
use crate::oleanz::reserved;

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

    let DecodeMeta {
        seg_headers,
        mut outs,
        n_total_objs,
        ext_ptrs,
        hot_ids,
        shapes,
    } = read_meta(streams, expected_seg_lens, n_ref_objs)?;

    let mut obj_addrs = reserved(n_total_objs)?;
    let mut sem = SemState::with_capacity(n_total_objs)?;
    populate_ref_semantics(ref_segs, &scanned_refs, &mut sem, Some(&mut obj_addrs))?;

    let mut br_pred = BitReader::new(&streams[STREAM_PRED_FLAGS]);
    let mut br_top = BitReader::new(&streams[STREAM_TOP_BITS]);
    let mut br_shared = BitReader::new(&streams[STREAM_SHARED_BITS]);
    let mut br_exc = BitReader::new(&streams[STREAM_EXC_BITS]);

    let mut sid_to_obj = reserved(n_total_objs)?;
    for id in 0..n_ref_objs {
        if br_shared.next("shared_bits(ref)")? {
            sid_to_obj.push(id as u32);
        }
    }

    let mru_cap = mode.mru_cap();
    let delta_miss = mode.use_delta_on_miss();
    let mut mrus: Vec<Mru> = (0..NUM_PTR_ROLES).map(|_| Mru::new(mru_cap)).collect();
    let mut stack: Vec<u32> = reserved(n_total_objs)?;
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

    let dec_ref = RefDecoder {
        ext_s,
        ext_ptrs: &ext_ptrs,
        hot_ids: &hot_ids,
        mru_cap,
        delta_miss,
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
                        refs_buf[i] = dec_ref.decode(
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
                        dec_ref.decode(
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
