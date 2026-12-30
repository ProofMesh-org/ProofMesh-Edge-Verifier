use super::*;

impl Decoder<'_> {
    pub(super) fn constructor(
        &mut self,
        out: &mut Vec<u8>,
        exp_len: usize,
        is_exc: bool,
        code: u8,
    ) -> Result<usize> {
        let tok_s = &self.streams[STREAM_TOKENS];
        let eb_s = &self.streams[STREAM_EXTRA_BYTE];
        let s8_s = &self.streams[STREAM_SCALARS_8];
        let so_s = &self.streams[STREAM_SCALARS_OTHER];
        let ex_s = &self.streams[STREAM_EXC_BYTES];
        let ((tag, nobj, sc_len), app_mask) = if (APP_FOLD_BASE..SHAPE_ESCAPE).contains(&code) {
            ((5u8, 2u8, 8u16), Some(code - APP_FOLD_BASE))
        } else if code < SHAPE_ESCAPE {
            let sh = *self
                .shapes
                .get(usize::from(code))
                .ok_or(OleanzError::CorruptData("shape code out of range"))?;
            (sh, None)
        } else {
            let t = take_u8(tok_s, &mut self.token_pos, "esc.tag")?;
            let no = take_u8(tok_s, &mut self.token_pos, "esc.nobj")?;
            let sc = u16::try_from(get_uleb(tok_s, &mut self.token_pos)?)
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
        let raw_len = sz_usize;
        reserve_object(out, raw_len, exp_len)?;
        if is_exc {
            out.extend_from_slice(take_slice(ex_s, &mut self.exc_pos, 8, "exc.ctor_hdr")?);
        } else {
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&(sz_usize as u16).to_le_bytes());
            out.push(nobj);
            out.push(tag);
        }
        self.refs_buf.resize(usize::from(nobj), RefVal::Scalar(0));
        let mut is_top = [false; 256];
        if let Some(m) = app_mask {
            is_top[1] = m & 1 != 0;
            is_top[0] = m & 2 != 0;
        } else {
            for i in (0..usize::from(nobj)).rev() {
                is_top[i] = self.br_top.next("top_bits")?;
            }
        }
        for i in (0..usize::from(nobj)).rev() {
            if is_top[i] {
                let tid = self
                    .stack
                    .pop()
                    .ok_or(OleanzError::CorruptData("DFS stack underflow"))?;
                self.refs_buf[i] = RefVal::Obj(tid);
            } else {
                let role = ptr_role(tag, nobj, sc_len, i);
                self.refs_buf[i] = self.dec_ref.decode(
                    self.cur_id,
                    &self.sid_to_obj,
                    &self.streams[STREAM_PTRS_BASE + role],
                    &mut self.ptr_pos[role],
                    &mut self.ext_pos,
                    &mut self.mrus[role],
                )?;
            }
        }
        for &r in &self.refs_buf {
            let w = match r {
                RefVal::Ext(w) => w,
                RefVal::Scalar(v) => (v << 1) | 1,
                RefVal::Obj(tid) => self.obj_addrs[tid as usize],
            };
            out.extend_from_slice(&w.to_le_bytes());
        }
        let mut handled = false;
        if sc_len == 8 || sc_len == 16 {
            let (cands, nc) = self.sem.predict(tag, nobj, sc_len, &self.refs_buf);
            if nc > 0 && self.br_pred.next("pred_flags")? {
                let ci = if nc == 2 && self.br_pred.next("pred_flags2")? {
                    1
                } else {
                    0
                };
                let (k, pred) = cands[ci];
                out.extend_from_slice(&pred.to_le_bytes());
                if sc_len == 16 {
                    out.push(take_u8(eb_s, &mut self.extra_pos, "extra_byte")?);
                    out.extend_from_slice(&[0u8; 7]);
                }
                self.sem.flags[self.cur_id as usize] |= k;
                self.sem.val[self.cur_id as usize] = pred;
                handled = true;
            }
        }
        if !handled && sc_len > 0 {
            let sl = usize::from(sc_len);
            if sc_len == 8 {
                out.extend_from_slice(take_slice(s8_s, &mut self.scalar8_pos, 8, "scalars_8")?);
            } else {
                out.extend_from_slice(take_slice(so_s, &mut self.scalar_pos, sl, "scalars_other")?);
            }
        }
        self.sem
            .record_aux_ctor(self.cur_id as usize, tag, nobj, sc_len, &self.refs_buf);
        Ok(raw_len)
    }

    pub(super) fn array(
        &mut self,
        out: &mut Vec<u8>,
        exp_len: usize,
        is_exc: bool,
    ) -> Result<usize> {
        let al_s = &self.streams[STREAM_ARR_LENS];
        let ex_s = &self.streams[STREAM_EXC_BYTES];
        let n = usize::try_from(get_uleb(al_s, &mut self.array_pos)?)
            .map_err(|_| OleanzError::CorruptData("array len overflow"))?;
        if n > self.streams[STREAM_TOP_BITS].len().saturating_mul(8) {
            return Err(OleanzError::CorruptData(
                "array len exceeds top_bits capacity",
            ));
        }
        let payload_bytes = n
            .checked_mul(8)
            .ok_or(OleanzError::CorruptData("array byte overflow"))?;
        let raw_len = 24usize
            .checked_add(payload_bytes)
            .ok_or(OleanzError::CorruptData("array size overflow"))?;
        reserve_object(out, raw_len, exp_len)?;
        if is_exc {
            out.extend_from_slice(take_slice(ex_s, &mut self.exc_pos, 8, "exc.arr_hdr")?);
        } else {
            out.extend_from_slice(&[0, 0, 0, 0, 1, 0, 0, TAG_ARRAY]);
        }
        out.extend_from_slice(&(n as u64).to_le_bytes());
        out.extend_from_slice(&(n as u64).to_le_bytes());
        let bp = out.len();
        out.resize(bp + payload_bytes, 0);
        for i in (0..n).rev() {
            let r = if self.br_top.next("top_bits(arr)")? {
                RefVal::Obj(
                    self.stack
                        .pop()
                        .ok_or(OleanzError::CorruptData("DFS stack underflow(arr)"))?,
                )
            } else {
                self.dec_ref.decode(
                    self.cur_id,
                    &self.sid_to_obj,
                    &self.streams[STREAM_PTRS_BASE + 8],
                    &mut self.ptr_pos[8],
                    &mut self.ext_pos,
                    &mut self.mrus[8],
                )?
            };
            let w = match r {
                RefVal::Ext(w) => w,
                RefVal::Scalar(v) => (v << 1) | 1,
                RefVal::Obj(tid) => self.obj_addrs[tid as usize],
            };
            out[bp + i * 8..bp + i * 8 + 8].copy_from_slice(&w.to_le_bytes());
        }
        Ok(raw_len)
    }
}
