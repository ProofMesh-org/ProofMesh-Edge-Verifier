use super::*;

impl Decoder<'_> {
    pub(super) fn scalar_array(
        &mut self,
        out: &mut Vec<u8>,
        exp_len: usize,
        is_exc: bool,
    ) -> Result<usize> {
        let sa_s = &self.streams[STREAM_SARR];
        let ex_s = &self.streams[STREAM_EXC_BYTES];
        let elem_sz = take_u8(sa_s, &mut self.sarr_pos, "sarr.elem_sz")?;
        let n = usize::try_from(get_uleb(sa_s, &mut self.sarr_pos)?)
            .map_err(|_| OleanzError::CorruptData("sarr len overflow"))?;
        let bl = n
            .checked_mul(usize::from(elem_sz))
            .ok_or(OleanzError::CorruptData("sarr byte overflow"))?;
        let raw_len = 24usize
            .checked_add(bl)
            .ok_or(OleanzError::CorruptData("sarr size overflow"))?;
        reserve_object(out, raw_len, exp_len)?;
        let data = take_slice(sa_s, &mut self.sarr_pos, bl, "sarr.data")?;
        if is_exc {
            out.extend_from_slice(take_slice(ex_s, &mut self.exc_pos, 8, "exc.sarr_hdr")?);
        } else {
            out.extend_from_slice(&[0, 0, 0, 0, 1, 0, elem_sz, TAG_SCALAR_ARRAY]);
        }
        out.extend_from_slice(&(n as u64).to_le_bytes());
        out.extend_from_slice(&(n as u64).to_le_bytes());
        out.extend_from_slice(data);
        Ok(raw_len)
    }

    pub(super) fn string(
        &mut self,
        out: &mut Vec<u8>,
        exp_len: usize,
        is_exc: bool,
    ) -> Result<usize> {
        let sl_s = &self.streams[STREAM_STR_LENS];
        let sb_s = &self.streams[STREAM_STR_BYTES];
        let ex_s = &self.streams[STREAM_EXC_BYTES];
        let slen = usize::try_from(get_uleb(sl_s, &mut self.str_len_pos)?)
            .map_err(|_| OleanzError::CorruptData("str len overflow"))?;
        let raw_len = 33usize
            .checked_add(slen)
            .ok_or(OleanzError::CorruptData("str size overflow"))?;
        reserve_object(out, raw_len, exp_len)?;
        let s = take_slice(sb_s, &mut self.str_pos, slen, "str_bytes")?;
        if is_exc {
            out.extend_from_slice(take_slice(ex_s, &mut self.exc_pos, 8, "exc.str_hdr")?);
            let chars = get_uleb(ex_s, &mut self.exc_pos)?;
            let nul = take_u8(ex_s, &mut self.exc_pos, "exc.str_nul")?;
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
                    .map_err(|_| OleanzError::CorruptData("non-UTF-8 string without exception"))?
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
        self.sem.record_string(self.cur_id as usize, s);
        Ok(raw_len)
    }

    pub(super) fn mpz(
        &mut self,
        out: &mut Vec<u8>,
        exp_len: usize,
        is_exc: bool,
        gmp: bool,
        addr: u64,
    ) -> Result<usize> {
        let mz_s = &self.streams[STREAM_MPZ];
        let ex_s = &self.streams[STREAM_EXC_BYTES];
        let meta_len = mpz_meta_len(gmp);
        let prefix = mpz_prefix_len(gmp);
        let meta = take_slice(mz_s, &mut self.mpz_pos, meta_len, "mpz.meta")?;
        let bl = mpz_limb_bytes(meta, gmp).ok_or(OleanzError::CorruptData("mpz limb overflow"))?;
        let raw_len = prefix
            .checked_add(bl)
            .ok_or(OleanzError::CorruptData("mpz size overflow"))?;
        reserve_object(out, raw_len, exp_len)?;
        let limbs = take_slice(mz_s, &mut self.mpz_pos, bl, "mpz.limbs")?;
        if is_exc {
            out.extend_from_slice(take_slice(ex_s, &mut self.exc_pos, 8, "exc.mpz_hdr")?);
            let d_ptr = take_slice(ex_s, &mut self.exc_pos, 8, "exc.mpz_d")?;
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
        self.sem.record_mpz(self.cur_id as usize, gmp, meta, limbs);
        Ok(raw_len)
    }

    pub(super) fn other(&mut self, out: &mut Vec<u8>, exp_len: usize, code: u8) -> Result<usize> {
        let oo_s = &self.streams[STREAM_OTHER_OBJ];
        if code < 244 {
            return Err(OleanzError::CorruptData("reserved token code"));
        }
        let sz = usize::try_from(get_uleb(oo_s, &mut self.other_pos)?)
            .map_err(|_| OleanzError::CorruptData("other_obj len overflow"))?;
        if sz < 8 || sz > usize::from(u16::MAX) {
            return Err(OleanzError::CorruptData("other object size"));
        }
        let raw_len = sz;
        reserve_object(out, raw_len, exp_len)?;
        out.extend_from_slice(take_slice(oo_s, &mut self.other_pos, sz, "other_obj")?);
        Ok(raw_len)
    }
}
