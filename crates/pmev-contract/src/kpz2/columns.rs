use std::io::{self, Write};

use super::{
    delta_u64, put_var_u64, read_var_u64, take_slice, Kpz2Error, Kpz2StreamDecoder, EXPR_STREAMS,
    NAME_STREAMS,
};

impl<W: Write> Kpz2StreamDecoder<W> {
    pub(super) fn decode_names(&mut self, body: &[u8]) -> io::Result<()> {
        let mut pos = 0usize;
        let n_names = read_var_u64(body, &mut pos)?;
        if n_names == 0 {
            return Err(Kpz2Error("empty name table").into());
        }
        let mut lens = [0u64; NAME_STREAMS];
        for slot in &mut lens {
            *slot = read_var_u64(body, &mut pos)?;
        }
        let mut s: [&[u8]; NAME_STREAMS] = [&[]; NAME_STREAMS];
        for (i, &len) in lens.iter().enumerate() {
            s[i] = take_slice(body, &mut pos, len)?;
        }
        if pos != body.len() {
            return Err(Kpz2Error("trailing bytes in name section").into());
        }
        let mut p = [0usize; NAME_STREAMS];
        self.scratch_out.clear();
        put_var_u64(&mut self.scratch_out, n_names);
        for i in 1..n_names {
            let &tag = s[0].get(p[0]).ok_or(Kpz2Error("short name_tags"))?;
            p[0] += 1;
            let pd = read_var_u64(s[1], &mut p[1])?;
            let parent = delta_u64(i, pd)?;
            self.scratch_out.push(tag);
            put_var_u64(&mut self.scratch_out, parent);
            match tag {
                1 => {
                    let sl = read_var_u64(s[2], &mut p[2])?;
                    let sb = take_slice(s[3], &mut p[3], sl)?;
                    put_var_u64(&mut self.scratch_out, sl);
                    self.scratch_out.extend_from_slice(sb);
                }
                2 => {
                    let num = read_var_u64(s[4], &mut p[4])?;
                    put_var_u64(&mut self.scratch_out, num);
                }
                _ => return Err(Kpz2Error("unknown name tag").into()),
            }
        }
        for i in 0..NAME_STREAMS {
            if p[i] != s[i].len() {
                return Err(Kpz2Error("unconsumed bytes in name stream").into());
            }
        }
        self.inner.write_all(&self.scratch_out)
    }

    pub(super) fn decode_expr_block(
        &mut self,
        blk: &[u8],
        base_id: u64,
        count: u64,
    ) -> io::Result<()> {
        let mut pos = 0usize;
        let mut lens = [0u64; EXPR_STREAMS];
        for slot in &mut lens {
            *slot = read_var_u64(blk, &mut pos)?;
        }
        let mut s: [&[u8]; EXPR_STREAMS] = [&[]; EXPR_STREAMS];
        for (i, &len) in lens.iter().enumerate() {
            s[i] = take_slice(blk, &mut pos, len)?;
        }
        if pos != blk.len() {
            return Err(Kpz2Error("trailing bytes in expr block").into());
        }
        let mut p = [0usize; EXPR_STREAMS];
        self.scratch_out.clear();
        for off in 0..count {
            let i = base_id + off;
            let &tag = s[0].get(p[0]).ok_or(Kpz2Error("short expr_tags"))?;
            p[0] += 1;
            self.scratch_out.push(tag);
            match tag {
                0 => put_var_u64(&mut self.scratch_out, read_var_u64(s[9], &mut p[9])?),
                1 => put_var_u64(&mut self.scratch_out, read_var_u64(s[10], &mut p[10])?),
                2 => {
                    let nm = read_var_u64(s[7], &mut p[7])?;
                    let ll = read_var_u64(s[8], &mut p[8])?;
                    put_var_u64(&mut self.scratch_out, nm);
                    put_var_u64(&mut self.scratch_out, ll);
                    for _ in 0..ll {
                        put_var_u64(&mut self.scratch_out, read_var_u64(s[8], &mut p[8])?);
                    }
                }
                3 => {
                    let fd = read_var_u64(s[1], &mut p[1])?;
                    let ad = read_var_u64(s[2], &mut p[2])?;
                    put_var_u64(&mut self.scratch_out, delta_u64(i, fd)?);
                    put_var_u64(&mut self.scratch_out, delta_u64(i, ad)?);
                }
                4 | 5 => {
                    let nm = read_var_u64(s[3], &mut p[3])?;
                    let tyd = read_var_u64(s[4], &mut p[4])?;
                    let bdd = read_var_u64(s[5], &mut p[5])?;
                    let &bi = s[6].get(p[6]).ok_or(Kpz2Error("short bind_bi"))?;
                    p[6] += 1;
                    put_var_u64(&mut self.scratch_out, nm);
                    put_var_u64(&mut self.scratch_out, delta_u64(i, tyd)?);
                    put_var_u64(&mut self.scratch_out, delta_u64(i, bdd)?);
                    self.scratch_out.push(bi);
                }
                6 => {
                    let nm = read_var_u64(s[3], &mut p[3])?;
                    let tyd = read_var_u64(s[4], &mut p[4])?;
                    let vld = read_var_u64(s[11], &mut p[11])?;
                    let bdd = read_var_u64(s[5], &mut p[5])?;
                    let &nd = s[6].get(p[6]).ok_or(Kpz2Error("short let nondep"))?;
                    p[6] += 1;
                    put_var_u64(&mut self.scratch_out, nm);
                    put_var_u64(&mut self.scratch_out, delta_u64(i, tyd)?);
                    put_var_u64(&mut self.scratch_out, delta_u64(i, vld)?);
                    put_var_u64(&mut self.scratch_out, delta_u64(i, bdd)?);
                    self.scratch_out.push(nd);
                }
                7 => {
                    let n0 = p[11];
                    loop {
                        let &b = s[11].get(p[11]).ok_or(Kpz2Error("short nat literal"))?;
                        p[11] += 1;
                        if (b & 0x80) == 0 {
                            break;
                        }
                    }
                    self.scratch_out.extend_from_slice(&s[11][n0..p[11]]);
                }
                8 => {
                    let sl = read_var_u64(s[11], &mut p[11])?;
                    let sb = take_slice(s[11], &mut p[11], sl)?;
                    put_var_u64(&mut self.scratch_out, sl);
                    self.scratch_out.extend_from_slice(sb);
                }
                9 => {
                    let nm = read_var_u64(s[3], &mut p[3])?;
                    let idx = read_var_u64(s[11], &mut p[11])?;
                    let std = read_var_u64(s[11], &mut p[11])?;
                    put_var_u64(&mut self.scratch_out, nm);
                    put_var_u64(&mut self.scratch_out, idx);
                    put_var_u64(&mut self.scratch_out, delta_u64(i, std)?);
                }
                _ => return Err(Kpz2Error("unknown expr tag").into()),
            }
        }
        for i in 0..EXPR_STREAMS {
            if p[i] != s[i].len() {
                return Err(Kpz2Error("unconsumed bytes in expr stream").into());
            }
        }
        self.inner.write_all(&self.scratch_out)
    }
}
