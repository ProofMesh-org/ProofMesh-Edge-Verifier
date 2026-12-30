use std::io::{self, Write};

use super::{
    put_var_u64, Kpz2Error, Kpz2StreamDecoder, Stage, KPRF_MAGIC, KPZ2_MAGIC, MAX_BLOCK_EXPRS,
    MAX_SECTION_BYTES, MAX_STREAM_BUF_BYTES,
};

impl<W: Write> Kpz2StreamDecoder<W> {
    pub fn new(inner: W) -> Self {
        Self {
            inner,
            buf: Vec::new(),
            stage: Stage::Magic,
            n_exprs: 0,
            block_max: 0,
            expr_done: 0,
            scratch_out: Vec::new(),
        }
    }

    pub fn into_inner(self) -> W {
        self.inner
    }

    /// Confirms the stream reached the clean `Done` state with zero trailing bytes.
    pub fn finish(mut self) -> Result<W, (W, io::Error)> {
        if let Err(err) = self.inner.flush() {
            return Err((self.inner, err));
        }
        if self.stage != Stage::Done || !self.buf.is_empty() {
            return Err((
                self.inner,
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "truncated or trailing KPZ2 stream",
                ),
            ));
        }
        Ok(self.inner)
    }

    fn try_varint(&mut self) -> io::Result<Option<u64>> {
        let mut acc: u64 = 0;
        let mut shift: u32 = 0;
        for (idx, &b) in self.buf.iter().enumerate() {
            if shift == 63 && b > 1 {
                return Err(Kpz2Error("varint overflow").into());
            }
            acc |= u64::from(b & 0x7f) << shift;
            if (b & 0x80) == 0 {
                self.buf.drain(..=idx);
                return Ok(Some(acc));
            }
            shift += 7;
            if shift > 63 {
                return Err(Kpz2Error("varint too long").into());
            }
        }
        Ok(None)
    }

    fn take_section_len(&mut self) -> io::Result<Option<usize>> {
        let Some(v) = self.try_varint()? else {
            return Ok(None);
        };
        let len = usize::try_from(v).map_err(|_| Kpz2Error("section length overflow"))?;
        if len > MAX_SECTION_BYTES {
            return Err(Kpz2Error("KPZ2 section exceeds anti-bomb limit").into());
        }
        Ok(Some(len))
    }

    fn step(&mut self) -> io::Result<()> {
        loop {
            match self.stage {
                Stage::Magic => {
                    if self.buf.len() < 5 {
                        return Ok(());
                    }
                    if &self.buf[..5] != KPZ2_MAGIC {
                        return Err(Kpz2Error("invalid KPZ2 magic").into());
                    }
                    self.buf.drain(..5);
                    self.inner.write_all(KPRF_MAGIC)?;
                    self.stage = Stage::NameLen;
                }
                Stage::NameLen => match self.take_section_len()? {
                    Some(n) => self.stage = Stage::NameBody(n),
                    None => return Ok(()),
                },
                Stage::NameBody(n) => {
                    if self.buf.len() < n {
                        return Ok(());
                    }
                    let body: Vec<u8> = self.buf.drain(..n).collect();
                    self.decode_names(&body)?;
                    self.stage = Stage::LevelsLen;
                }
                Stage::LevelsLen => match self.take_section_len()? {
                    Some(n) => self.stage = Stage::LevelsBody(n),
                    None => return Ok(()),
                },
                Stage::LevelsBody(rem) => {
                    if rem == 0 {
                        self.stage = Stage::ExprCount;
                        continue;
                    }
                    if self.buf.is_empty() {
                        return Ok(());
                    }
                    let take = rem.min(self.buf.len());
                    self.inner.write_all(&self.buf[..take])?;
                    self.buf.drain(..take);
                    self.stage = if take == rem {
                        Stage::ExprCount
                    } else {
                        Stage::LevelsBody(rem - take)
                    };
                }
                Stage::ExprCount => match self.try_varint()? {
                    Some(n) => {
                        self.n_exprs = n;
                        let mut hdr = Vec::with_capacity(10);
                        put_var_u64(&mut hdr, n);
                        self.inner.write_all(&hdr)?;
                        self.stage = Stage::ExprBlockMax;
                    }
                    None => return Ok(()),
                },
                Stage::ExprBlockMax => match self.try_varint()? {
                    Some(bmax) => {
                        if bmax == 0 || bmax > MAX_BLOCK_EXPRS {
                            return Err(Kpz2Error("invalid KPZ2 block_max_exprs").into());
                        }
                        self.block_max = bmax;
                        self.stage = if self.n_exprs > 0 {
                            Stage::ExprBlockLen
                        } else {
                            Stage::DeclsLen
                        };
                    }
                    None => return Ok(()),
                },
                Stage::ExprBlockLen => match self.take_section_len()? {
                    Some(n) => self.stage = Stage::ExprBlockBody(n),
                    None => return Ok(()),
                },
                Stage::ExprBlockBody(n) => {
                    if self.buf.len() < n {
                        return Ok(());
                    }
                    let blk: Vec<u8> = self.buf.drain(..n).collect();
                    let count = self.block_max.min(self.n_exprs - self.expr_done);
                    self.decode_expr_block(&blk, self.expr_done, count)?;
                    self.expr_done += count;
                    self.stage = if self.expr_done < self.n_exprs {
                        Stage::ExprBlockLen
                    } else {
                        Stage::DeclsLen
                    };
                }
                Stage::DeclsLen => match self.take_section_len()? {
                    Some(n) => self.stage = Stage::DeclsBody(n),
                    None => return Ok(()),
                },
                Stage::DeclsBody(rem) => {
                    if rem == 0 {
                        self.stage = Stage::Done;
                        continue;
                    }
                    if self.buf.is_empty() {
                        return Ok(());
                    }
                    let take = rem.min(self.buf.len());
                    self.inner.write_all(&self.buf[..take])?;
                    self.buf.drain(..take);
                    self.stage = if take == rem {
                        Stage::Done
                    } else {
                        Stage::DeclsBody(rem - take)
                    };
                }
                Stage::Done => {
                    if !self.buf.is_empty() {
                        return Err(Kpz2Error("trailing bytes after KPZ2 stream").into());
                    }
                    return Ok(());
                }
            }
        }
    }
}

impl<W: Write> Write for Kpz2StreamDecoder<W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.buf.len().saturating_add(data.len()) > MAX_STREAM_BUF_BYTES {
            return Err(Kpz2Error("KPZ2 stream buffer exceeded anti-bomb limit").into());
        }
        self.buf.extend_from_slice(data);
        self.step()?;
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}
