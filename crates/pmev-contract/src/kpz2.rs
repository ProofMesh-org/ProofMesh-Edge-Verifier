//! Blocked streaming columnar transport codec (`KPZ2\x02`) for `KPRF\x01` `.kproof` blobs.
//!
//! Pure wire-layer transform (zero dependency on `zstd`, zero `unsafe`, zero changes to
//! frozen `KProof.lean` / `Replay.lean` / `kproof_meta.rs`). Wrapped inside a single
//! continuous `zstd -1` stream (`BlobEncoding::KproofZ2`), it turns high-entropy interleaved
//! absolute LEB128 `ExprId` references into low-entropy columnar relative deltas (`cur - child`),
//! shrinking production `.kproof` payloads by `-53%..-55%` vs bare `zstd -3` while bounding
//! both encoder and server streaming decoder memory to `O(DEFAULT_BLOCK_EXPRS)` (~0.4-1.8 MiB).

use std::io::{self, Write};

mod columns;
mod decode;
mod encode;

#[cfg(test)]
mod tests;

pub use encode::{encode_kpz2_io, encode_kpz2_stream};

const KPRF_MAGIC: &[u8; 5] = b"KPRF\x01";
pub const KPZ2_MAGIC: &[u8; 5] = b"KPZ2\x02";
/// Expressions per columnar block (~260-400 KiB raw). Bounds server heap even on 64 MiB proofs.
pub const DEFAULT_BLOCK_EXPRS: u64 = 65_536;
/// Hard anti-bomb ceiling on `block_max_exprs` declared by an untrusted sender.
pub const MAX_BLOCK_EXPRS: u64 = 262_144;
/// Hard anti-bomb ceiling on any single framed section or block inside the decompressed stream.
pub const MAX_SECTION_BYTES: usize = 8 * 1024 * 1024;
/// Buffer headroom above `MAX_SECTION_BYTES`: must exceed `ZSTD_DStreamOutSize()` (128 KiB)
/// plus varint framing so a legal `[8 MiB - 128 KiB, 8 MiB]` section fed in 128 KiB chunks
/// never hits a false anti-bomb rejection.
const MAX_STREAM_BUF_BYTES: usize = MAX_SECTION_BYTES + 256 * 1024;

const NAME_STREAMS: usize = 5;
const EXPR_STREAMS: usize = 12;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Kpz2Error(&'static str);

impl std::fmt::Display for Kpz2Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for Kpz2Error {}

impl From<Kpz2Error> for io::Error {
    fn from(err: Kpz2Error) -> Self {
        io::Error::new(io::ErrorKind::InvalidData, err)
    }
}

#[inline]
fn put_var_u64(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            out.push(b | 0x80);
        } else {
            out.push(b);
            return;
        }
    }
}

#[inline]
fn read_var_u64(buf: &[u8], pos: &mut usize) -> Result<u64, Kpz2Error> {
    let mut acc: u64 = 0;
    let mut shift: u32 = 0;
    loop {
        let &b = buf.get(*pos).ok_or(Kpz2Error("unexpected EOF in varint"))?;
        *pos += 1;
        if shift == 63 && b > 1 {
            return Err(Kpz2Error("varint overflow"));
        }
        acc |= u64::from(b & 0x7f) << shift;
        if (b & 0x80) == 0 {
            return Ok(acc);
        }
        shift += 7;
        if shift > 63 {
            return Err(Kpz2Error("varint too long"));
        }
    }
}

#[inline]
fn take_slice<'a>(buf: &'a [u8], pos: &mut usize, len: u64) -> Result<&'a [u8], Kpz2Error> {
    let len = usize::try_from(len).map_err(|_| Kpz2Error("length overflow"))?;
    let end = pos.checked_add(len).ok_or(Kpz2Error("slice overflow"))?;
    let slice = buf
        .get(*pos..end)
        .ok_or(Kpz2Error("unexpected EOF in slice"))?;
    *pos = end;
    Ok(slice)
}

#[inline]
fn delta_u64(cur: u64, child: u64) -> Result<u64, Kpz2Error> {
    cur.checked_sub(child)
        .ok_or(Kpz2Error("non-topological forward reference"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    Magic,
    NameLen,
    NameBody(usize),
    LevelsLen,
    LevelsBody(usize),
    ExprCount,
    ExprBlockMax,
    ExprBlockLen,
    ExprBlockBody(usize),
    DeclsLen,
    DeclsBody(usize),
    Done,
}

/// Bounded-RAM incremental `KPZ2\x02 -> KPRF\x01` stream decoder implementing [`io::Write`].
///
/// Designed to sit directly beneath `zstd::stream::write::Decoder` (`window_log_max(24)`).
/// Buffers at most one framed section/block (`<= MAX_SECTION_BYTES`), immediately emits
/// reconstructed `KPRF\x01` bytes into `inner`, and clears the block buffer.
pub struct Kpz2StreamDecoder<W: Write> {
    inner: W,
    buf: Vec<u8>,
    stage: Stage,
    n_exprs: u64,
    block_max: u64,
    expr_done: u64,
    scratch_out: Vec<u8>,
}
