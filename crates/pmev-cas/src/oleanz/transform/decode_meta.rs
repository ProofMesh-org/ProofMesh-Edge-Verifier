//! Validate segment headers and reconstruct pointer and shape tables before decoding objects.

use super::{
    check_scratch, OleanzError, Result, HOT_K, MAX_SHAPES, NUM_STREAMS, STREAM_META,
    STREAM_SHARED_BITS, STREAM_TOKENS,
};
use crate::oleanz::io_bits::Cursor;
use crate::oleanz::olean::OleanHeader;
use crate::oleanz::{reserved, MAX_INIT_STREAM_ALLOC};

pub(super) struct DecodeMeta {
    pub(super) seg_headers: Vec<(OleanHeader, usize, usize)>,
    pub(super) outs: Vec<Vec<u8>>,
    pub(super) n_total_objs: usize,
    pub(super) ext_ptrs: Vec<u64>,
    pub(super) hot_ids: Vec<u32>,
    pub(super) shapes: Vec<(u8, u8, u16)>,
}

pub(super) fn read_meta(
    streams: &[Vec<u8>; NUM_STREAMS],
    expected_seg_lens: &[usize],
    n_ref_objs: usize,
) -> Result<DecodeMeta> {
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
            .min(MAX_INIT_STREAM_ALLOC)
            .min(prefix_len.saturating_add(cnt.saturating_mul(64)));
        let mut out = reserved(init_cap)?;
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
    let mut ext_ptrs = reserved(ext_n)?;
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

    Ok(DecodeMeta {
        seg_headers,
        outs,
        n_total_objs,
        ext_ptrs,
        hot_ids,
        shapes,
    })
}
