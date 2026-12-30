mod payloads;
mod references;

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

// Stream positions and reference history span segments. Only the DFS stack
// resets at the start of each segment.
struct Decoder<'a> {
    streams: &'a [Vec<u8>; NUM_STREAMS],
    shapes: &'a [(u8, u8, u16)],
    dec_ref: RefDecoder<'a>,
    br_pred: BitReader<'a>,
    br_top: BitReader<'a>,
    sem: SemState,
    obj_addrs: Vec<u64>,
    sid_to_obj: Vec<u32>,
    mrus: Vec<Mru>,
    stack: Vec<u32>,
    refs_buf: Vec<RefVal>,
    cur_id: u32,
    ptr_pos: [usize; NUM_PTR_ROLES],
    token_pos: usize,
    ext_pos: usize,
    extra_pos: usize,
    scalar8_pos: usize,
    scalar_pos: usize,
    array_pos: usize,
    str_len_pos: usize,
    str_pos: usize,
    sarr_pos: usize,
    mpz_pos: usize,
    other_pos: usize,
    exc_pos: usize,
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

    let br_pred = BitReader::new(&streams[STREAM_PRED_FLAGS]);
    let br_top = BitReader::new(&streams[STREAM_TOP_BITS]);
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
    let mrus: Vec<Mru> = (0..NUM_PTR_ROLES).map(|_| Mru::new(mru_cap)).collect();
    let stack: Vec<u32> = reserved(n_total_objs)?;
    let refs_buf = Vec::with_capacity(16);

    let mut decoder = Decoder {
        streams,
        shapes: &shapes,
        dec_ref: RefDecoder {
            ext_s: &streams[STREAM_PTR_EXT],
            ext_ptrs: &ext_ptrs,
            hot_ids: &hot_ids,
            mru_cap,
            delta_miss,
        },
        br_pred,
        br_top,
        sem,
        obj_addrs,
        sid_to_obj,
        mrus,
        stack,
        refs_buf,
        cur_id: n_ref_objs as u32,
        ptr_pos: [0; NUM_PTR_ROLES],
        token_pos: 0,
        ext_pos: 0,
        extra_pos: 0,
        scalar8_pos: 0,
        scalar_pos: 0,
        array_pos: 0,
        str_len_pos: 0,
        str_pos: 0,
        sarr_pos: 0,
        mpz_pos: 0,
        other_pos: 0,
        exc_pos: 0,
    };

    let mut saw_exception = false;
    for ((hdr, cnt, exp_len), out) in seg_headers.into_iter().zip(&mut outs) {
        decoder.stack.clear();
        for _ in 0..cnt {
            let at = out.len();
            let addr = hdr.base_addr.wrapping_add(at as u64);
            decoder.obj_addrs.push(addr);
            decoder.sem.push_empty();
            let is_exc = if has_exceptions {
                br_exc.next("exc_bits")?
            } else {
                false
            };
            saw_exception |= is_exc;
            let code = take_u8(&streams[STREAM_TOKENS], &mut decoder.token_pos, "tokens")?;
            let raw_len = if code <= SHAPE_ESCAPE {
                decoder.constructor(out, exp_len, is_exc, code)?
            } else if code == TAG_ARRAY {
                decoder.array(out, exp_len, is_exc)?
            } else if code == TAG_SCALAR_ARRAY {
                decoder.scalar_array(out, exp_len, is_exc)?
            } else if code == TAG_STRING {
                decoder.string(out, exp_len, is_exc)?
            } else if code == TAG_MPZ {
                decoder.mpz(out, exp_len, is_exc, hdr.is_gmp(), addr)?
            } else {
                decoder.other(out, exp_len, code)?
            };

            let pad_len = (8 - (raw_len & 7)) & 7;
            if pad_len > 0 {
                if is_exc {
                    out.extend_from_slice(take_slice(
                        &streams[STREAM_EXC_BYTES],
                        &mut decoder.exc_pos,
                        pad_len,
                        "exc.pad",
                    )?);
                } else {
                    out.extend_from_slice(&[0u8; 7][..pad_len]);
                }
            }

            if br_shared.next("shared_bits")? {
                decoder.sid_to_obj.push(decoder.cur_id);
            }
            decoder.stack.push(decoder.cur_id);
            decoder.cur_id += 1;
        }
        if out.len() != exp_len {
            return Err(OleanzError::CorruptData(
                "decoded segment shorter than expected",
            ));
        }
    }

    if saw_exception != has_exceptions
        || decoder.token_pos != streams[STREAM_TOKENS].len()
        || decoder.ext_pos != streams[STREAM_PTR_EXT].len()
        || decoder.extra_pos != streams[STREAM_EXTRA_BYTE].len()
        || decoder.scalar8_pos != streams[STREAM_SCALARS_8].len()
        || decoder.scalar_pos != streams[STREAM_SCALARS_OTHER].len()
        || decoder.array_pos != streams[STREAM_ARR_LENS].len()
        || decoder.str_len_pos != streams[STREAM_STR_LENS].len()
        || decoder.str_pos != streams[STREAM_STR_BYTES].len()
        || decoder.sarr_pos != streams[STREAM_SARR].len()
        || decoder.mpz_pos != streams[STREAM_MPZ].len()
        || decoder.other_pos != streams[STREAM_OTHER_OBJ].len()
        || decoder.exc_pos != streams[STREAM_EXC_BYTES].len()
    {
        return Err(OleanzError::CorruptData(
            "unconsumed bytes in auxiliary stream",
        ));
    }
    for (r, pos) in decoder.ptr_pos.iter().enumerate() {
        if *pos != streams[STREAM_PTRS_BASE + r].len() {
            return Err(OleanzError::CorruptData(
                "unconsumed bytes in pointer stream",
            ));
        }
    }
    decoder.br_pred.finish("trailing bits in pred_flags")?;
    decoder.br_top.finish("trailing bits in top_bits")?;
    br_shared.finish("trailing bits in shared_bits")?;
    if has_exceptions {
        br_exc.finish("trailing bits in exc_bits")?;
    }

    Ok(outs)
}
