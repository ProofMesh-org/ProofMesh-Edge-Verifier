use std::io::Write;

use tempfile::tempdir;

use super::streams::{
    compress_stream_patched, compress_stream_solo, decompress_stream_bounded, is_eligible_raw_dict,
};
use super::*;
use crate::inflight_gate::InflightRawGate;
use crate::oleanz::{compress_group, TransformMode, NUM_STREAMS};
use crate::oleanz_appendpack::{OleanzAppendPack, PackLimits};

/// Build a synthetic Lean 4 v2 `.olean` with `n_ctors` linked constructor nodes.
/// When `insert_extra_at_start` is true, inserts 3 extra constructor nodes right at the
/// start — shifting EVERY subsequent shared object ID (exact stress test for S11 shift invariance!).
fn make_shifted_olean(
    base_addr: u64,
    n_ctors: usize,
    insert_extra_at_start: bool,
    sarr_bytes: usize,
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"olean\x02\x01");
    out.resize(80, 0);
    out.extend_from_slice(&base_addr.to_le_bytes());
    out.extend_from_slice(&0u64.to_le_bytes());

    let mut prev_addr = 1u64;
    let push_node = |out: &mut Vec<u8>, salt: u64, prev: &mut u64| {
        let at = out.len();
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&32u16.to_le_bytes());
        out.push(2);
        out.push(5);
        out.extend_from_slice(&(*prev).to_le_bytes());
        out.extend_from_slice(&(((salt & 7) << 1) | 1).to_le_bytes());
        out.extend_from_slice(&(salt.wrapping_mul(0x9e37_79b9)).to_le_bytes());
        *prev = base_addr + at as u64;
    };

    if insert_extra_at_start {
        for e in 0..3u64 {
            push_node(&mut out, 999_000 + e, &mut prev_addr);
        }
    }
    for i in 0..n_ctors {
        push_node(&mut out, i as u64, &mut prev_addr);
    }
    if sarr_bytes > 0 {
        let at = out.len();
        out.extend_from_slice(&[0, 0, 0, 0, 1, 0, 1, 248]);
        out.extend_from_slice(&(sarr_bytes as u64).to_le_bytes());
        out.extend_from_slice(&(sarr_bytes as u64).to_le_bytes());
        for j in 0..sarr_bytes {
            out.push(((j.wrapping_mul(131) ^ (j >> 5)) & 0xff) as u8);
        }
        while out.len() & 7 != 0 {
            out.push(0);
        }
        prev_addr = base_addr + at as u64;
    }
    out[88..96].copy_from_slice(&prev_addr.to_le_bytes());
    out
}

// Keep oleanz_delta::tests::<test> paths stable for --exact filters.
include!("round_trip.rs");
include!("validation.rs");
include!("fallback.rs");
include!("integrity.rs");
