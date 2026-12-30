use super::io_bits::{put_uleb, Cursor};
use super::*;
use std::io::Write;

/// Build a minimal valid Lean 4 v2 `.olean` compacted region with `n_ctors` linked
/// constructor nodes plus an optional trailing `TAG_SCALAR_ARRAY` blob.
pub(crate) fn make_synthetic_olean(base_addr: u64, n_ctors: usize, sarr_bytes: usize) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"olean\x02\x01"); // version=2, flags=1 (GMP)
    out.resize(80, 0);
    out.extend_from_slice(&base_addr.to_le_bytes()); // offset 80..88
    out.extend_from_slice(&0u64.to_le_bytes()); // root_ptr at 88..96 (patched below)

    let mut prev_addr = 1u64; // scalar 0
    for i in 0..n_ctors {
        let at = out.len();
        // tag=5 (Expr.app-like), nobj=2, sc_len=8 => sz = 8 + 16 + 8 = 32
        out.extend_from_slice(&0u32.to_le_bytes()); // rc = 0
        out.extend_from_slice(&32u16.to_le_bytes()); // sz = 32
        out.push(2); // nobj = 2
        out.push(5); // tag = 5
        out.extend_from_slice(&prev_addr.to_le_bytes());
        out.extend_from_slice(&(((i as u64 & 7) << 1) | 1).to_le_bytes());
        out.extend_from_slice(&((i as u64).wrapping_mul(0x9e37_79b9)).to_le_bytes());
        prev_addr = base_addr + at as u64;
    }
    if sarr_bytes > 0 {
        let at = out.len();
        out.extend_from_slice(&[0, 0, 0, 0, 1, 0, 1, 248]); // TAG_SCALAR_ARRAY, elem_sz=1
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

#[test]
fn roundtrip_s11_and_s4_bit_exact() {
    let base = 0x10_0000_0000u64;
    let seg0 = make_synthetic_olean(base, 1200, 0);
    let seg1 = make_synthetic_olean(base + 0x10_0000, 800, 0);
    for mode in [TransformMode::S11, TransformMode::S4] {
        let frame = compress_group(&[&seg0, &seg1], &[], mode, 3, true)
            .unwrap()
            .expect("normal olean group should not be skipped");
        assert!(frame.len() < seg0.len() + seg1.len());
        let decoded = decompress_group(
            &frame,
            Some(mode),
            Some(&[seg0.len() as u64, seg1.len() as u64]),
            &[],
            DecodeLimits::default(),
        )
        .unwrap();
        assert_eq!(decoded.len(), 2);
        assert_eq!(decoded[0], seg0);
        assert_eq!(decoded[1], seg1);
    }
}

#[test]
fn prefilter_skips_sub1k_and_opaque_targets_but_never_ref_or_small_modules() {
    let base = 0x10_0000_0000u64;
    // Sub-1 KiB fragment -> pre-filter returns Ok(None).
    let tiny = make_synthetic_olean(base, 10, 0);
    assert!(tiny.len() < 1024);
    assert!(compress_group(&[&tiny], &[], TransformMode::S11, 3, true)
        .unwrap()
        .is_none());
    // Small normal module (e.g. 4 KiB, well under 16 KiB) MUST NOT be skipped!
    let small = make_synthetic_olean(base, 120, 0);
    assert!(small.len() >= 1024 && small.len() < 16 * 1024);
    let small_frame = compress_group(&[&small], &[], TransformMode::S11, 3, true)
        .unwrap()
        .expect("small normal module (1-16 KiB) must not be skipped");
    let small_out = decompress_group(
        &small_frame,
        Some(TransformMode::S11),
        Some(&[small.len() as u64]),
        &[],
        DecodeLimits::default(),
    )
    .unwrap();
    assert_eq!(small_out[0], small);

    // Giant opaque ScalarArray target ((MPZ + SARR) > 50%) -> pre-filter returns Ok(None).
    let opaque = make_synthetic_olean(base, 10, 64 * 1024);
    assert!(compress_group(&[&opaque], &[], TransformMode::S11, 3, true)
        .unwrap()
        .is_none());
    // Future Lean `.ir` format version drift -> deterministic Ok(None) fallback (no error).
    let mut drifted_ir = make_synthetic_olean(base, 200, 0);
    drifted_ir[..6].copy_from_slice(b"leanir");
    assert!(
        compress_group(&[&drifted_ir], &[], TransformMode::S11, 3, true)
            .unwrap()
            .is_none()
    );
    // Red Line #1: an opaque ScalarArray segment passed as `--ref` MUST NOT early-abort!
    let target = make_synthetic_olean(base + 0x20_0000, 1000, 0);
    let frame = compress_group(&[&target], &[&opaque], TransformMode::S11, 3, true)
        .unwrap()
        .expect("opaque --ref segment must not trigger early-abort");
    let out = decompress_group(
        &frame,
        Some(TransformMode::S11),
        Some(&[target.len() as u64]),
        &[&opaque],
        DecodeLimits::default(),
    )
    .unwrap();
    assert_eq!(out[0], target);
}

#[test]
fn decompression_bomb_and_hostile_window_are_rejected_without_oom() {
    // 1. 4,600x+ zstd bomb claiming small `ol = 4096` while expanding to 32 MiB of zeroes.
    let bomb_zst = zstd::bulk::compress(&vec![0u8; 32 * 1024 * 1024], 3).unwrap();
    assert!(bomb_zst.len() < 8 * 1024);
    let mut frame = Vec::new();
    frame.extend_from_slice(&PMOZ_MAGIC);
    frame.push(PMOZ_VERSION);
    frame.push(0); // S11
    frame.push(1); // 1 segment
    put_uleb(&mut frame, 64 * 1024); // seg_len = 64 KiB
                                     // Stream 0 carries the bomb claiming ol = 4096; streams 1..26 are empty.
    put_uleb(&mut frame, bomb_zst.len() as u64);
    put_uleb(&mut frame, 4096);
    for _ in 1..NUM_STREAMS {
        put_uleb(&mut frame, 0);
        put_uleb(&mut frame, 0);
    }
    frame.extend_from_slice(&bomb_zst);
    let err = decompress_group(
        &frame,
        Some(TransformMode::S11),
        Some(&[64 * 1024]),
        &[],
        DecodeLimits::default(),
    )
    .unwrap_err();
    assert!(matches!(
        err,
        OleanzError::DecompressionBomb { stream: 0, .. }
    ));

    // 2. Forged huge `ol` exceeding stream budget (rejected before zstd allocates).
    let mut budget_frame = Vec::new();
    budget_frame.extend_from_slice(&PMOZ_MAGIC);
    budget_frame.push(PMOZ_VERSION);
    budget_frame.push(0);
    budget_frame.push(1);
    put_uleb(&mut budget_frame, 64 * 1024);
    put_uleb(&mut budget_frame, bomb_zst.len() as u64);
    put_uleb(&mut budget_frame, 32 * 1024 * 1024); // > 2*64K + 4M budget
    for _ in 1..NUM_STREAMS {
        put_uleb(&mut budget_frame, 0);
        put_uleb(&mut budget_frame, 0);
    }
    budget_frame.extend_from_slice(&bomb_zst);
    let err = decompress_group(
        &budget_frame,
        Some(TransformMode::S11),
        Some(&[64 * 1024]),
        &[],
        DecodeLimits::default(),
    )
    .unwrap_err();
    assert!(matches!(err, OleanzError::StreamBudgetExceeded { .. }));

    // 3. Hostile zstd window_log = 27 (> MAX_ZSTD_WINDOW_LOG = 24).
    let plain = vec![0x42u8; 4096];
    let mut enc = zstd::stream::write::Encoder::new(Vec::new(), 3).unwrap();
    enc.window_log(27).unwrap();
    enc.write_all(&plain).unwrap();
    let hostile_win = enc.finish().unwrap();
    let mut win_frame = Vec::new();
    win_frame.extend_from_slice(&PMOZ_MAGIC);
    win_frame.push(PMOZ_VERSION);
    win_frame.push(0);
    win_frame.push(1);
    put_uleb(&mut win_frame, 64 * 1024);
    put_uleb(&mut win_frame, hostile_win.len() as u64);
    put_uleb(&mut win_frame, plain.len() as u64);
    for _ in 1..NUM_STREAMS {
        put_uleb(&mut win_frame, 0);
        put_uleb(&mut win_frame, 0);
    }
    win_frame.extend_from_slice(&hostile_win);
    let err = decompress_group(
        &win_frame,
        Some(TransformMode::S11),
        Some(&[64 * 1024]),
        &[],
        DecodeLimits::default(),
    )
    .unwrap_err();
    assert!(matches!(err, OleanzError::Zstd(_)));

    // 4. Declared orig_len exceeding configurable `DecodeLimits::max_segment_bytes`.
    let small_limits = DecodeLimits {
        max_segment_bytes: 32 * 1024,
        max_group_bytes: 64 * 1024,
        max_window_log: MAX_ZSTD_WINDOW_LOG,
    };
    let err = decompress_group(&frame, None, None, &[], small_limits).unwrap_err();
    assert!(matches!(err, OleanzError::SegmentTooLarge { .. }));
}

#[test]
fn target_thresholds_and_mpz_prefixes() {
    assert!(transform::skip_target(1023, 0));
    assert!(!transform::skip_target(1024, 512));
    assert!(transform::skip_target(1024, 513));
    let base = 0x10_0000_0000u64;
    let half = make_synthetic_olean(base, 13, 488);
    let over = make_synthetic_olean(base, 13, 496);
    assert_eq!(half.len(), 1024);
    for mode in [TransformMode::S4, TransformMode::S11] {
        assert!(compress_group(&[&half], &[], mode, 4, true)
            .unwrap()
            .is_some());
        assert!(compress_group(&[&over], &[], mode, 4, true)
            .unwrap()
            .is_none());
        for gmp in [true, false] {
            let mut s = make_synthetic_olean(base, 40, 0);
            s[6] = u8::from(gmp);
            let at = s.len();
            let prefix = if gmp { 24 } else { 32 };
            s.extend([0, 0, 0, 0, prefix + 8, 0, 0, 250]);
            if gmp {
                s.extend([1, 0, 0, 0, 1, 0, 0, 0]);
            } else {
                s.extend(0u64.to_le_bytes());
                s.extend(2u64.to_le_bytes());
            }
            s.extend((base + at as u64 + u64::from(prefix)).to_le_bytes());
            s.extend(42u64.to_le_bytes());
            let frame = compress_group(&[&s], &[], mode, 4, true).unwrap().unwrap();
            assert_eq!(frame[5] & FLAG_HAS_EXCEPTIONS, 0);
            let out = decompress_group_checked(
                &frame,
                mode,
                &[s.len() as u64],
                &[blake3::hash(&s)],
                &[],
                DecodeLimits::default(),
            )
            .unwrap();
            assert_eq!(out[0], s);
        }
    }
}

#[test]
fn reject_unused_columns_and_nonzero_bit_padding() {
    let mode = TransformMode::S11;
    let raw = make_synthetic_olean(0x10_0000_0000, 33, 0);
    let enc = transform::encode(&[&raw], &[], mode, true)
        .unwrap()
        .unwrap();
    for i in 0..NUM_STREAMS {
        let mut streams = enc.streams.clone();
        streams[i].push(0);
        assert!(
            transform::decode(&streams, &[raw.len()], &[], mode, false).is_err(),
            "stream {i}"
        );
    }
    let mut streams = enc.streams;
    *streams[transform::STREAM_SHARED_BITS].last_mut().unwrap() |= 128;
    assert!(transform::decode(&streams, &[raw.len()], &[], mode, false).is_err());
}

#[test]
fn canonical_lengths_and_absolute_group_limit() {
    for n in [0, 1, 127, 128, 16383, 16384, u64::MAX] {
        let mut bytes = Vec::new();
        put_uleb(&mut bytes, n);
        assert_eq!(Cursor::new(&bytes).read_uleb().unwrap(), n);
        *bytes.last_mut().unwrap() |= 128;
        bytes.push(0);
        assert!(Cursor::new(&bytes).read_uleb().is_err());
    }
    let mut frame = b"PMOZ\x01\x00\x02".to_vec();
    put_uleb(&mut frame, MAX_GROUP_RAW_LEN);
    put_uleb(&mut frame, 8);
    let limits = DecodeLimits {
        max_segment_bytes: u64::MAX,
        max_group_bytes: u64::MAX,
        max_window_log: 31,
    };
    assert!(matches!(
        decompress_group(&frame, None, None, &[], limits),
        Err(OleanzError::GroupTooLarge { .. })
    ));
    assert!(matches!(
        decompress_group_checked(&frame, TransformMode::S11, &[8, 8], &[], &[], limits),
        Err(OleanzError::SegmentCountMismatch { .. })
    ));
}
