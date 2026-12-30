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

#[test]
fn delta_s11_1hop_roundtrip_beats_standalone_and_zero_reencode_from_appendpack() {
    let base_a = 0x10_0000_0000u64;
    let base_b = 0x10_0200_0000u64;
    let v1_olean = make_shifted_olean(base_a, 2400, false, 0);
    let v1_priv = make_shifted_olean(base_b, 1800, false, 0);
    // Edit at START of BOTH segments (shifts all offsets & shared IDs!)
    let v2_olean = make_shifted_olean(base_a, 2400, true, 0);
    let v2_priv = make_shifted_olean(base_b, 1800, true, 0);

    let v1_in = [
        GroupMemberInput {
            file_kind: FileKind::Olean,
            bytes: &v1_olean,
        },
        GroupMemberInput {
            file_kind: FileKind::OleanServer,
            bytes: &v1_priv,
        },
    ];
    let v2_in = [
        GroupMemberInput {
            file_kind: FileKind::Olean,
            bytes: &v2_olean,
        },
        GroupMemberInput {
            file_kind: FileKind::OleanServer,
            bytes: &v2_priv,
        },
    ];

    let (delta, stats) = encode_delta_from_raw(
        &v1_in,
        &v2_in,
        DEFAULT_DELTA_ZSTD_LEVEL,
        DeltaLimits::default(),
    )
    .unwrap()
    .expect("valid S11 delta");
    let standalone = compress_group(
        &[&v2_olean, &v2_priv],
        &[],
        TransformMode::S11,
        DEFAULT_DELTA_ZSTD_LEVEL,
        true,
    )
    .unwrap()
    .unwrap();
    assert!(
        stats.delta_bytes < standalone.len(),
        "1-hop S11 delta ({}) must shrink vs standalone S11 ({})",
        stats.delta_bytes,
        standalone.len()
    );
    assert!(stats.patched_streams > 0);

    // Store v1 in OleanzAppendPack (OleanzS11) and apply delta with zero re-encode of v1!
    let dir = tempdir().unwrap();
    let pack_path = dir.path().join("base_v1.pmap");
    let v1_pack = OleanzAppendPack::create(&pack_path, PackLimits::default()).unwrap();
    v1_pack
        .append_module_group(
            "Mathlib.Delta.Mod0",
            GroupKind::Olean,
            &v1_in,
            TransformMode::S11,
            DEFAULT_DELTA_ZSTD_LEVEL,
        )
        .unwrap();
    v1_pack.seal_index().unwrap();

    let ro_v1 = OleanzAppendPack::open_readonly(&pack_path, PackLimits::default()).unwrap();
    let gate = InflightRawGate::default_gate();
    let decoded = apply_delta_from_appendpack(
        &delta,
        &ro_v1,
        "Mathlib.Delta.Mod0",
        GroupKind::Olean,
        DeltaLimits::default(),
        &gate,
    )
    .unwrap();
    assert_eq!(decoded.members.len(), 2);
    assert_eq!(decoded.members[0].bytes, v2_olean);
    assert_eq!(decoded.members[1].bytes, v2_priv);
    assert_eq!(gate.inflight_bytes(), 0);
}

#[test]
fn delta_apply_from_raw_v1_roundtrip_bit_exact() {
    let v1 = make_shifted_olean(0x12_0000_0000, 1200, false, 0);
    let v2 = make_shifted_olean(0x12_0000_0000, 1200, true, 0);
    let v1_in = [GroupMemberInput {
        file_kind: FileKind::Olean,
        bytes: &v1,
    }];
    let v2_in = [GroupMemberInput {
        file_kind: FileKind::Olean,
        bytes: &v2,
    }];
    let (delta, _) = encode_delta_from_raw(
        &v1_in,
        &v2_in,
        DEFAULT_DELTA_ZSTD_LEVEL,
        DeltaLimits::default(),
    )
    .unwrap()
    .unwrap();
    let out = apply_delta_from_raw_v1(&delta, &v1_in, DeltaLimits::default()).unwrap();
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].bytes, v2);
    assert_eq!(out[0].hash, blake3::hash(&v2));
}

#[test]
fn dictionary_and_plain_streams_require_exactly_one_window_bounded_frame() {
    let dict = b"previous bytes of the same column";
    for reference in [Some(&dict[..]), None] {
        let compress = |window| match reference {
            Some(d) => compress_stream_patched(d, dict, 4, window).unwrap(),
            None => compress_stream_solo(dict, 4, window).unwrap(),
        };
        let decode = |data: &[u8]| decompress_stream_bounded(data, reference, dict.len(), 0, 31);
        let valid = compress(24);
        assert_eq!(decode(&valid).unwrap(), dict);
        assert!(decode(&compress(25)).is_err());
        assert!(
            decode(&[valid.as_slice(), &zstd::bulk::compress(&[], 3).unwrap()].concat()).is_err()
        );
        assert!(decode(&valid[..valid.len() - 1]).is_err());
        assert!(decode(&[valid.as_slice(), &[7]].concat()).is_err());
    }
}

#[test]
fn multi_hop_count_rejected_strictly() {
    let v1 = make_shifted_olean(0x10_0000_0000, 600, false, 0);
    let v2 = make_shifted_olean(0x10_0000_0000, 600, true, 0);
    let (delta, _) = encode_delta_from_raw(
        &[GroupMemberInput {
            file_kind: FileKind::Olean,
            bytes: &v1,
        }],
        &[GroupMemberInput {
            file_kind: FileKind::Olean,
            bytes: &v2,
        }],
        3,
        DeltaLimits::default(),
    )
    .unwrap()
    .unwrap();

    for bad_hop in (0..=u8::MAX).filter(|&h| h != REQUIRED_HOP_COUNT) {
        let mut mutated = delta.clone();
        mutated[5] = bad_hop;
        assert!(matches!(
            inspect_delta_header(&mutated, DeltaLimits::default()),
            Err(DeltaError::MultiHopDisallowed(h)) if h == bad_hop
        ));
    }
}

#[test]
fn missing_base_wrong_digest_and_non_s11_trigger_clean_fallback() {
    let v1 = make_shifted_olean(0x10_0000_0000, 800, false, 0);
    let v2 = make_shifted_olean(0x10_0000_0000, 800, true, 0);
    let wrong_v1 = make_shifted_olean(0x10_0000_0000, 810, false, 0);
    let v1_in = [GroupMemberInput {
        file_kind: FileKind::Olean,
        bytes: &v1,
    }];
    let v2_in = [GroupMemberInput {
        file_kind: FileKind::Olean,
        bytes: &v2,
    }];
    let (delta, _) = encode_delta_from_raw(&v1_in, &v2_in, 3, DeltaLimits::default())
        .unwrap()
        .unwrap();

    let dir = tempdir().unwrap();
    let pack_path = dir.path().join("fallback_cases.pmap");
    let pack = OleanzAppendPack::create(&pack_path, PackLimits::default()).unwrap();
    // 1. Missing module -> BaseMissing
    assert!(matches!(
        apply_delta_from_appendpack(
            &delta,
            &pack,
            "Absent.Mod",
            GroupKind::Olean,
            DeltaLimits::default(),
            &InflightRawGate::default_gate()
        ),
        Err(DeltaError::DeltaMissFallback {
            reason: FallbackReason::BaseMissing,
            ..
        })
    ));
    // 2. Wrong base version digest -> BaseDigestMismatch
    pack.append_module_group(
        "WrongVer.Mod",
        GroupKind::Olean,
        &[GroupMemberInput {
            file_kind: FileKind::Olean,
            bytes: &wrong_v1,
        }],
        TransformMode::S11,
        3,
    )
    .unwrap();
    assert!(matches!(
        apply_delta_from_appendpack(
            &delta,
            &pack,
            "WrongVer.Mod",
            GroupKind::Olean,
            DeltaLimits::default(),
            &InflightRawGate::default_gate()
        ),
        Err(DeltaError::DeltaMissFallback {
            reason: FallbackReason::BaseDigestMismatch,
            ..
        })
    ));
    // 3. Correct v1 bytes, but stored as S4 instead of S11 -> BaseNotS11
    pack.append_module_group("S4Only.Mod", GroupKind::Olean, &v1_in, TransformMode::S4, 3)
        .unwrap();
    assert!(matches!(
        apply_delta_from_appendpack(
            &delta,
            &pack,
            "S4Only.Mod",
            GroupKind::Olean,
            DeltaLimits::default(),
            &InflightRawGate::default_gate()
        ),
        Err(DeltaError::DeltaMissFallback {
            reason: FallbackReason::BaseNotS11,
            ..
        })
    ));
}

#[test]
fn decompression_bomb_stream_budget_and_window_log_27_rejected() {
    let v1 = make_shifted_olean(0x10_0000_0000, 600, false, 0);
    let v1_in = [GroupMemberInput {
        file_kind: FileKind::Olean,
        bytes: &v1,
    }];
    let base_digest = compute_delta_group_digest_from_inputs(&v1_in);
    let dummy_target_hash = blake3::hash(b"dummy");
    let build_hostile = |cl: u32, ol: u32, payload: &[u8]| -> Vec<u8> {
        let mut f = Vec::new();
        f.extend_from_slice(&PMD1_MAGIC);
        f.push(PMD1_VERSION);
        f.push(REQUIRED_HOP_COUNT);
        f.push(0);
        f.push(1);
        f.extend_from_slice(base_digest.as_bytes());
        f.extend_from_slice(
            compute_delta_group_digest(&[(FileKind::Olean, 65536, dummy_target_hash)]).as_bytes(),
        );
        f.extend_from_slice(&0u32.to_le_bytes()); // solo stream 0
        f.push(0); // FileKind::Olean
        f.extend_from_slice(&(64 * 1024u64).to_le_bytes());
        f.extend_from_slice(dummy_target_hash.as_bytes());
        f.extend_from_slice(&cl.to_le_bytes());
        f.extend_from_slice(&ol.to_le_bytes());
        for _ in 1..NUM_STREAMS {
            f.extend_from_slice(&0u32.to_le_bytes());
            f.extend_from_slice(&0u32.to_le_bytes());
        }
        f.extend_from_slice(payload);
        f
    };

    // 1. 1 MiB zero bomb claiming ol = 4096
    let bomb_zst = zstd::bulk::compress(&vec![0u8; 1024 * 1024], 3).unwrap();
    let bomb_frame = build_hostile(bomb_zst.len() as u32, 4096, &bomb_zst);
    assert!(matches!(
        apply_delta_from_raw_v1(&bomb_frame, &v1_in, DeltaLimits::default()),
        Err(DeltaError::DecompressionBomb {
            stream: 0,
            declared: 4096
        })
    ));

    // 2. Forged ol exceeding stream budget (2 * 64K + 4M)
    let budget_frame = build_hostile(bomb_zst.len() as u32, 32 * 1024 * 1024, &bomb_zst);
    assert!(matches!(
        inspect_delta_header(&budget_frame, DeltaLimits::default()),
        Err(DeltaError::StreamBudgetExceeded { .. })
    ));

    // 3. Hostile window_log = 27 (> MAX_ZSTD_WINDOW_LOG = 24)
    let plain = vec![0x42u8; 4096];
    let mut enc = zstd::stream::write::Encoder::new(Vec::new(), 3).unwrap();
    enc.window_log(27).unwrap();
    enc.write_all(&plain).unwrap();
    let hostile_win = enc.finish().unwrap();
    let win_frame = build_hostile(hostile_win.len() as u32, plain.len() as u32, &hostile_win);
    assert!(matches!(
        apply_delta_from_raw_v1(&win_frame, &v1_in, DeltaLimits::default()),
        Err(DeltaError::Zstd(_))
    ));
}

#[test]
fn tampered_target_hash_truncated_and_trailing_rejected() {
    let v1 = make_shifted_olean(0x10_0000_0000, 600, false, 0);
    let v2 = make_shifted_olean(0x10_0000_0000, 600, true, 0);
    let v1_in = [GroupMemberInput {
        file_kind: FileKind::Olean,
        bytes: &v1,
    }];
    let v2_in = [GroupMemberInput {
        file_kind: FileKind::Olean,
        bytes: &v2,
    }];
    let (delta, _) = encode_delta_from_raw(&v1_in, &v2_in, 3, DeltaLimits::default())
        .unwrap()
        .unwrap();

    // 1. Flip a bit in target_group_blake3 (offset 40..72) -> HashMismatch
    let mut bad_group_hash = delta.clone();
    bad_group_hash[40] ^= 0x01;
    assert!(matches!(
        apply_delta_from_raw_v1(&bad_group_hash, &v1_in, DeltaLimits::default()),
        Err(DeltaError::HashMismatch)
    ));

    // 2. Flip a bit in member 0 blake3 (offset 76 + 9..76 + 41) -> HashMismatch
    let mut bad_mem_hash = delta.clone();
    bad_mem_hash[76 + 9] ^= 0x80;
    assert!(matches!(
        apply_delta_from_raw_v1(&bad_mem_hash, &v1_in, DeltaLimits::default()),
        Err(DeltaError::HashMismatch)
    ));

    // 3. Truncated & trailing garbage rejected cleanly
    assert!(matches!(
        inspect_delta_header(&delta[..delta.len() - 1], DeltaLimits::default()),
        Err(DeltaError::Truncated(_))
    ));
    let mut with_tail = delta.clone();
    with_tail.push(0xAA);
    assert!(matches!(
        inspect_delta_header(&with_tail, DeltaLimits::default()),
        Err(DeltaError::TrailingBytes(1))
    ));
}

#[test]
fn zstd_trained_dict_magic_in_base_stream_and_prefilter_handled_safely() {
    let magic_collision = [0x37u8, 0xA4, 0x30, 0xEC, 1, 2, 3, 4];
    assert!(!is_eligible_raw_dict(
        &magic_collision,
        DEFAULT_MAX_STREAM_DICT_BYTES
    ));
    assert!(!is_eligible_raw_dict(&[], DEFAULT_MAX_STREAM_DICT_BYTES));
    assert!(is_eligible_raw_dict(
        b"normal-s11-stream-bytes",
        DEFAULT_MAX_STREAM_DICT_BYTES
    ));

    // Giant opaque ScalarArray target -> pre-filter returns Ok(None) for standalone fallback
    let v1 = make_shifted_olean(0x10_0000_0000, 400, false, 0);
    let opaque_v2 = make_shifted_olean(0x10_0000_0000, 10, false, 64 * 1024);
    assert!(encode_delta_from_raw(
        &[GroupMemberInput {
            file_kind: FileKind::Olean,
            bytes: &v1,
        }],
        &[GroupMemberInput {
            file_kind: FileKind::Olean,
            bytes: &opaque_v2,
        }],
        3,
        DeltaLimits::default(),
    )
    .unwrap()
    .is_none());

    // Constrained edge limit rejects oversized target before allocation
    let mut tight = DeltaLimits::constrained_edge();
    tight.max_segment_bytes = 2048;
    tight.max_group_bytes = 2048;
    assert!(matches!(
        encode_delta_from_raw(
            &[GroupMemberInput {
                file_kind: FileKind::Olean,
                bytes: &v1,
            }],
            &[GroupMemberInput {
                file_kind: FileKind::Olean,
                bytes: &v1,
            }],
            3,
            tight,
        ),
        Err(DeltaError::SegmentTooLarge { .. })
    ));
}
