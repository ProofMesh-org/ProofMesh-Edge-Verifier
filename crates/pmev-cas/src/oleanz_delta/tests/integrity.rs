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
