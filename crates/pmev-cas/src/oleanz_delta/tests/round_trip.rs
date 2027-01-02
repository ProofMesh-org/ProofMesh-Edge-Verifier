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
    drop(v1_pack); // Release the writer lock before reopening on Windows.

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
