#[test]
fn corrupt_crc_and_member_blake3_tamper_rejected() {
    let dir = tempdir().unwrap();
    let pack_path = dir.path().join("tamper.pmap");
    let seg = make_synthetic_olean(0x10_0000_0000, 500, 0);
    let st = {
        let pack = OleanzAppendPack::create(&pack_path, PackLimits::default()).unwrap();
        let s = pack
            .append_module_group_default(
                "Tamper.Mod",
                GroupKind::Olean,
                &[GroupMemberInput {
                    file_kind: FileKind::Olean,
                    bytes: &seg,
                }],
            )
            .unwrap();
        pack.seal_index().unwrap();
        s
    };

    // 1. Flip a compressed payload byte -> caught by CRC32 mismatch on positioned read.
    {
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&pack_path)
            .unwrap();
        let flip_pos = st.frame_offset + FRAME_HEADER_LEN as u64 + 12;
        f.seek(SeekFrom::Start(flip_pos)).unwrap();
        let mut b = [0u8; 1];
        f.read_exact(&mut b).unwrap();
        b[0] ^= 0xFF;
        f.seek(SeekFrom::Start(flip_pos)).unwrap();
        f.write_all(&b).unwrap();
        f.sync_all().unwrap();
    }
    let ro = OleanzAppendPack::open_readonly(&pack_path, PackLimits::default()).unwrap();
    assert!(matches!(
        ro.read_module_group("Tamper.Mod", GroupKind::Olean),
        Err(AppendPackError::CrcMismatch { .. })
    ));

    // 2. Forged frame with valid CRC32 + matching hdr key_hash, but tampered member BLAKE3.
    let forged_path = dir.path().join("forged_b3.pmap");
    let fake_raw = b"authentic-bytes-but-wrong-blake3-hash".repeat(4);
    let wrong_hash = blake3::hash(b"different-content");
    let zst_body = zstd::bulk::compress(&fake_raw, 3).unwrap();
    let meta = vec![(FileKind::Olean, fake_raw.len() as u64, wrong_hash)];
    let env = encode_group_envelope("Forged.Mod", GroupKind::Olean, &meta, &zst_body).unwrap();
    let key = compute_group_key_hash("Forged.Mod", GroupKind::Olean, &meta);
    let hdr = build_pmpl_header(&key, FRAME_FLAG_RAW_FALLBACK_GROUP, &env).unwrap();
    {
        let mut f = File::create(&forged_path).unwrap();
        f.write_all(&hdr).unwrap();
        f.write_all(&env).unwrap();
    }
    let ro2 = OleanzAppendPack::recover_local(&forged_path, PackLimits::default()).unwrap();
    assert!(matches!(
        ro2.read_module_group("Forged.Mod", GroupKind::Olean),
        Err(AppendPackError::HashMismatch)
    ));
}

#[test]
fn bomb_and_hostile_window_log_27_rejected_without_oom() {
    let dir = tempdir().unwrap();

    // 1. Legacy PMPL (flags=0x00) 4,600x decompression bomb (32 MiB zeroes > 64 KiB cap).
    let bomb_path = dir.path().join("legacy_bomb.pmap");
    let bomb_zst = zstd::bulk::compress(&vec![0u8; 32 * 1024 * 1024], 3).unwrap();
    let key = [0x11u8; 32];
    let hdr = build_pmpl_header(&key, FRAME_FLAG_LEGACY_ZSTD, &bomb_zst).unwrap();
    {
        let mut f = File::create(&bomb_path).unwrap();
        f.write_all(&hdr).unwrap();
        f.write_all(&bomb_zst).unwrap();
    }
    let mut tight = PackLimits::constrained_edge();
    tight.max_segment_bytes = 64 * 1024;
    tight.max_group_bytes = 64 * 1024;
    let ro_bomb = OleanzAppendPack::recover_local(&bomb_path, tight).unwrap();
    assert!(matches!(
        ro_bomb.read_legacy_blob(&key),
        Err(AppendPackError::DecompressionBomb { limit: 65536 })
    ));

    // 2. Hostile zstd window_log = 27 (> MAX_ZSTD_WINDOW_LOG = 24) in RawFallbackGroup.
    let win_path = dir.path().join("hostile_window.pmap");
    let plain = vec![0x42u8; 4096];
    let mut enc = zstd::stream::write::Encoder::new(Vec::new(), 3).unwrap();
    enc.window_log(27).unwrap();
    enc.write_all(&plain).unwrap();
    let hostile_zst = enc.finish().unwrap();
    let meta = vec![(FileKind::Olean, plain.len() as u64, blake3::hash(&plain))];
    let env =
        encode_group_envelope("Hostile.Win27", GroupKind::Olean, &meta, &hostile_zst).unwrap();
    let gkey = compute_group_key_hash("Hostile.Win27", GroupKind::Olean, &meta);
    let ghdr = build_pmpl_header(&gkey, FRAME_FLAG_RAW_FALLBACK_GROUP, &env).unwrap();
    {
        let mut f = File::create(&win_path).unwrap();
        f.write_all(&ghdr).unwrap();
        f.write_all(&env).unwrap();
    }
    let ro_win = OleanzAppendPack::recover_local(&win_path, PackLimits::default()).unwrap();
    assert!(matches!(
        ro_win.read_module_group("Hostile.Win27", GroupKind::Olean),
        Err(AppendPackError::Zstd(_))
    ));
}

#[test]
fn constrained_edge_limits_enforced() {
    let dir = tempdir().unwrap();
    let pack_path = dir.path().join("edge_limits.pmap");
    let mut limits = PackLimits::constrained_edge();
    limits.max_segment_bytes = 2048;
    limits.max_group_bytes = 2048;

    let pack = OleanzAppendPack::create(&pack_path, limits).unwrap();
    let too_big = make_synthetic_olean(0x10_0000_0000, 200, 0);
    assert!(too_big.len() > 2048);
    assert!(matches!(
        pack.append_module_group_default(
            "Edge.TooBig",
            GroupKind::Olean,
            &[GroupMemberInput {
                file_kind: FileKind::Olean,
                bytes: &too_big,
            }],
        ),
        Err(AppendPackError::SegmentTooLarge { .. })
    ));
}

#[test]
fn forged_footer_raw_bytes_mismatch_blocked_before_decode() {
    let dir = tempdir().unwrap();
    let pack_path = dir.path().join("forged_gate_bypass.pmap");
    let seg = make_synthetic_olean(0x10_0000_0000, 600, 0);
    let st = {
        let pack = OleanzAppendPack::create(&pack_path, PackLimits::default()).unwrap();
        pack.append_module_group_default(
            "Gate.Target",
            GroupKind::Olean,
            &[GroupMemberInput {
                file_kind: FileKind::Olean,
                bytes: &seg,
            }],
        )
        .unwrap()
    };

    // Craft a CRC-valid PMIX footer understating the decoded size.
    let mut fake_idx = PackIndex::default();
    fake_idx.insert_group(
        "Gate.Target".to_owned(),
        GroupLoc {
            group_kind: GroupKind::Olean,
            codec: st.codec,
            frame_offset: st.frame_offset,
            comp_len: (st.frame_bytes - FRAME_HEADER_LEN as u64) as u32,
            raw_bytes: 8,
        },
    );
    let footer = fake_idx.encode_footer().unwrap();
    let idx_off = std::fs::metadata(&pack_path).unwrap().len();
    let mut trailer = [0u8; TRAILER_LEN];
    trailer[0..8].copy_from_slice(&TRAILER_MAGIC);
    trailer[8..16].copy_from_slice(&idx_off.to_le_bytes());
    trailer[16..24].copy_from_slice(&(footer.len() as u64).to_le_bytes());
    {
        let mut f = OpenOptions::new().append(true).open(&pack_path).unwrap();
        f.write_all(&footer).unwrap();
        f.write_all(&trailer).unwrap();
        f.sync_all().unwrap();
    }

    let ro = OleanzAppendPack::open_readonly(&pack_path, PackLimits::default()).unwrap();
    assert!(ro.summary().sealed);
    assert!(matches!(
        ro.read_module_group("Gate.Target", GroupKind::Olean),
        Err(AppendPackError::LengthMismatch { expected: 8, .. })
    ));
}

#[test]
fn forged_footer_module_alias_blocked() {
    let dir = tempdir().unwrap();
    let pack_path = dir.path().join("forged_alias.pmap");
    let seg = make_synthetic_olean(0x10_0000_0000, 400, 0);
    let st = {
        let pack = OleanzAppendPack::create(&pack_path, PackLimits::default()).unwrap();
        pack.append_module_group_default(
            "Real.ModuleB",
            GroupKind::Olean,
            &[GroupMemberInput {
                file_kind: FileKind::Olean,
                bytes: &seg,
            }],
        )
        .unwrap()
    };

    // Craft a valid-CRC sealed footer aliasing `"Victim.ModuleA"` to `"Real.ModuleB"`'s frame.
    let mut fake_idx = PackIndex::default();
    fake_idx.insert_group(
        "Victim.ModuleA".to_owned(),
        GroupLoc {
            group_kind: GroupKind::Olean,
            codec: st.codec,
            frame_offset: st.frame_offset,
            comp_len: (st.frame_bytes - FRAME_HEADER_LEN as u64) as u32,
            raw_bytes: st.raw_bytes,
        },
    );
    let footer = fake_idx.encode_footer().unwrap();
    let idx_off = std::fs::metadata(&pack_path).unwrap().len();
    let mut trailer = [0u8; TRAILER_LEN];
    trailer[0..8].copy_from_slice(&TRAILER_MAGIC);
    trailer[8..16].copy_from_slice(&idx_off.to_le_bytes());
    trailer[16..24].copy_from_slice(&(footer.len() as u64).to_le_bytes());
    {
        let mut f = OpenOptions::new().append(true).open(&pack_path).unwrap();
        f.write_all(&footer).unwrap();
        f.write_all(&trailer).unwrap();
        f.sync_all().unwrap();
    }

    let ro = OleanzAppendPack::open_readonly(&pack_path, PackLimits::default()).unwrap();
    assert!(matches!(
        ro.read_module_group("Victim.ModuleA", GroupKind::Olean),
        Err(AppendPackError::InvalidMetadata(_))
    ));
}

#[test]
fn fallback_and_legacy_window_and_exact_frame_boundaries() {
    let raw = [7; 4096];
    for log in 24..=31 {
        let mut encoder = zstd::stream::write::Encoder::new(Vec::new(), 4).unwrap();
        encoder.window_log(log).unwrap();
        encoder.write_all(&raw).unwrap();
        let frame = encoder.finish().unwrap();
        assert_eq!(frame[5] >> 3, log as u8 - 10);
        for expected in [None, Some(4096)] {
            let decode = |b: &[u8]| decompress_zstd_bounded(b, expected, 4096, 31);
            if log == 24 {
                assert_eq!(decode(&frame).unwrap(), raw);
                assert!(decode(&frame[..frame.len() - 1]).is_err());
                let mut splice = frame.clone();
                splice.extend(zstd::bulk::compress(&[], 4).unwrap());
                assert!(decode(&splice).is_err());
            } else {
                assert!(matches!(decode(&frame), Err(AppendPackError::Zstd(_))));
            }
        }
    }
}
