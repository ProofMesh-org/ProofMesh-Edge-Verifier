#[test]
fn hydrate_verified_appendpack_holds_budget_and_publishes_only_trusted_bytes() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("local.pmap");
    let pack = OleanzAppendPack::create(&path, PackLimits::default()).unwrap();
    let bytes = crate::packfile::testing::valid_olean_region(
        crate::packfile::BASE_WINDOW.start,
        1200,
        None,
    );
    let stats = pack
        .append_module_group_default(
            "M",
            GroupKind::Olean,
            &[GroupMemberInput {
                file_kind: FileKind::Olean,
                bytes: &bytes,
            }],
        )
        .unwrap();
    pack.seal_index().unwrap();
    let digest = pack.index_digest().unwrap();
    drop(pack);
    let pack = OleanzAppendPack::open_verified(&path, PackLimits::default(), digest).unwrap();
    let store = LocalStore::open(dir.path().join("cas"), stats.raw_bytes).unwrap();
    let gate = InflightRawGate::new(stats.raw_bytes - 1);
    let hydrate = |key, cancel| {
        pack.hydrate_into_local_store(
            "M",
            GroupKind::Olean,
            key,
            &store,
            &gate,
            &AtomicBool::new(cancel),
        )
    };
    assert!(matches!(
        hydrate(stats.key, true),
        Err(AppendPackError::Admission(GateError::Cancelled))
    ));
    assert!(matches!(
        hydrate(blake3::hash(b"wrong"), false),
        Err(AppendPackError::HashMismatch)
    ));
    assert_eq!(gate.active_workers(), 0);
    assert_eq!(store.usage().used, 0);
    let pins = hydrate(stats.key, false).unwrap();
    assert_eq!(gate.inflight_bytes(), 0);
    assert_eq!(store.shrink_to(0), stats.raw_bytes);
    let path = pins[0].path();
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    drop(pins);
    crate::local_store::remove(&path).unwrap();
    std::fs::write(&path, vec![0; bytes.len()]).unwrap();
    crate::local_store::set_read_only(&path).unwrap();
    let repaired = hydrate(stats.key, false).unwrap();
    assert_eq!(std::fs::read(repaired[0].path()).unwrap(), bytes);
    drop(repaired);
    assert_eq!(store.shrink_to(0), 0);
}

#[test]
fn oleanz_s4_and_s11_multi_module_roundtrip_and_sealed_open() {
    let dir = tempdir().unwrap();
    let pack_path = dir.path().join("mathlib_subset.pmap");
    let pack = OleanzAppendPack::create(&pack_path, PackLimits::default()).unwrap();

    type ExpectedFrames = HashMap<(String, GroupKind), (u64, Vec<Vec<u8>>)>;
    let mut expected_frames = ExpectedFrames::new();
    for i in 0..6u64 {
        let name = format!("Mathlib.Bridge.Mod{i}");
        let base = 0x10_0000_0000u64 + i * 0x0100_0000;
        let olean = make_synthetic_olean(base, 1200 + (i as usize) * 80, 0);
        let server = make_synthetic_olean(base + 0x20_0000, 400, 0);
        let priv_ = make_synthetic_olean(base + 0x40_0000, 600, 0);
        let ir_sig = make_synthetic_olean(base + 0x60_0000, 200, 0);
        let ir = make_synthetic_olean(base + 0x80_0000, 500, 0);

        let mode = if i % 2 == 0 {
            TransformMode::S4
        } else {
            TransformMode::S11
        };
        let st_o = pack
            .append_module_group(
                &name,
                GroupKind::Olean,
                &[
                    GroupMemberInput {
                        file_kind: FileKind::Olean,
                        bytes: &olean,
                    },
                    GroupMemberInput {
                        file_kind: FileKind::OleanServer,
                        bytes: &server,
                    },
                    GroupMemberInput {
                        file_kind: FileKind::OleanPrivate,
                        bytes: &priv_,
                    },
                ],
                mode,
                DEFAULT_OLEANZ_ZSTD_LEVEL,
            )
            .unwrap();
        assert_eq!(
            st_o.codec,
            if mode == TransformMode::S4 {
                FrameCodec::OleanzS4
            } else {
                FrameCodec::OleanzS11
            }
        );
        assert!(st_o.frame_bytes * 2 < st_o.raw_bytes);
        expected_frames.insert(
            (name.clone(), GroupKind::Olean),
            (st_o.frame_bytes, vec![olean, server, priv_]),
        );

        let st_ir = pack
            .append_module_group_default(
                &name,
                GroupKind::Ir,
                &[
                    GroupMemberInput {
                        file_kind: FileKind::IrSig,
                        bytes: &ir_sig,
                    },
                    GroupMemberInput {
                        file_kind: FileKind::Ir,
                        bytes: &ir,
                    },
                ],
            )
            .unwrap();
        assert_eq!(st_ir.codec, FrameCodec::OleanzS4);
        expected_frames.insert((name, GroupKind::Ir), (st_ir.frame_bytes, vec![ir_sig, ir]));
    }

    let idx_len = pack.seal_index().unwrap();
    assert!(idx_len > 16);
    assert!(matches!(
        pack.seal_index(),
        Err(AppendPackError::PackSealed)
    ));
    // Sealing leaves the writer lock held. Windows blocks reads from a new handle.
    drop(pack);

    // Reopen read-only -> must hit sealed footer index.
    let ro = OleanzAppendPack::open_readonly(&pack_path, PackLimits::default()).unwrap();
    let sum = ro.summary();
    assert!(sum.sealed);
    assert_eq!(sum.module_count, 6);
    assert_eq!(sum.group_count, 12);

    // Random single-module O(1) read -> 1.000x exact frame read amp & bit-exact content.
    for i in [4u64, 1, 5, 0, 3, 2] {
        let name = format!("Mathlib.Bridge.Mod{i}");
        let groups = ro.read_module(&name).unwrap();
        assert_eq!(groups.len(), 2);
        for g in groups {
            let (exp_frame_bytes, exp_segs) = &expected_frames[&(name.clone(), g.group_kind)];
            assert_eq!(
                g.disk_bytes_read, *exp_frame_bytes,
                "1.000x read amp violated: read {} vs frame {}",
                g.disk_bytes_read, exp_frame_bytes
            );
            assert_eq!(g.members.len(), exp_segs.len());
            for (m, exp) in g.members.iter().zip(exp_segs.iter()) {
                assert_eq!(&m.bytes, exp);
                assert_eq!(m.hash, blake3::hash(exp));
            }
        }
    }
}

#[test]
fn legacy_pmpl_v0_backward_compatibility_and_mixed_pack() {
    let dir = tempdir().unwrap();
    let pack_path = dir.path().join("mixed_legacy_and_oleanz.pmap");

    // 1. Hand-craft a raw PMPL (flags=0x00) frame directly on disk matching
    // `pmev-store/src/payload.rs` byte-for-byte.
    let legacy_payload_raw = b"theorem goldbach_demo : 2 + 2 = 4 := rfl\n".repeat(64);
    let legacy_hash = blake3::hash(&legacy_payload_raw);
    let legacy_comp = zstd::bulk::compress(&legacy_payload_raw, 3).unwrap();
    let mut raw_hdr = [0u8; FRAME_HEADER_LEN];
    raw_hdr[0..4].copy_from_slice(b"PMPL");
    raw_hdr[4..36].copy_from_slice(legacy_hash.as_bytes());
    raw_hdr[36] = 0; // legacy flags = 0
    raw_hdr[40..44].copy_from_slice(&(legacy_comp.len() as u32).to_le_bytes());
    let crc = crc32_ieee(&[&raw_hdr[4..44], &legacy_comp]);
    raw_hdr[44..48].copy_from_slice(&crc.to_le_bytes());
    {
        let mut f = File::create(&pack_path).unwrap();
        f.write_all(&raw_hdr).unwrap();
        f.write_all(&legacy_comp).unwrap();
        f.sync_all().unwrap();
    }

    // 2. Open with OleanzAppendPack -> must recover legacy frame & allow appending OleanZ!
    let pack = OleanzAppendPack::recover_local(&pack_path, PackLimits::default()).unwrap();
    assert_eq!(pack.summary().legacy_blob_count, 1);
    assert_eq!(
        pack.read_legacy_blob(legacy_hash.as_bytes()).unwrap(),
        legacy_payload_raw
    );

    let olean = make_synthetic_olean(0x10_0000_0000, 900, 0);
    pack.append_module_group_default(
        "Mixed.Mod",
        GroupKind::Olean,
        &[GroupMemberInput {
            file_kind: FileKind::Olean,
            bytes: &olean,
        }],
    )
    .unwrap();
    let second_legacy = b"legacy-second-blob-bytes".repeat(16);
    let second_hash = blake3::hash(&second_legacy);
    pack.append_legacy_zstd_frame(*second_hash.as_bytes(), &second_legacy, 3)
        .unwrap();
    pack.seal_index().unwrap();
    drop(pack);

    // 3. Reopen read-only via sealed index -> both legacy blobs AND OleanZ group work!
    let ro = OleanzAppendPack::open_readonly(&pack_path, PackLimits::default()).unwrap();
    assert_eq!(ro.summary().legacy_blob_count, 2);
    assert_eq!(ro.summary().module_count, 1);
    assert_eq!(
        ro.read_legacy_blob(legacy_hash.as_bytes()).unwrap(),
        legacy_payload_raw
    );
    assert_eq!(
        ro.read_legacy_blob(second_hash.as_bytes()).unwrap(),
        second_legacy
    );
    let decoded = ro.read_module_group("Mixed.Mod", GroupKind::Olean).unwrap();
    assert_eq!(decoded.members[0].bytes, olean);
}

#[test]
fn prefilter_opaque_and_sub1k_fallback_still_roundtrips_cleanly() {
    let dir = tempdir().unwrap();
    let pack_path = dir.path().join("prefilter_fallback.pmap");
    let pack = OleanzAppendPack::create(&pack_path, PackLimits::default()).unwrap();

    let tiny = make_synthetic_olean(0x10_0000_0000, 8, 0);
    assert!(tiny.len() < 1024);
    let st_tiny = pack
        .append_module_group_default(
            "Tiny.Mod",
            GroupKind::Olean,
            &[GroupMemberInput {
                file_kind: FileKind::Olean,
                bytes: &tiny,
            }],
        )
        .unwrap();
    assert_eq!(st_tiny.codec, FrameCodec::RawFallbackGroup);

    let opaque = make_synthetic_olean(0x10_0000_0000, 10, 64 * 1024);
    let st_opaque = pack
        .append_module_group_default(
            "Opaque.BigSarr",
            GroupKind::Olean,
            &[GroupMemberInput {
                file_kind: FileKind::Olean,
                bytes: &opaque,
            }],
        )
        .unwrap();
    assert_eq!(st_opaque.codec, FrameCodec::RawFallbackGroup);

    assert_eq!(
        pack.read_module_group("Tiny.Mod", GroupKind::Olean)
            .unwrap()
            .members[0]
            .bytes,
        tiny
    );
    assert_eq!(
        pack.read_module_group("Opaque.BigSarr", GroupKind::Olean)
            .unwrap()
            .members[0]
            .bytes,
        opaque
    );
}
