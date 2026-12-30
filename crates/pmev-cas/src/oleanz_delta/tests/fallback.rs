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
