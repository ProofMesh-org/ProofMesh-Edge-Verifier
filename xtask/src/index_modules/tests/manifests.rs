#[test]
fn v1_snapshot_zero_requires_base_signatures() {
    let dir = TempDir::new().unwrap();
    let base = signing_key(1);
    let extension = signing_key(2);
    let trust = read_trust_root(&write_trust_root(dir.path(), &[&base], &[&extension])).unwrap();
    for epoch in [0, 1] {
        let sign = |name: &str, key: &SigningKey| {
            build_signed_ltoc(
                "base",
                TC,
                epoch,
                [0xAA; 32],
                &[TestModSpec {
                    name,
                    layout: ModuleLayout::Plain,
                    files: vec![TestFileSpec {
                        kind: FileKind::Olean,
                        raw_len: PAGE,
                        hash: [0xBB; 32],
                        base_addr: BASE_WINDOW.start,
                    }],
                }],
                &[key],
            )
        };
        assert_eq!(
            trust
                .open_manifest(&sign("Init.Test", &base))
                .unwrap()
                .epoch,
            epoch
        );
        assert_eq!(
            trust
                .open_manifest(&sign("Community.Test", &extension))
                .is_ok(),
            epoch != 0
        );
    }
}

#[test]
fn dual_stack_golden_manifests_match_cas_and_publisher() {
    let dir = TempDir::new().unwrap();
    let trust = read_trust_root(&write_trust_root(dir.path(), &[&signing_key(1)], &[])).unwrap();
    // Fixed Ed25519 vectors generated independently of both Rust readers.
    let v1 = concat!(
        "504d4c544f4300010100800000008a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f",
        "6f5c2d524ef9dc40933fece6398b7a9d4e131d4c3c50a0967bf740c56c4889aa29cc966857d4f554f645ad3b",
        "7b1edcb914da72cba162f99e027102d87e4b0e871d0301700174010000000000000000100000000000005a5a",
        "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a0001000000010041000100010000",
        "000000000000000400000000000000100000000000007e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e",
        "7e7e7e7e7e7e7e7e7e7e0000000010000000",
    );
    let v2 = concat!(
        "504d4c544f4300020100040100008a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f",
        "6f5c9c22e44bb246a17f09d3ac3e744d821a07b3f4412384522e5b7fafe0f4e0c531175793ebd6f224bbee54",
        "26da7bc6758e0d4407b205e6323a8398df5d7f65d00201700174010000000000000000100000000000005a5a",
        "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a0001000000010041010300040000",
        "000000000000000400000000000000100000000000007e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e",
        "7e7e7e7e7e7e7e7e7e7e00000000100000000105000000000000000000000000000000000010000000000000",
        "7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f000001001000000002050000",
        "0000000000000000000000000000001000000000000080808080808080808080808080808080808080808080",
        "808080808080808080800000020010000000",
    );
    for (expected, encoded) in [(1, v1), (3, v2)] {
        let mut signed = hex::decode(encoded).unwrap();
        let manifest = trust.open_manifest(&signed).unwrap();
        assert_eq!(manifest.modules[0].files.len(), expected);
        assert_eq!(manifest.uses_oleanz(), expected == 3);
        let (_, body, _, version) = open_toc_envelope(&signed).unwrap();
        assert!(ParsedManifest::decode(body, !version).is_err());
        if version {
            let mut epoch_zero = body.to_vec();
            // Both labels in this golden body are one byte plus a length byte.
            epoch_zero[4..12].fill(0);
            assert!(ParsedManifest::decode(&epoch_zero, true).is_err());
            let mut invalid = body.to_vec();
            let offset = invalid.len() - FILE_RECORD + 2;
            invalid[offset] = 1;
            assert!(ParsedManifest::decode(&invalid, true).is_err());
            for total in [
                MAX_GROUP_RAW_LEN - 1,
                MAX_GROUP_RAW_LEN,
                MAX_GROUP_RAW_LEN + 1,
            ] {
                let mut sized = body.to_vec();
                sized[offset + 16..offset + 24].copy_from_slice(&(total - 2 * PAGE).to_le_bytes());
                assert_eq!(
                    ParsedManifest::decode(&sized, true).is_ok(),
                    total <= MAX_GROUP_RAW_LEN
                );
            }
        }
        signed[7] ^= 3;
        assert!(trust.open_manifest(&signed).is_err());
    }
}

#[test]
fn verifies_2_of_3_threshold_and_zstd_codec_entries() {
    let dir = TempDir::new().unwrap();
    let k1 = signing_key(1);
    let k2 = signing_key(2);
    let k3 = signing_key(3);
    let trust_doc = serde_json::json!({
        "version": 1,
        "base_keys": [pub_hex(&k1), pub_hex(&k2), pub_hex(&k3)],
        "base_threshold": 2,
        "extension_keys": [],
        "extension_threshold": 2,
    });
    let trust_path = dir.path().join("trust_2of3.json");
    fs::write(&trust_path, serde_json::to_vec_pretty(&trust_doc).unwrap()).unwrap();

    // Manually construct a Zstd-codec manifest (stored_len < raw_len).
    let pack_id = "zstd-pack-0001";
    let raw_len = 8192u64;
    let stored_len = 2048u64;
    let lcas_len = stored_len.next_multiple_of(PAGE);
    let mut body = Vec::new();
    for label in [pack_id, TC] {
        body.push(label.len() as u8);
        body.extend_from_slice(label.as_bytes());
    }
    body.extend_from_slice(&1u64.to_le_bytes());
    body.extend_from_slice(&lcas_len.to_le_bytes());
    body.extend_from_slice(&[0x5A; 32]);
    body.push(0); // no dictionary
    body.extend_from_slice(&1u32.to_le_bytes());
    let mod_name = "Community.Compressed";
    body.extend_from_slice(&(mod_name.len() as u16).to_le_bytes());
    body.extend_from_slice(mod_name.as_bytes());
    body.push(0); // Plain
    body.push(1); // 1 file
    body.push(0); // Olean
    body.push(1); // Codec::Zstd
    body.extend_from_slice(&0u64.to_le_bytes()); // offset
    body.extend_from_slice(&stored_len.to_le_bytes());
    body.extend_from_slice(&raw_len.to_le_bytes());
    body.extend_from_slice(&[0x7E; 32]);
    body.extend_from_slice(&BASE_WINDOW.start.to_le_bytes());

    let sign = |signers: &[&SigningKey]| -> Vec<u8> {
        let msg = [TOC_DOMAIN, &body].concat();
        let mut out = Vec::new();
        out.extend_from_slice(&TOC_MAGIC);
        out.extend_from_slice(&(signers.len() as u16).to_le_bytes());
        out.extend_from_slice(&(body.len() as u32).to_le_bytes());
        for key in signers {
            out.extend_from_slice(&key.verifying_key().to_bytes());
            out.extend_from_slice(&key.sign(&msg).to_bytes());
        }
        out.extend_from_slice(&body);
        out
    };

    // 1-of-3 signature (or same key repeated twice) must fail!
    let one_sig = dir.path().join("one.ltoc");
    fs::write(&one_sig, sign(&[&k1, &k1])).unwrap();
    assert!(build_module_index(&IndexConfig {
        environment_id: "env1",
        pack_id,
        manifest_path: &one_sig,
        trust_root_path: &trust_path,
        source_dir: None,
        omit_source_text: false,
        profiles_path: None,
        r2_object_url: None,
    })
    .is_err());

    // 2-of-3 distinct signatures succeed!
    let two_sig = dir.path().join("two.ltoc");
    fs::write(&two_sig, sign(&[&k1, &k3])).unwrap();
    let doc = build_module_index(&IndexConfig {
        environment_id: "env1",
        pack_id,
        manifest_path: &two_sig,
        trust_root_path: &trust_path,
        source_dir: None,
        omit_source_text: false,
        profiles_path: None,
        r2_object_url: None,
    })
    .unwrap();
    assert_eq!(doc.modules.len(), 1);
    assert_eq!(doc.modules[0].public_olean_bytes, raw_len);
}
