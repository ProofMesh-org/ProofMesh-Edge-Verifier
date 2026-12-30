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
