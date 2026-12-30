#[test]
fn relocates_every_kind_and_round_trips() {
    let original = rich(BASE);
    for target in [REGION_ALIGN, POOL_START, 0x7000_0000_0000] {
        let (moved, info) = relocate_group(&[&original], target).unwrap();
        assert_eq!((info.base, info.span), (target, REGION_ALIGN));
        assert_eq!(info.objects, 10);
        // Root, two fields, five array items, four wrappers, one limb pointer.
        assert_eq!(info.pointers, 13);
        // Relocation must equal compaction at the new base, except for the decoy scalar.
        let mut expected = rich(target);
        let decoy = expected.len() - 8;
        expected[decoy..].copy_from_slice(&original[decoy..]);
        assert_eq!(moved[0], expected);
        let (back, _) = relocate_group(&[&moved[0]], BASE).unwrap();
        assert_eq!(back[0], original);
    }
}

#[test]
fn later_parts_point_into_earlier_parts_and_move_together() {
    let mut first = Builder::new(BASE);
    let shared = first.string("shared");
    let first = first.root(shared);
    let mut second = Builder::new(BASE + REGION_ALIGN);
    let pair = second.ctor(&[shared, 1], &[]);
    let second = second.root(pair);
    // A root deduplicated into an earlier part, with no objects of its own.
    let third = Builder::new(BASE + 2 * REGION_ALIGN).root(pair);
    let group: [&[u8]; 3] = [&first, &second, &third];
    let (moved, info) = relocate_group(&group, POOL_START).unwrap();
    assert_eq!(info.span, 3 * REGION_ALIGN);
    assert_eq!(u64_at(&moved[2], 80), Some(POOL_START + 2 * REGION_ALIGN));
    assert_eq!(
        u64_at(&moved[1], 104),
        Some(shared - BASE + POOL_START),
        "cross-part pointer"
    );
    let moved: Vec<&[u8]> = moved.iter().map(Vec::as_slice).collect();
    let (back, _) = relocate_group(&moved, BASE).unwrap();
    assert_eq!(back, group);

    // On its own, or in another order, a later part is invalid.
    assert!(matches!(
        verify_group(&[&second]),
        Err(OleanError::BadPointer { .. })
    ));
    assert!(matches!(
        verify_group(&[&first, &third]),
        Err(OleanError::BadBase { part: 1, .. })
    ));
}

#[test]
fn rejects_bad_headers() {
    let good = rich(BASE);
    let edit = |at: usize, byte: u8| {
        let mut bytes = good.clone();
        bytes[at] = byte;
        verify_group(&[&bytes]).unwrap_err()
    };
    assert_eq!(edit(0, b'x'), OleanError::BadMarker { part: 0 });
    assert_eq!(
        edit(5, 3),
        OleanError::UnsupportedVersion {
            part: 0,
            version: 3
        }
    );
    assert_eq!(
        edit(6, 3),
        OleanError::UnsupportedFlags { part: 0, flags: 3 }
    );
    assert!(matches!(edit(80, 8), OleanError::BadBase { .. }));
    assert!(matches!(edit(87, 0xff), OleanError::BadBase { .. }));
    assert_eq!(verify_group(&[]), Err(OleanError::PartCount(0)));
    assert!(matches!(
        relocate_group(&[&good], POOL_START + 4096),
        Err(OleanError::BadBase { .. })
    ));
    assert!(matches!(
        relocate_group(&[&good], ADDRESS_LIMIT),
        Err(OleanError::BadBase { .. })
    ));
    let mut other = Builder::new(BASE + REGION_ALIGN).root(1);
    other[40] = b'b';
    assert_eq!(
        verify_group(&[&good, &other]),
        Err(OleanError::MixedToolchain { part: 1 })
    );
}

#[test]
fn rejects_bad_pointers() {
    let reject = |value: u64| {
        let mut b = Builder::new(BASE);
        let text = b.string("x");
        assert_eq!(text, BASE + 96);
        let root = b.ctor(&[value], &[]);
        assert!(
            matches!(
                verify_group(&[&b.root(root)]),
                Err(OleanError::BadPointer { .. })
            ),
            "{value:#x}"
        );
    };
    reject(0);
    reject(BASE); // header
    reject(BASE + 88); // root slot
    reject(BASE + 104); // inside the string
    reject(BASE + 98); // misaligned
    reject(BASE + 136); // the constructor itself: a cycle
    reject(BASE + 152); // end of file
    reject(BASE - REGION_ALIGN);
    reject(u64::MAX - 1);

    // Forward reference to a real object.
    let mut b = Builder::new(BASE);
    let root = b.ctor(&[BASE + 112], &[]);
    b.string("later");
    assert!(matches!(
        verify_group(&[&b.root(root)]),
        Err(OleanError::BadPointer { .. })
    ));
}

#[test]
fn rejects_bad_objects() {
    let reject = |size: u16, other: u8, tag: u8, words: &[u64], tail: &[u8]| {
        let mut b = Builder::new(BASE);
        let object = b.raw(size, other, tag, words, tail);
        let result = verify_group(&[&b.root(object)]);
        assert!(
            matches!(result, Err(OleanError::BadObject { .. })),
            "tag {tag}: {result:?}"
        );
    };
    for tag in [TAG_CLOSURE, 247, 254, 255] {
        reject(24, 0, tag, &[1, 1], &[]);
    }
    reject(0, 0, 0, &[], &[]); // zero size must not loop
    reject(12, 0, 0, &[1], &[]);
    reject(8, 1, 0, &[1], &[]); // fields exceed the object
    reject(24, 1, 0, &[1], &[]); // exceeds the file
    reject(1, 0, TAG_ARRAY, &[2, 2, 1], &[]);
    reject(1, 0, TAG_ARRAY, &[1, 2, 1], &[]);
    reject(1, 0, TAG_ARRAY, &[1 << 61, 1 << 61], &[]); // count * 8 overflows
    reject(1, 0, TAG_ARRAY, &[u64::MAX, u64::MAX], &[]);
    reject(0, 0, TAG_ARRAY, &[0, 0], &[]);
    reject(1, 0, TAG_ARRAY, &[0], &[]); // truncated size fields
    reject(1, 3, TAG_SCALAR_ARRAY, &[0, 0], &[]);
    reject(1, 0, TAG_SCALAR_ARRAY, &[0, 0], &[]);
    reject(1, 1, TAG_SCALAR_ARRAY, &[1, 1], &[7, 7]); // dirty padding
    reject(1, 0, TAG_STRING, &[0, 0, 0], &[]);
    reject(1, 0, TAG_STRING, &[2, 2, 1], b"ab");
    reject(1, 0, TAG_STRING, &[2, 2, 2], b"a\0"); // wrong character count
    reject(1, 0, TAG_STRING, &[2, 2, 1], b"\xff\0");
    reject(24, 0, TAG_THUNK, &[1, 8], &[]);
    reject(24, 0, TAG_TASK, &[1, 8], &[]);
    reject(24, 0, TAG_REF, &[1, 1], &[]);
    reject(32, 0, TAG_MPZ, &[1, 0, 5], &[]); // alloc != size
    reject(24, 0, TAG_MPZ, &[1 | 1 << 32, 0], &[]); // limbs exceed the file
    reject(24, 0, TAG_MPZ, &[1 << 31 | 1 << 63, 0], &[]);

    let mut b = Builder::new(BASE);
    let object = b.ctor(&[], &[]);
    let mut bytes = b.root(object);
    bytes[96] = 1; // reference count
    assert!(matches!(
        verify_group(&[&bytes]),
        Err(OleanError::BadObject { .. })
    ));
}

#[test]
fn bignum_limb_pointer_must_target_its_own_limbs() {
    for (flags, words, pointer) in [
        (1, vec![1 | 1 << 32, BASE + 120, 9], 112),
        (0, vec![1, 1, BASE + 128, 9], 120),
    ] {
        let mut b = Builder::new(BASE);
        let size = 8 + 8 * words.len() as u16;
        let object = b.raw(size, 0, TAG_MPZ, &words, &[]);
        let mut bytes = b.root(object);
        bytes[6] = flags;
        if flags == 0 {
            // One 32-bit digit: the object is 36 bytes long.
            bytes[100] = 36;
        }
        let (moved, _) = relocate_group(&[&bytes], POOL_START).unwrap();
        let value = u64_at(&bytes, pointer).unwrap();
        assert_eq!(u64_at(&moved[0], pointer), Some(value - BASE + POOL_START));
        set(&mut bytes, pointer, value - 8);
        assert!(matches!(
            verify_group(&[&bytes]),
            Err(OleanError::BadPointer { .. })
        ));
    }
}

/// Truncation and corruption at every position: no panic, and whatever is still accepted
/// round-trips exactly.
#[test]
fn corrupted_input_never_panics() {
    let good = rich(BASE);
    for len in 0..good.len() {
        let _ = relocate_group(&[&good[..len]], POOL_START);
    }
    for at in 0..good.len() {
        for byte in [
            0,
            1,
            0x7f,
            0x80,
            0xff,
            good[at] ^ 8,
            good[at].wrapping_add(1),
        ] {
            let mut bytes = good.clone();
            bytes[at] = byte;
            if let Ok((moved, info)) = relocate_group(&[&bytes], POOL_START) {
                let base = parse_header(&bytes, 0).unwrap().base_addr;
                assert_eq!(info.base, POOL_START);
                assert_eq!(relocate_group(&[&moved[0]], base).unwrap().0[0], bytes);
            }
        }
    }
}
