#[test]
fn module_flag_must_match_part_count() {
    let legacy = module_data(BASE, 0);
    let module = module_data(BASE, 1);
    let server = Builder::new(BASE + REGION_ALIGN).root(1);
    let private = Builder::new(BASE + 2 * REGION_ALIGN).root(1);
    assert_eq!(check_module_parts(&[&legacy]), Ok(false));
    assert_eq!(check_module_parts(&[&module, &server, &private]), Ok(true));
    for parts in [
        vec![&module[..]],
        vec![&module, &server],
        vec![&legacy, &server, &private],
    ] {
        assert!(matches!(
            check_module_parts(&parts),
            Err(OleanError::IncompleteModule { .. })
        ));
    }
    for bytes in [rich(BASE), header(BASE), module_data(BASE, 2)] {
        assert_eq!(
            check_module_parts(&[&bytes]),
            Err(OleanError::NotModuleData)
        );
    }
}

#[test]
fn reads_imports_and_rejects_malformed_ones() {
    let build = |hidden_number: u64, import_tag: u8| {
        let mut b = Builder::new(BASE);
        let mut name = |prefix: u64, text: &str| {
            let text = b.string(text);
            b.raw(32, 2, 1, &[prefix, text, 9], &[])
        };
        let init = name(1, "Init");
        let mathlib = name(1, "Mathlib");
        let sub = name(mathlib, "Ωx");
        let numbered = b.raw(32, 2, 2, &[sub, hidden_number, 9], &[]);
        let items = [init, numbered].map(|n| b.raw(24, 1, import_tag, &[n, 1], &[]));
        let imports = b.array(&items);
        let empty = b.array(&[]);
        let root = b.ctor(&[imports, empty, empty, empty, empty], &[1]);
        b.root(root)
    };
    let good = build(7 << 1 | 1, 0);
    verify_group(&[&good]).unwrap();
    assert_eq!(module_imports(&good).unwrap(), ["Init", "Mathlib.Ωx.7"]);
    assert_eq!(module_imports(&module_data(BASE, 1)).unwrap(), [""; 0]);
    for bad in [build(8, 0), build(3, 1), rich(BASE), header(BASE)] {
        assert_eq!(module_imports(&bad), Err(OleanError::NotModuleData));
    }
    // Unverified input: a name that is its own prefix must not loop, and nothing may panic.
    let at = good
        .windows(8)
        .position(|w| w == [0, 0, 0, 0, 32, 0, 2, 1])
        .unwrap();
    let mut cyclic = good.clone();
    set(&mut cyclic, at + 8, BASE + at as u64);
    assert_eq!(module_imports(&cyclic), Err(OleanError::NotModuleData));
    for at in (HEADER_LEN..good.len()).step_by(8) {
        for value in [0, 1, BASE, BASE + good.len() as u64 - 8, u64::MAX] {
            let mut bytes = good.clone();
            set(&mut bytes, at, value);
            let _ = module_imports(&bytes);
        }
    }
    for len in 0..good.len() {
        let _ = module_imports(&good[..len]);
    }
}
