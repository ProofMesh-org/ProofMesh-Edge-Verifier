fn groups(spans: &[(&str, u64)]) -> Vec<(String, u64)> {
    spans.iter().map(|(n, s)| (n.to_string(), *s)).collect()
}

fn assert_disjoint(table: &SlotTable) {
    let mut slots: Vec<Slot> = table.iter().map(|(_, slot)| slot).collect();
    slots.sort_by_key(|slot| slot.base);
    for slot in &slots {
        let end = slot.base + slot.size;
        assert!(slot.size.is_power_of_two() && slot.base.is_multiple_of(slot.size));
        assert!(slot.base >= POOL_START && end <= POOL_END);
        assert!(end <= POOL_HOLE_START || slot.base >= POOL_HOLE_END);
    }
    for pair in slots.windows(2) {
        assert!(pair[0].base + pair[0].size <= pair[1].base);
    }
}

#[test]
fn fixed_library_addresses_move_only_conflicting_previous_slots() {
    let groups = groups(&[("Pack1.olean", REGION_ALIGN), ("Pack2.ir", REGION_ALIGN)]);
    let old = SlotTable::plan(&SlotTable::default(), groups.clone()).unwrap();
    let first = old.get("Pack1.olean").unwrap();
    let fixed = tempfile::tempdir().unwrap();
    let root = fixed.path();
    std::fs::write(root.join("Init.olean"), header(BASE)).unwrap();
    // This reproduces the observed conflict with a toolchain .ir, not a sibling pack.
    let nested = root.join("Lean");
    std::fs::create_dir(&nested).unwrap();
    std::fs::write(nested.join("Classify.ir"), header(first.base)).unwrap();
    let libs = LibraryReservations::read(&[root.to_owned()]).unwrap();
    let new = SlotTable::plan_with_libraries(&old, &[], &libs, groups.clone()).unwrap();
    let moved = new.get("Pack1.olean").unwrap();
    assert!(moved.base > first.base || moved.base + moved.size <= first.base);
    assert_eq!(new.get("Pack2.ir"), old.get("Pack2.ir"));
    assert_eq!(new.iter().count(), 2);
    assert_disjoint(&new);
    let repeat = SlotTable::plan_with_libraries(&new, &[], &libs, groups).unwrap();
    assert_eq!(repeat, new);
    // An already published sibling is immutable, so overlapping it is an error.
    assert!(matches!(
        SlotTable::plan_with_libraries(&SlotTable::default(), &[&old], &libs, []),
        Err(SlotError::BadSlot(_))
    ));
    // Moving a previous slot must not hide its conflict with a pinned sibling
    // in the other half of that same slot.
    let sibling = SlotTable::from_text(&format!(
        "{TABLE_MAGIC}\n{:x} {:x} Pinned\n",
        first.base + REGION_ALIGN,
        REGION_ALIGN
    ))
    .unwrap();
    assert_eq!(
        SlotTable::plan_with_libraries(&old, &[&sibling], &libs, [("Pack1.olean".into(), 1)]),
        Err(SlotError::BadSlot("Pack1.olean".into()))
    );
}

#[test]
fn single_library_file_reserves_each_started_64k_region() {
    let dir = tempfile::tempdir().unwrap();
    let roots = [dir.path().to_owned()];
    let file = dir.path().join("A.olean");
    let mut bytes = header(POOL_START);
    // A second file could cover a missing tail when the ranges are merged.
    for (len, span) in [
        (65_528, 65_536),
        (65_536, 65_536),
        (65_544, 131_072),
        (131_080, 196_608),
    ] {
        bytes.resize(len, 0);
        std::fs::write(&file, &bytes).unwrap();
        let libs = LibraryReservations::read(&roots).unwrap();
        let expected = [(POOL_START, POOL_START + span)];
        assert_eq!(libs.ranges, expected, "file length {len}");
    }
}

#[test]
fn library_union_covers_every_part_and_rounded_file_length() {
    let a = tempfile::tempdir().unwrap();
    let b = tempfile::tempdir().unwrap();
    let paths = [a.path().to_owned(), b.path().to_owned()];
    let lo = POOL_START + REGION_ALIGN;
    let mut long = header(lo);
    long.resize(REGION_ALIGN as usize + 8, 0);
    std::fs::write(a.path().join("A.olean"), long).unwrap();
    for (i, suffix) in ["olean", "olean.server", "olean.private", "ir.sig", "ir"]
        .iter()
        .enumerate()
    {
        let base = lo + (i as u64 + 1) * REGION_ALIGN;
        std::fs::write(b.path().join(format!("B.{suffix}")), header(base)).unwrap();
    }
    std::fs::write(b.path().join("ignored.ilean"), b"not an artifact").unwrap();
    let libs = LibraryReservations::read(&paths).unwrap();
    let hi = lo + 6 * REGION_ALIGN;
    assert_eq!(libs.ranges, [(lo, hi)]);
    let reverse =
        LibraryReservations::read(&[paths[1].clone(), paths[0].clone(), paths[1].clone()]).unwrap();
    assert_eq!(libs.ranges, reverse.ranges);
    assert!(libs.overlaps(lo + REGION_ALIGN, hi));
    assert!(!libs.overlaps(POOL_START, lo));
    assert!(!libs.overlaps(hi, POOL_END));
    let empty = SlotTable::default();
    let planned =
        SlotTable::plan_with_libraries(&empty, &[], &libs, (0..100).map(|i| (i.to_string(), 1)))
            .unwrap();
    assert_disjoint(&planned);
    assert!(planned
        .iter()
        .all(|(_, slot)| slot.base >= hi || slot.base + slot.size <= lo));
    assert!(planned.iter().any(|(_, slot)| slot.base == POOL_START));
}

#[test]
fn library_reservations_clip_crossing_regions_at_both_pool_windows() {
    let dir = tempfile::tempdir().unwrap();
    let mut libs = Vec::new();
    for (i, boundary) in [POOL_START, POOL_HOLE_START, POOL_HOLE_END, POOL_END]
        .into_iter()
        .enumerate()
    {
        let mut bytes = header(boundary - REGION_ALIGN);
        bytes.resize(2 * REGION_ALIGN as usize, 0);
        let path = dir.path().join(format!("M{i}.olean"));
        std::fs::write(&path, bytes).unwrap();
        libs.push((boundary - REGION_ALIGN, boundary + REGION_ALIGN));
    }
    let reserved = LibraryReservations::read(&[dir.path().to_owned()]).unwrap();
    let planned = SlotTable::plan_with_libraries(
        &SlotTable::default(),
        &[],
        &reserved,
        (0..1024).map(|i| (i.to_string(), 1)),
    )
    .unwrap();
    assert_disjoint(&planned);
    for (_, slot) in planned.iter() {
        assert!(libs
            .iter()
            .all(|&(lo, hi)| slot.base >= hi || slot.base + slot.size <= lo));
    }
}

#[test]
fn invalid_or_mixed_libraries_fail_closed() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_owned();
    let read = || LibraryReservations::read(std::slice::from_ref(&root));
    assert!(LibraryReservations::read(&[root.join("missing")]).is_err());
    assert!(read().is_err());
    let file = root.join("A.olean");
    std::fs::write(&file, b"not an olean").unwrap();
    assert!(read().is_err());
    std::fs::write(&file, header(BASE)).unwrap();
    let libs = read().unwrap();
    let other = root.join("B.ir.sig");
    std::fs::write(&other, b"bad sidecar").unwrap();
    assert!(read().is_err());
    for offset in [6, 7, 40] {
        let mut bytes = header(POOL_START);
        bytes[offset] ^= 1;
        std::fs::write(&other, &bytes).unwrap();
        assert!(read().is_err());
        assert!(libs
            .check_version(&parse_header(&bytes, 0).unwrap())
            .is_err());
    }
    #[cfg(unix)]
    {
        std::fs::remove_file(other).unwrap();
        std::os::unix::fs::symlink(&file, root.join("B.olean")).unwrap();
        assert!(read().is_err());
    }
}

#[test]
fn plan_is_deterministic_and_stable() {
    let empty = SlotTable::default();
    let mut input = groups(&[("B", 350 << 10), ("A", 350 << 10), ("C", 1), ("D", 5 << 20)]);
    let first = SlotTable::plan(&empty, input.clone()).unwrap();
    input.reverse();
    assert_eq!(SlotTable::plan(&empty, input).unwrap(), first);
    assert_disjoint(&first);
    assert_eq!(first.get("A").unwrap().size, 1 << 20); // blueprint example
    assert_eq!(first.get("C").unwrap().size, REGION_ALIGN);
    assert_eq!(first.get("D").unwrap().size, 16 << 20);
    assert!(first.get("A").unwrap().base < first.get("B").unwrap().base);

    // A grows inside its slot, B outgrows its slot, C is removed, E is new.
    let next = groups(&[
        ("A", 1 << 20),
        ("B", (1 << 20) + 1),
        ("D", 5 << 20),
        ("E", 9),
    ]);
    let second = SlotTable::plan(&first, next).unwrap();
    assert_disjoint(&second);
    assert_eq!(second.get("A"), first.get("A"));
    assert_eq!(second.get("D"), first.get("D"));
    assert_eq!(second.get("B").unwrap().size, 4 << 20);
    assert_eq!(second.get("C"), None);
    assert!(second.get("E").is_some());
}

#[test]
fn plan_with_reserved_avoids_reserved_slots_and_omits_them() {
    let empty = SlotTable::default();
    let base = SlotTable::plan(&empty, groups(&[("Init", 3 << 20), ("Mathlib", 1 << 20)])).unwrap();
    let ext1 = SlotTable::plan_with_reserved(
        &empty,
        &[&base],
        groups(&[("Conjectures.A", 350 << 10), ("Conjectures.B", 1 << 20)]),
    )
    .unwrap();
    assert_eq!(ext1.get("Init"), None);
    assert_eq!(ext1.get("Mathlib"), None);
    assert_eq!(ext1.iter().count(), 2);

    // Combined base + ext1 + ext2 must all be pairwise disjoint.
    let ext2 = SlotTable::plan_with_reserved(
        &empty,
        &[&base, &ext1],
        groups(&[("Conjectures.C", 350 << 10)]),
    )
    .unwrap();
    let mut combined = BTreeMap::new();
    for table in [&base, &ext1, &ext2] {
        for (name, slot) in table.iter() {
            assert!(combined.insert(name.to_owned(), slot).is_none());
        }
    }
    assert_disjoint(&SlotTable(combined));

    // Re-planning ext1 with previous keeps unchanged extension addresses stable.
    let ext1_v2 = SlotTable::plan_with_reserved(
        &ext1,
        &[&base],
        groups(&[
            ("Conjectures.A", 350 << 10),
            ("Conjectures.B", 1 << 20),
            ("Conjectures.D", 1),
        ]),
    )
    .unwrap();
    assert_eq!(ext1_v2.get("Conjectures.A"), ext1.get("Conjectures.A"));
    assert_eq!(ext1_v2.get("Conjectures.B"), ext1.get("Conjectures.B"));
}

#[test]
fn plan_with_reserved_rejects_conflicts() {
    let empty = SlotTable::default();
    let base = SlotTable::plan(&empty, groups(&[("Base", 1 << 20)])).unwrap();
    let same_addr = SlotTable::plan(&empty, groups(&[("Other", 1 << 20)])).unwrap();
    assert_eq!(
        base.get("Base"),
        same_addr.get("Other"),
        "identical fresh plans pick the same slot"
    );
    // Overlapping slots across two reserved tables.
    assert_eq!(
        SlotTable::plan_with_reserved(&empty, &[&base, &same_addr], groups(&[("Ext", 1)])),
        Err(SlotError::BadSlot("Other".into()))
    );
    // Duplicate group name across two reserved tables.
    assert_eq!(
        SlotTable::plan_with_reserved(&empty, &[&base, &base], groups(&[("Ext", 1)])),
        Err(SlotError::DuplicateName("Base".into()))
    );
    // Extension group collides with a reserved group name.
    assert_eq!(
        SlotTable::plan_with_reserved(&empty, &[&base], groups(&[("Base", 1)])),
        Err(SlotError::DuplicateName("Base".into()))
    );
    // Previous slot of an extension group overlaps a newly reserved slot.
    assert_eq!(
        SlotTable::plan_with_reserved(&same_addr, &[&base], groups(&[("Other", 1 << 20)])),
        Err(SlotError::BadSlot("Other".into()))
    );
    // Reserved tables exhaust the pool.
    let full_base = SlotTable::plan(
        &empty,
        (0..316)
            .map(|i| (format!("B{i}"), 1 << 29))
            .collect::<Vec<_>>(),
    )
    .unwrap();
    assert_eq!(
        SlotTable::plan_with_reserved(&empty, &[&full_base], groups(&[("Ext", 1)])),
        Err(SlotError::PoolExhausted("Ext".into()))
    );
}

#[test]
fn plan_reports_limits() {
    let empty = SlotTable::default();
    let plan = |spans: &[(&str, u64)]| SlotTable::plan(&empty, groups(spans));
    for span in [u64::MAX, 1 << 63, POOL_END] {
        assert!(matches!(
            plan(&[("A", span)]),
            Err(SlotError::GroupTooLarge(_))
        ));
    }
    assert_eq!(
        plan(&[("A", 1), ("A", 2)]),
        Err(SlotError::DuplicateName("A".into()))
    );
    assert!(matches!(plan(&[("a\nb", 1)]), Err(SlotError::BadName(_))));
    assert!(matches!(plan(&[("", 1)]), Err(SlotError::BadName(_))));
    // The two windows hold 276 GiB and 40 GiB: 316 slots of 1 GiB and not one more.
    let many: Vec<_> = (0..317).map(|i| (format!("M{i}"), 1 << 29)).collect();
    let full = SlotTable::plan(&empty, many[..316].to_vec()).unwrap();
    assert_disjoint(&full);
    assert!(matches!(
        SlotTable::plan(&empty, many),
        Err(SlotError::PoolExhausted(_))
    ));
}

#[test]
fn table_text_round_trips_and_rejects_tampering() {
    let spans = groups(&[("Mathlib.«a b»", 1), ("Init", 3 << 20)]);
    let table = SlotTable::plan(&SlotTable::default(), spans).unwrap();
    let text = table.to_text();
    assert_eq!(SlotTable::from_text(&text).unwrap(), table);
    let bad = |body: &str| SlotTable::from_text(&format!("{TABLE_MAGIC}\n{body}"));
    assert!(bad("1000000000 10000 A\n").is_ok());
    for body in [
        "1000000000 10000 A\n1000000000 10000 B\n", // overlap
        "1000000000 20000 A\n1000010000 10000 B\n", // nested
        "1000010000 20000 A\n",                     // misaligned
        "1000000000 8000 A\n",                      // below the minimum
        "5500000000 10000 A\n",                     // reserved hole
        "7000000000 10000 A\n",                     // past the pool
        "0 8000000000000000 A\n",
        "1000000000 0 A\n",
        "1000000000 10000\n",
        "+1000000000 10000 A\n",
        "1000010000 10000 B\n1000000000 10000 A\n", // not sorted
        "1000000000 10000 A\n1000010000 10000 A\n",
        "1000000000 10000 A", // no final newline
    ] {
        assert!(bad(body).is_err(), "{body:?}");
    }
    assert!(SlotTable::from_text("").is_err());
}

/// The preload hook must reserve exactly the windows this allocator uses.
#[test]
fn preload_hook_uses_the_same_pool() {
    let hook = include_str!("../../../../../preload/aegis_mmap_lock.c");
    for (name, value) in [
        ("POOL_START", POOL_START),
        ("POOL_END", POOL_END),
        ("HOLE_START", POOL_HOLE_START),
        ("HOLE_END", POOL_HOLE_END),
        ("UNIT", REGION_ALIGN),
    ] {
        let line = format!("#define {name} 0x{value:x}ULL");
        assert!(hook.lines().any(|l| l == line), "{line}");
    }
}
