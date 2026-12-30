#[test]
fn damaged_or_missing_payloads_are_detected_and_repaired() {
    let f = Fixture::new();
    f.enqueue("r");
    let dir = f.dir.path().join("blobs/payloads");
    let file = fs::read_dir(&dir).unwrap().next().unwrap().unwrap().path();
    let original = fs::read(&file).unwrap();
    let bomb = zstd::bulk::compress(&vec![0; 64 * 1024 * 1024], 3).unwrap();
    for bad in [
        b"junk".to_vec(),
        original[..original.len() / 2].to_vec(),
        Vec::new(),
        bomb,
    ] {
        fs::write(&file, bad).unwrap();
        assert!(matches!(
            f.store.load_payload(LANE, "r"),
            Err(StoreError::Corrupt(_))
        ));
    }
    // Another job with the same content writes the file again.
    let mut twin = job("r", FORMAL);
    twin.lane_id = "l2".into();
    f.store.enqueue(twin, T0).unwrap();
    f.store.load_payload(LANE, "r").unwrap();
    fs::remove_file(&file).unwrap();
    assert!(matches!(
        f.store.load_payload(LANE, "r"),
        Err(StoreError::Corrupt(_))
    ));
}

/// Only what SQLite itself calls corrupt stops the store, and then all of it.
#[test]
fn a_damaged_database_stops_everything() {
    let f = Fixture::new();
    f.enqueue("r");
    let sql = f.sql();
    sql.execute("UPDATE workers SET trust_state = 'active'", [])
        .unwrap();
    let root: u64 = sql
        .query_row(
            "SELECT rootpage FROM sqlite_schema WHERE name = 'workers'",
            [],
            |r| r.get::<_, i64>(0),
        )
        .unwrap()
        .unsigned_abs();
    drop(sql);
    let Fixture { store, dir } = f;
    drop(store);
    let mut file = fs::OpenOptions::new()
        .write(true)
        .open(dir.path().join("pmev.sqlite3"))
        .unwrap();
    file.seek(SeekFrom::Start((root - 1) * 4_096)).unwrap();
    file.write_all(&[0xff; 4_096]).unwrap();
    drop(file);

    let store = Store::open(dir.path(), StoreOptions::default()).unwrap();
    store.job_status(LANE, "r").unwrap();
    assert!(!store.is_damaged());
    let damaged = |result| matches!(result, Err(StoreError::DatabaseCorrupt(_)));
    assert!(damaged(store.worker("a").map(drop)));
    assert!(store.is_damaged());
    assert!(damaged(store.job_status(LANE, "r").map(drop)));
    assert!(damaged(store.enqueue(job("new", FORMAL), T0).map(drop)));
}

/// The caller gives up a job for good on `Corrupt` only.
#[test]
fn an_unreadable_disk_is_not_mistaken_for_lost_content() {
    let f = Fixture::new();
    f.enqueue("r");
    let lease = f.claim("a", T0);
    let blobs = f.dir.path().join("blobs");
    fs::rename(blobs.join("payloads"), blobs.join("away")).unwrap();
    assert!(matches!(
        f.store.leased_payload(&lease.lease_ref(), "a", T0),
        Err(StoreError::Io(_))
    ));
    fs::rename(blobs.join("away"), blobs.join("payloads")).unwrap();
    f.store
        .decline(&lease.lease_ref(), "a", Some(0), T0)
        .unwrap();
    let lease = f.claim("a", T0);
    assert_eq!(lease.attempt, 1);
    f.store.leased_payload(&lease.lease_ref(), "a", T0).unwrap();
}
