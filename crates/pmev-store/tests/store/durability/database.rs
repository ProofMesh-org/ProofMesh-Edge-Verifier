#[test]
fn refuses_shared_foreign_and_newer_databases() {
    let open = |dir: &Path| Store::open(dir, StoreOptions::default()).map(drop);
    let f = Fixture::new();
    assert_eq!(open(f.dir.path()), Err(StoreError::AlreadyOpen));
    let Fixture { store, dir } = f;
    drop(store);
    open(dir.path()).unwrap();
    let sql = rusqlite::Connection::open(dir.path().join("pmev.sqlite3")).unwrap();
    sql.pragma_update(None, "user_version", 99).unwrap();
    drop(sql);
    assert_eq!(
        open(dir.path()),
        Err(StoreError::SchemaTooNew {
            found: 99,
            supported: 8
        })
    );

    let foreign = tempfile::tempdir().unwrap();
    let sql = rusqlite::Connection::open(foreign.path().join("pmev.sqlite3")).unwrap();
    sql.execute_batch("CREATE TABLE t (x)").unwrap();
    drop(sql);
    assert!(matches!(
        open(foreign.path()),
        Err(StoreError::DatabaseCorrupt(_))
    ));
    fs::write(foreign.path().join("pmev.sqlite3"), vec![7; 8_192]).unwrap();
    assert!(matches!(
        open(foreign.path()),
        Err(StoreError::DatabaseCorrupt(_))
    ));
}

/// Reads parse these columns. A row that could not be read would block whole pages.
#[test]
fn unreadable_values_cannot_be_stored() {
    let f = Fixture::new();
    f.enqueue("r");
    let lease = f.run("a", T0);
    f.submit(&lease, kproof(), T0).unwrap();
    let sql = f.sql();
    for (table, column) in [
        ("jobs", "state"),
        ("jobs", "verification_mode"),
        ("jobs", "outcome"),
        ("jobs", "failure_class"),
        ("jobs", "min_memory_tier"),
        ("job_leases", "lease_state"),
        ("job_leases", "reported_outcome"),
        ("job_leases", "reported_failure_class"),
        ("job_leases", "worker_tier"),
        ("workers", "memory_tier"),
        ("workers", "nat_type"),
        ("workers", "trust_state"),
    ] {
        let value = if column.ends_with("tier") {
            "9"
        } else {
            "'other'"
        };
        let err = sql
            .execute(&format!("UPDATE {table} SET {column} = {value}"), [])
            .unwrap_err();
        assert!(
            err.to_string().contains("CHECK constraint"),
            "{column}: {err}"
        );
    }
}

#[test]
fn worker_client_version_persists_and_bypasses_touch_throttle_on_upgrade() {
    let f = Fixture::new();
    let prof = profile("ver-node", pmev_contract::tier::MemoryTier::T2_32G);
    f.store
        .register_worker_with_version(prof.clone(), Some("0.1.0"), T0)
        .unwrap();
    let rec = f.store.worker("ver-node").unwrap().unwrap();
    assert_eq!(rec.client_version.as_deref(), Some("0.1.0"));
    assert_eq!(rec.last_seen_at_ms, T0);

    // Same version within throttle window skips the write.
    f.store
        .touch_worker_with_version("ver-node", Some("0.1.0"), T0 + 5_000, 30_000)
        .unwrap();
    let rec = f.store.worker("ver-node").unwrap().unwrap();
    assert_eq!(rec.last_seen_at_ms, T0);

    // Upgraded version inside throttle window writes immediately.
    f.store
        .touch_worker_with_version("ver-node", Some("0.2.0"), T0 + 6_000, 30_000)
        .unwrap();
    let rec = f.store.worker("ver-node").unwrap().unwrap();
    assert_eq!(rec.client_version.as_deref(), Some("0.2.0"));
    assert_eq!(rec.last_seen_at_ms, T0 + 6_000);

    // Re-registering without a version preserves the stored version across reopen.
    f.store.register_worker(prof, T0 + 7_000).unwrap();
    let f = f.reopen();
    let rec = f.store.worker("ver-node").unwrap().unwrap();
    assert_eq!(rec.client_version.as_deref(), Some("0.2.0"));
}
