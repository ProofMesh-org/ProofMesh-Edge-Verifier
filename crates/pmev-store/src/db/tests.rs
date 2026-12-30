use super::migrations::{pragma_i64, APPLICATION_ID, MIGRATIONS};
use super::{migrate, Durability, Store, StoreError, StoreOptions, DB_FILE};
use rusqlite::Connection;
use std::{
    path::Path,
    sync::{Arc, Condvar, Mutex},
    time::Duration,
};

#[test]
fn only_a_known_008_database_can_return_to_version_seven() {
    let dir = tempfile::tempdir().unwrap();
    let open = || Store::open(dir.path(), StoreOptions::default()).map(drop);
    let db = Connection::open(dir.path().join(DB_FILE)).unwrap();
    for sql in MIGRATIONS {
        db.execute_batch(sql).unwrap();
    }
    db.pragma_update(None, "application_id", APPLICATION_ID)
        .unwrap();
    db.pragma_update(None, "user_version", 8).unwrap();
    assert!(matches!(open(), Err(StoreError::DatabaseCorrupt(_))));
    assert_eq!(pragma_i64(&db, "user_version").unwrap(), 8);

    db.execute_batch(include_str!("../008_resource_backoff.sql"))
        .unwrap();
    db.pragma_update(None, "user_version", 9).unwrap();
    assert_eq!(
        open(),
        Err(StoreError::SchemaTooNew {
            found: 9,
            supported: 8
        })
    );
    assert_eq!(pragma_i64(&db, "user_version").unwrap(), 9);

    db.pragma_update(None, "user_version", 8).unwrap();
    // A name collision must leave the entire 008 layout usable on retry.
    db.execute_batch("CREATE TABLE idx_jobs_claim_resource_history (x)")
        .unwrap();
    assert!(open().is_err());
    assert_eq!(pragma_i64(&db, "user_version").unwrap(), 8);
    db.execute_batch("DROP TABLE idx_jobs_claim_resource_history")
        .unwrap();
    open().unwrap();
    assert_eq!(pragma_i64(&db, "user_version").unwrap(), 7);
    open().unwrap();
    assert_eq!(pragma_i64(&db, "user_version").unwrap(), 7);
}

fn schema_eight(dir: &Path, mixed: bool) -> Connection {
    let mut db = Connection::open(dir.join(DB_FILE)).unwrap();
    db.pragma_update(None, "journal_mode", "WAL").unwrap();
    if mixed {
        migrate(&mut db).unwrap();
    } else {
        for sql in MIGRATIONS {
            db.execute_batch(sql).unwrap();
        }
        db.pragma_update(None, "application_id", APPLICATION_ID)
            .unwrap();
    }
    db.execute_batch(include_str!("../008_resource_backoff.sql"))
        .unwrap();
    db.execute_batch(
        "PRAGMA user_version = 8;
             INSERT INTO jobs (lane_id, request_id, project_id, bench_id, manifest_version,
                 work_id, work_version, delivery_id, capability, environment_id, content_sha256,
                 request_envelope, payload_format, payload_sha256, payload_path, required_closure_id,
                 minhash_a1, minhash_a2, minhash_a3, preferred_tier, created_at_ms, updated_at_ms)
             VALUES ('l1', 'r', 'p', 'b', '1', 'w', 1, 'd', 'lean4:l1', 'env', 'hash',
                 '{}', 1, 'hash', 'path', 'closure', 1, 2, 3, 1, 1, 1);
             INSERT INTO job_leases (lease_id, job_id, worker_id, member_id, ip_prefix_16,
                 worker_tier, memory_cap_mb, epoch, attempt_no, acquired_at_ms, expires_at_ms,
                 resource_profile)
             VALUES ('lease-0000000000000001', 1, 'w', 'm', 'net', 1, 4096, 1, 1, 1, 2, x'00ff');",
    ).unwrap();
    db
}

fn assert_rejected_unchanged(dir: &Path, reason: &str) -> Connection {
    let path = dir.join(DB_FILE);
    let before = std::fs::read(&path).unwrap();
    assert_eq!(
        Store::open(dir, StoreOptions::default()).map(drop),
        Err(StoreError::DatabaseCorrupt(reason.into()))
    );
    assert!(
        std::fs::read(&path).unwrap() == before,
        "database bytes changed"
    );
    let db = Connection::open(path).unwrap();
    assert_eq!(pragma_i64(&db, "user_version").unwrap(), 8);
    db
}

#[test]
fn schema_eight_unique_history_index_is_never_dropped() {
    let dir = tempfile::tempdir().unwrap();
    let db = schema_eight(dir.path(), false);
    db.execute_batch(
        "DROP INDEX idx_jobs_resource_history;
             CREATE UNIQUE INDEX idx_jobs_resource_history ON jobs(lane_id) WHERE state = 'queued'",
    )
    .unwrap();
    drop(db);
    let db = assert_rejected_unchanged(dir.path(), "unrecognized schema 8");
    let unique: bool = db.query_row(
        "SELECT [unique] FROM pragma_index_list('jobs') WHERE name = 'idx_jobs_resource_history'",
        [], |r| r.get(0),
    ).unwrap();
    assert!(unique);
}

#[test]
fn schema_eight_rejects_changed_predicates_and_extra_objects() {
    for (mixed, change) in [
        (
            false,
            "DROP INDEX idx_jobs_resource_history;
                 CREATE INDEX idx_jobs_resource_history ON jobs
                 (SUBSTR(content_sha256, 1, 16), updated_at_ms DESC, job_id DESC)
                 WHERE state = 'completed'",
        ),
        (
            true,
            "DROP INDEX idx_jobs_claim_resource_history;
                 CREATE INDEX idx_jobs_claim_resource_history ON jobs(lane_id)
                 WHERE state = 'queued'",
        ),
        (true, "CREATE UNIQUE INDEX custom ON jobs(work_id)"),
        (false, "ALTER TABLE jobs ADD COLUMN future BLOB"),
        (false, "CREATE TABLE future (x)"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        schema_eight(dir.path(), mixed)
            .execute_batch(change)
            .unwrap();
        assert_rejected_unchanged(dir.path(), "unrecognized schema 8");
    }
}

#[test]
fn schema_eight_rejects_partial_or_modified_uptime_schema() {
    for change in [
        "DROP TABLE uptime_workers",
        "ALTER TABLE uptime_cursor ADD COLUMN future BLOB",
        "CREATE INDEX uptime_extra ON uptime_workers(member_id)",
    ] {
        let dir = tempfile::tempdir().unwrap();
        let mut db = schema_eight(dir.path(), true);
        crate::uptime::initialize(&mut db, 0).unwrap();
        db.execute_batch(change).unwrap();
        drop(db);
        assert_rejected_unchanged(dir.path(), "unrecognized schema 8");
    }
}

#[test]
fn rollback_to_008_and_back_preserves_dag_storage_with_or_without_points() {
    for uptime_from_ms in [None, Some(0)] {
        let dir = tempfile::tempdir().unwrap();
        let options = StoreOptions {
            uptime_from_ms,
            ..StoreOptions::default()
        };
        Store::open(dir.path(), options)
            .unwrap()
            .prepare_dag_storage()
            .unwrap();
        let db = Connection::open(dir.path().join(DB_FILE)).unwrap();
        assert_eq!(pragma_i64(&db, "user_version").unwrap(), 7);
        db.execute_batch(
            "INSERT INTO dag_artifacts(generation, lane_id, request_id) VALUES (123, 'lane', 'old')",
        ).unwrap();
        db.execute_batch(include_str!("../008_resource_backoff.sql"))
            .unwrap();
        db.pragma_update(None, "user_version", 8).unwrap();

        let store = Store::open(dir.path(), StoreOptions::default()).unwrap();
        assert_eq!(pragma_i64(&db, "user_version").unwrap(), 7);
        assert_eq!(
            store.retired_dags("lane", 0, 1).unwrap(),
            [(123, "old".into(), false)]
        );
    }
}

#[test]
fn schema_eight_rejects_partial_or_modified_dag_schema() {
    for change in [
        "DROP TABLE dag_dispatch",
        "DROP INDEX dag_reverse",
        "DROP INDEX dag_retired; CREATE INDEX dag_retired ON dag_artifacts(lane_id, generation)",
        "ALTER TABLE dag_artifacts ADD COLUMN future BLOB",
    ] {
        let dir = tempfile::tempdir().unwrap();
        let db = schema_eight(dir.path(), true);
        crate::dag_repo::ensure_dag_storage(&db).unwrap();
        db.execute_batch(change).unwrap();
        drop(db);
        assert_rejected_unchanged(dir.path(), "unrecognized schema 8");
    }
}

#[test]
fn schema_eight_conflicting_profiles_are_preserved() {
    let dir = tempfile::tempdir().unwrap();
    let db = schema_eight(dir.path(), true);
    db.execute_batch("UPDATE job_leases SET claim_resource_profile = x'00fe'")
        .unwrap();
    drop(db);
    let db = assert_rejected_unchanged(dir.path(), "conflicting schema 8 resource profiles");
    let profiles: (Vec<u8>, Vec<u8>) = db
        .query_row(
            "SELECT claim_resource_profile, resource_profile FROM job_leases",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(profiles, (vec![0, 254], vec![0, 255]));

    // Equal snapshots are safe to merge.
    db.execute_batch("UPDATE job_leases SET claim_resource_profile = resource_profile")
        .unwrap();
    drop(db);
    let store = Store::open(dir.path(), StoreOptions::default()).unwrap();
    let merged: Vec<u8> = store
        .read(|conn| {
            Ok(
                conn.query_row("SELECT claim_resource_profile FROM job_leases", [], |r| {
                    r.get(0)
                })?,
            )
        })
        .unwrap();
    assert_eq!(merged, vec![0, 255]);
}

#[test]
fn a_batch_of_signing_leases_can_cross_the_durable_watermark() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), StoreOptions::default()).unwrap();
    // Leave exactly one number available. Reserving one per writer operation
    // used to trip the database damage latch on the second deadline.
    let boundary = store
        .write(Durability::Full, |_, ctx| {
            ctx.next_lease_seq = ctx.lease_seq_reserved - 1;
            Ok(ctx.lease_seq_reserved)
        })
        .unwrap();
    let numbers = store
        .write_with_lease_budget(Durability::Full, 2, |_, ctx| {
            Ok([ctx.take_lease_seq()?, ctx.take_lease_seq()?])
        })
        .unwrap();
    assert_eq!(numbers, [boundary - 1, boundary]);
    drop(store);
    let store = Store::open(dir.path(), StoreOptions::default()).unwrap();
    let next = store
        .write(Durability::Normal, |_, ctx| ctx.take_lease_seq())
        .unwrap();
    assert!(next > numbers[1]);
}

#[test]
fn reader_progress_handler_aborts_runaway_query_as_read_timeout() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), StoreOptions::default()).unwrap();

    let err = store
        .inner
        .readers
        .with_timeout(Duration::from_millis(50), |conn| {
            let _: i64 = conn.query_row(
                "WITH RECURSIVE r(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM r WHERE x < 50000000)
                     SELECT SUM(x) FROM r",
                [],
                |row| row.get(0),
            )?;
            Ok(())
        })
        .unwrap_err();
    assert_eq!(err, StoreError::ReadTimeout);
    assert!(!store.is_damaged());

    // Connection must be cleanly disarmed and usable for subsequent reads.
    let ok: i64 = store
        .read(|conn| Ok(conn.query_row("SELECT 1", [], |row| row.get(0))?))
        .unwrap();
    assert_eq!(ok, 1);
}

#[test]
fn checkpointer_shuts_down_cleanly_and_allows_immediate_reopen() {
    let dir = tempfile::tempdir().unwrap();
    {
        let store = Store::open(dir.path(), StoreOptions::default()).unwrap();
        store
            .write(Durability::Full, |conn, _| {
                conn.execute(
                    "UPDATE meta SET value = value WHERE key = 'lease_seq_reserved'",
                    [],
                )?;
                Ok(())
            })
            .unwrap();
    }
    // Immediate reopen proves `Checkpointer` and `Writer` released all handles/locks.
    let reopened = Store::open(dir.path(), StoreOptions::default()).unwrap();
    reopened.integrity_check().unwrap();
}

#[test]
fn reader_pool_hands_out_connections_in_strict_fifo_order() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(
        dir.path(),
        StoreOptions {
            reader_connections: 1,
            ..StoreOptions::default()
        },
    )
    .unwrap();

    let order = Arc::new(Mutex::new(Vec::new()));
    let hold_gate = Arc::new((Mutex::new(false), Condvar::new()));
    let holder_entered = Arc::new((Mutex::new(false), Condvar::new()));

    let s_hold = store.clone();
    let g1 = Arc::clone(&hold_gate);
    let e1 = Arc::clone(&holder_entered);
    let holder = std::thread::spawn(move || {
        s_hold
            .read(|_| {
                {
                    let mut entered = e1.0.lock().unwrap();
                    *entered = true;
                    e1.1.notify_one();
                }
                let mut release = g1.0.lock().unwrap();
                while !*release {
                    release = g1.1.wait(release).unwrap();
                }
                Ok(())
            })
            .unwrap();
    });

    {
        let mut entered = holder_entered.0.lock().unwrap();
        while !*entered {
            entered = holder_entered.1.wait(entered).unwrap();
        }
    }

    // Enqueue 4 waiters sequentially; wait for each to register in `waiters` before spawning next.
    let mut threads = Vec::new();
    for id in 0..4usize {
        let s = store.clone();
        let ord = Arc::clone(&order);
        threads.push(std::thread::spawn(move || {
            s.read(|_| {
                ord.lock().unwrap().push(id);
                Ok(())
            })
            .unwrap();
        }));
        while store.inner.readers.lock().waiters.len() <= id {
            std::thread::yield_now();
        }
    }

    {
        let mut release = hold_gate.0.lock().unwrap();
        *release = true;
        hold_gate.1.notify_one();
    }
    holder.join().unwrap();
    for t in threads {
        t.join().unwrap();
    }
    assert_eq!(*order.lock().unwrap(), vec![0, 1, 2, 3]);
}
