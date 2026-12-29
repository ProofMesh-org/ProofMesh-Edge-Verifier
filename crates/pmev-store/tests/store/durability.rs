use crate::common::*;
use pmev_contract::pm_v1::{is_valid_lease_id, Outcome};
use pmev_store::*;
use std::{
    fs,
    io::{BufRead, BufReader, Seek, SeekFrom, Write},
    path::Path,
    process::{Command, Stdio},
};

const CRASH_DIR: &str = "PMEV_STORE_CRASH_DIR";

/// Body of the child process of the test below; does nothing in a normal run.
#[test]
fn crash_child() {
    let Some(dir) = std::env::var_os(CRASH_DIR) else {
        return;
    };
    let store = Store::open(Path::new(&dir), StoreOptions::default()).unwrap();
    let f = Fixture {
        store,
        dir: tempfile::tempdir().unwrap(),
    };
    f.store
        .register_worker(profile("a", pmev_contract::tier::MemoryTier::T1_16G), T0)
        .unwrap();
    for n in 0u64..=u64::MAX {
        let id = format!("r{n}");
        f.enqueue(&id);
        println!("ACK enqueued {id}");
        let lease = f.run("a", T0);
        println!("ACK lease {}", lease.lease_id);
        if n % 2 == 0 {
            f.submit(&lease, kproof(), T0).unwrap();
            f.settle(&lease, Outcome::Passed, None, T0).unwrap();
            println!("ACK completed {id}");
        }
    }
}

#[test]
fn acknowledged_work_survives_a_killed_process() {
    let dir = tempfile::tempdir().unwrap();
    let mut last_lease = String::new();
    for round in 1..=3_usize {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "durability::crash_child", "--nocapture"])
            .env(CRASH_DIR, dir.path().join(round.to_string()))
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        let mut acks = Vec::new();
        while acks.len() < 40 * round {
            let line = lines.next().expect("child ended early").unwrap();
            if let Some(at) = line.find("ACK ") {
                acks.push(line[at + 4..].to_owned());
            }
        }
        child.kill().unwrap();
        child.wait().unwrap();
        // The pipe may hold further acknowledgements.
        for line in lines.map_while(|l| l.ok()) {
            if let Some(ack) = line.strip_prefix("ACK ") {
                acks.push(ack.to_owned());
            }
        }

        let store =
            Store::open(&dir.path().join(round.to_string()), StoreOptions::default()).unwrap();
        store.integrity_check().unwrap();
        last_lease.clear();
        for ack in &acks {
            let (kind, id) = ack.split_once(' ').unwrap();
            match kind {
                "enqueued" => assert!(store.job_status(LANE, id).unwrap().is_some(), "{id}"),
                "completed" => {
                    let view = store.job_status(LANE, id).unwrap().unwrap().view;
                    view.validate().unwrap();
                    assert!(view.signed.is_some(), "{id}");
                }
                "lease" => last_lease = id.to_owned(),
                // The line cut off by the kill.
                _ => {}
            }
        }
        // Work continues with fresh numbers.
        store.reap_expired(T0 + TTL, 1_000).unwrap();
        let next = profile("b", pmev_contract::tier::MemoryTier::T1_16G);
        store.register_worker(next, T0).unwrap();
        let mut wants = filter("b");
        wants.request_id = None;
        let next = store.claim(wants, T0 + 10 * TTL).unwrap().unwrap().lease;
        assert!(is_valid_lease_id(&next.lease_id));
        assert!(next.lease_id > last_lease);
        store.sweep_payloads().unwrap();
    }
}

#[test]
fn leases_and_central_work_survive_a_restart() {
    let f = Fixture::new();
    f.enqueue("running");
    f.enqueue("central");
    let running = f.run("a", T0);
    let central = f.run("b", T0);
    f.submit(&central, kproof(), T0).unwrap();
    let f = f.reopen();
    let pending = f.store.pending_verifications(None, 10).unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].lease.lease_ref(), central.lease_ref());
    assert_eq!(
        pending[0].kproof_sha256.as_deref(),
        Some(sha("kproof").as_str())
    );
    f.settle(&central, Outcome::Passed, None, T0 + 5 * TTL)
        .unwrap();
    f.store
        .renew(&running.lease_ref(), "a", TTL, T0 + 1)
        .unwrap();
    f.submit(&running, kproof(), T0 + 2).unwrap();
}

#[test]
fn pending_verifications_survive_the_v1_upgrade_and_settle_in_pages() {
    let f = Fixture::new();
    f.enqueue("done");
    let done = f.run("a", T0);
    f.submit(&done, kproof(), T0).unwrap();
    f.settle(&done, Outcome::Passed, None, T0).unwrap();
    let history = f.store.lease_history(LANE, "done").unwrap();
    let status = f.store.job_status(LANE, "done").unwrap().unwrap();
    assert!(status.view.signed.is_some());
    for id in ["first", "second", "third"] {
        f.enqueue(id);
        f.submit(&f.run("a", T0), kproof(), T0).unwrap();
    }
    f.enqueue("queued");
    // Roll the on-disk schema back to v1 so reopening exercises v1 -> v2 -> v3
    // with completed (immutable), verifying_central, and queued rows present.
    f.sql()
        .execute_batch(
            "DROP INDEX idx_jobs_claim_resource_history;
             DROP INDEX idx_leases_pending_verifications;
             ALTER TABLE job_leases DROP COLUMN claim_resource_profile;
             DROP INDEX idx_jobs_dispatch;
             DROP INDEX idx_jobs_waiting;
             ALTER TABLE jobs DROP COLUMN queue_at_ms;
             ALTER TABLE workers DROP COLUMN client_version;
             CREATE INDEX idx_jobs_dispatch
                 ON jobs (lane_id, capability, min_memory_tier, priority DESC, created_at_ms)
                 WHERE state = 'queued' AND canary_kind IS NULL;
             CREATE INDEX idx_jobs_waiting
                 ON jobs (lane_id, priority DESC, created_at_ms)
                 WHERE state = 'queued' AND canary_kind IS NULL;
             PRAGMA user_version = 1;",
        )
        .unwrap();
    let pending = f.store.pending_verifications(None, 10).unwrap();
    assert_eq!(pending.len(), 3);

    let f = f.reopen();
    let version: i64 = f
        .sql()
        .query_row(
            "SELECT user_version FROM pragma_user_version, pragma_index_list('job_leases')
             WHERE name = 'idx_leases_pending_verifications' AND partial = 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(version, 7);
    assert_eq!(f.store.lease_history(LANE, "done").unwrap(), history);
    assert_eq!(f.store.job_status(LANE, "done").unwrap(), Some(status));
    let waiting = f.store.waiting_jobs(LANE, None, 10, T0).unwrap();
    assert_eq!(waiting.len(), 1);
    assert_eq!(waiting[0].request_id, "queued");
    assert_eq!(waiting[0].created_at_ms, T0);

    let mut after = None;
    for expected in pending.chunks(2) {
        let page = f.store.pending_verifications(after, 2).unwrap();
        assert_eq!(page, expected);
        for item in page {
            f.settle(&item.lease, Outcome::Passed, None, T0 + TTL)
                .unwrap();
        }
        after = Some(expected.last().unwrap().lease.lease_id.as_str());
    }
    let f = f.reopen();
    assert!(f.store.pending_verifications(None, 10).unwrap().is_empty());
    f.store.integrity_check().unwrap();
}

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

#[test]
fn pruning_is_explicit_and_keeps_shared_payloads() {
    let f = Fixture::new();
    f.enqueue("r");
    let mut twin = job("r", FORMAL);
    twin.lane_id = "l2".into();
    f.store.enqueue(twin, T0).unwrap();
    let lease = f.run("a", T0);
    f.submit(&lease, kproof(), T0).unwrap();
    f.settle(&lease, Outcome::Passed, None, T0).unwrap();
    assert_eq!(f.store.prune_settled(T0, 10).unwrap(), []);
    let pruned = f.store.prune_settled(T0 + 1, 10).unwrap();
    assert_eq!(pruned, [(LANE.to_owned(), "r".to_owned())]);
    assert_eq!(f.store.job_status(LANE, "r").unwrap(), None);
    f.store.load_payload("l2", "r").unwrap();
    f.store.integrity_check().unwrap();

    fs::write(
        f.dir
            .path()
            .join("blobs/payloads")
            .join(format!("{}.zst", sha("x"))),
        b"x",
    )
    .unwrap();
    assert_eq!(f.store.sweep_payloads().unwrap(), 1);
    f.store.load_payload("l2", "r").unwrap();
}

#[test]
fn striped_prune_and_sweep_handle_many_files_and_optimize() {
    let f = Fixture::new();
    f.enqueue("live");
    // Limit 0 and idle windows must be no-ops.
    assert_eq!(f.store.prune_settled(T0 + 10, 0).unwrap(), []);
    assert_eq!(f.store.prune_settled(T0 + 10, 128).unwrap(), []);

    // Create 40 orphan blobs spanning all 16 payload lock stripes and multiple chunks.
    let blobs_dir = f.dir.path().join("blobs/payloads");
    for i in 0..40u32 {
        fs::write(
            blobs_dir.join(format!("{}.zst", sha(&format!("orphan-{i}")))),
            b"x",
        )
        .unwrap();
    }
    assert_eq!(f.store.sweep_payloads().unwrap(), 40);
    f.store.load_payload(LANE, "live").unwrap();
    f.store.optimize().unwrap();
    f.store.integrity_check().unwrap();
}

#[test]
fn payloads_of_another_encoding_are_compared_by_content() {
    let f = Fixture::new();
    f.enqueue("r");
    // As if an older version had stored the same payload in another encoding.
    let old = serde_json::to_vec_pretty(&payload("r", FORMAL)).unwrap();
    let digest = sha(std::str::from_utf8(&old).unwrap());
    let path = f
        .dir
        .path()
        .join("blobs/payloads")
        .join(format!("{digest}.zst"));
    fs::write(path, zstd::bulk::compress(&old, 3).unwrap()).unwrap();
    let sql = f.sql();
    sql.execute_batch("DROP TRIGGER jobs_binding_is_immutable")
        .unwrap();
    sql.execute(
        "UPDATE jobs SET payload_format = 0, payload_sha256 = ?1",
        [digest],
    )
    .unwrap();
    f.store.enqueue(job("r", FORMAL), T0).unwrap();
    let mut other = job("r", FORMAL);
    other.payload.submitter_member_id = None;
    assert_eq!(f.store.enqueue(other, T0), Err(StoreError::RequestConflict));
}

#[test]
fn canonical_payload_encoding_is_pinned() {
    // If this fails, equal requests stored by released versions no longer match by
    // digest: raise PAYLOAD_FORMAT together with the new value.
    let f = Fixture::new();
    f.enqueue("pinned");
    assert_eq!(PAYLOAD_FORMAT, 1);
    assert_eq!(
        f.store.job(LANE, "pinned").unwrap().unwrap().payload_sha256,
        "a77bd953b8a26c281cdc39bbd5ee8fdae8a218dffe16c0c4281bf9606c2e2e86"
    );
}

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
