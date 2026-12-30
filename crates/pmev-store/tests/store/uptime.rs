use super::common::*;
use pmev_contract::{
    pm_v1::{FailureClass, Outcome},
    tier::MemoryTier,
};
use pmev_store::{Store, StoreError, StoreOptions, WorkerReport, UPTIME_WINDOW_MS as WINDOW};

fn options(now: u64) -> StoreOptions {
    StoreOptions {
        uptime_from_ms: Some(now),
        ..StoreOptions::default()
    }
}

#[test]
fn uptime_cache_waits_for_sync_and_latches_only_confirmed_failures() {
    let f = Fixture::with(options(T0));
    let heartbeat = |worker, slot: u64, warm| {
        f.store
            .record_heartbeat(worker, T0 + slot * 15_000, true, warm)
            .unwrap();
    };
    heartbeat("a", 0, None);
    heartbeat("a", 1, Some(true));
    heartbeat("a", 2, None); // A mid-window resync preserves prior evidence.
    heartbeat("b", 0, Some(false));
    heartbeat("b", 1, None);
    heartbeat("b", 2, Some(true));
    f.store.record_custody_failure("c", T0).unwrap();
    heartbeat("c", 1, Some(true));
    for slot in 0..120 {
        heartbeat("d", slot, None);
    }

    let db = f.sql();
    let open: Vec<i64> = db
        .prepare("SELECT lcas_warm FROM uptime_workers ORDER BY worker_id")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    assert_eq!(open, [1, 0, 0, 2]);

    let window = f.store.uptime_window(T0 + WINDOW).unwrap().unwrap();
    let roster: Vec<_> = window
        .workers
        .iter()
        .map(|w| (w.worker_id.as_str(), w.lcas_warm))
        .collect();
    assert_eq!(
        roster,
        [("a", true), ("b", false), ("c", false), ("d", false)]
    );
    assert_eq!(window.workers[3].uptime_ratio, 1.0);

    // A rolled-back reader treats every nonzero integer as true.
    for worker in &window.workers {
        let (raw, legacy) = db
            .query_row(
                "SELECT worker_id, member_id, slots_lo, slots_hi, sandbox_ok, lcas_warm
                 FROM uptime_workers WHERE start_ms = ?1 AND worker_id = ?2",
                rusqlite::params![T0 as i64, worker.worker_id],
                |row| Ok((row.get::<_, i64>(5)?, row.get::<_, bool>(5)?)),
            )
            .unwrap();
        assert!(matches!(raw, 0 | 1));
        assert_eq!(legacy, worker.lcas_warm);
    }
}

#[test]
fn legacy_cold_heartbeat_stays_cold_after_mid_window_upgrade() {
    let f = Fixture::with(options(T0));
    let db = f.sql();
    drop(f.store);
    // Seed the legacy boolean encoding independently of the current writer.
    db.execute(
        "INSERT INTO uptime_workers
         SELECT ?1, worker_id, member_id, 1, 0, 1, 0, 0, 0, 0 FROM workers WHERE worker_id = 'a'",
        [T0 as i64],
    )
    .unwrap();
    let store = Store::open(f.dir.path(), options(T0 + 15_000)).unwrap();
    store
        .record_heartbeat("a", T0 + 15_000, true, Some(true))
        .unwrap();
    let raw: i64 = db
        .query_row("SELECT lcas_warm FROM uptime_workers", [], |row| row.get(0))
        .unwrap();
    assert_eq!(raw, 0);
    let window = store.uptime_window(T0 + WINDOW).unwrap().unwrap();
    assert!(!window.workers[0].lcas_warm);
}

#[test]
fn uptime_closed_roster_counts_slots_and_only_confirmed_work() {
    let f = Fixture::with(options(T0 + 1));
    for i in 0..120 {
        for worker in ["a", "b", "c", "d"] {
            f.store
                .record_heartbeat(worker, T0 + i * 15_000, true, Some(true))
                .unwrap();
        }
    }
    f.store
        .register_worker(profile("b", MemoryTier::T2_32G), T0)
        .unwrap();
    let mut formal = job("pass", FORMAL);
    formal.schedule.min_memory_tier = MemoryTier::T2_32G;
    f.store.enqueue(formal, T0).unwrap();
    let lease = f.run("b", T0);
    f.submit(&lease, kproof(), T0 + 1).unwrap();
    for _ in 0..2 {
        f.settle(&lease, Outcome::Passed, None, T0 + 2).unwrap();
    }
    f.enqueue("unconfirmed");
    let lease = f.run("b", T0 + 3);
    f.submit(&lease, kproof(), T0 + 4).unwrap();
    f.enqueue("fault");
    let lease = f.run("c", T0 + 5);
    for _ in 0..2 {
        f.submit(&lease, fault(), T0 + 6).unwrap();
    }
    let lease = f.run("d", T0 + 7);
    f.submit(
        &lease,
        WorkerReport::InfraFault {
            failure_class: FailureClass::Timeout,
            detail: None,
        },
        T0 + 8,
    )
    .unwrap();
    f.store
        .record_heartbeat("a", T0 + WINDOW, false, Some(false))
        .unwrap();
    assert!(f.store.uptime_window(T0 + WINDOW - 1).unwrap().is_none());
    let window = f.store.uptime_window(T0 + WINDOW).unwrap().unwrap();
    assert_eq!(window.start_ms, T0);
    assert_eq!(window.workers.len(), 4);
    assert!(window
        .workers
        .iter()
        .all(|w| w.uptime_ratio == 1. && w.sandbox_ok && w.lcas_warm));
    let w = &window.workers;
    assert_eq!(w[0].worker_id, "a");
    assert_eq!(w[0].verified_jobs_weighted, 0);
    assert_eq!(w[1].verified_jobs_weighted, 2);
    assert_eq!(w[2].env_fault_count, 1);
    assert_eq!(w[3].timeout_reject_count, 1);
}

#[test]
fn uptime_restart_preserves_partial_roster_and_catches_up_after_gaps() {
    let f = Fixture::with(options(T0));
    for id in ["b", "a"] {
        for i in 0..108 {
            f.store
                .record_heartbeat(id, T0 + i * 15_000, true, Some(true))
                .unwrap();
        }
    }
    f.store
        .record_heartbeat("a", T0 + 1, false, Some(true))
        .unwrap();
    f.store
        .record_heartbeat("b", T0 + 2, true, Some(false))
        .unwrap();
    f.store
        .record_heartbeat("d", T0 + WINDOW * 3, true, Some(true))
        .unwrap();
    let later = T0 + WINDOW * 6;
    let window = f.store.uptime_window(later).unwrap().unwrap();
    assert_eq!(window.next, 0);
    assert_eq!(
        f.store.acknowledge_uptime(T0, "b"),
        Err(StoreError::RevisionConflict)
    );
    f.store.acknowledge_uptime(T0, "a").unwrap();
    let dir = f.dir;
    drop(f.store);
    let store = Store::open(dir.path(), options(later)).unwrap();
    store.record_heartbeat("c", T0, true, Some(true)).unwrap();
    store
        .record_heartbeat("b", T0 + WINDOW - 1, false, Some(false))
        .unwrap();
    let window = store.uptime_window(later).unwrap().unwrap();
    assert_eq!(
        (window.start_ms, window.next, window.workers.len()),
        (T0, 1, 2)
    );
    assert!(!window.workers[0].sandbox_ok);
    assert!(window.workers[1].sandbox_ok);
    assert!(!window.workers[1].lcas_warm);
    assert_eq!(window.workers[1].uptime_ratio, 0.9);
    store.acknowledge_uptime(T0, "b").unwrap();
    let next = store.uptime_window(later).unwrap().unwrap();
    assert_eq!(next.start_ms, T0 + WINDOW * 3);
    store.acknowledge_uptime(next.start_ms, "d").unwrap();
    assert!(store.uptime_window(later).unwrap().is_none());
}

#[test]
fn uptime_disabled_has_no_schema_or_side_effects() {
    let f = Fixture::new();
    f.store.record_heartbeat("a", T0, true, Some(true)).unwrap();
    assert!(f.store.uptime_window(T0 + WINDOW).unwrap().is_none());
    let count: i64 = f
        .sql()
        .query_row(
            "SELECT count(*) FROM sqlite_schema WHERE name LIKE 'uptime_%'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(count, 0);
    let f = Fixture::with(options(T0));
    let version: i64 = f
        .sql()
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap();
    assert_eq!(version, 7);
}

#[test]
fn uptime_delayed_reaper_charges_expiry_before_sealing() {
    let f = Fixture::with(options(T0));
    f.enqueue("expired");
    f.claim("a", T0);
    let end = T0 + WINDOW;
    assert!(f.store.uptime_window(end).unwrap().is_none());
    f.store.reap_expired(end + 1, 10).unwrap();
    let window = f.store.uptime_window(T0 + WINDOW).unwrap().unwrap();
    assert_eq!(window.workers[0].timeout_reject_count, 1);
    assert_eq!(window.workers[0].uptime_ratio, 0.0);
}

#[test]
fn uptime_quarantine_and_custody_failure_invalidate_standby_without_adding_slots() {
    let f = Fixture::with(options(T0));
    for worker in ["a", "b"] {
        f.store
            .record_heartbeat(worker, T0, true, Some(true))
            .unwrap();
    }
    f.store
        .quarantine_worker(
            pmev_store::QuarantineOrder {
                worker_id: "a".into(),
                reason: "test".into(),
                canary_kind: None,
                sample_request_id: None,
            },
            T0 + TTL,
        )
        .unwrap();
    f.store.release_quarantine("a").unwrap();
    f.store.record_custody_failure("b", T0 + TTL).unwrap();
    let window = f.store.uptime_window(T0 + WINDOW).unwrap().unwrap();
    assert!(!window.workers[0].sandbox_ok);
    assert!(!window.workers[1].lcas_warm);
    assert!(window.workers.iter().all(|w| w.uptime_ratio == 1.0 / 120.0));
}

#[test]
fn legacy_008_rollback_preserves_sealed_uptime_and_pending_worker() {
    let f = Fixture::with(options(T0));
    let end = T0 + WINDOW;
    f.store.record_heartbeat("a", T0, true, Some(true)).unwrap();
    f.store
        .record_heartbeat("b", T0, true, Some(false))
        .unwrap();
    f.store.uptime_window(end).unwrap().unwrap();
    f.store.acknowledge_uptime(T0, "a").unwrap();

    // Reproduce the original 008 binary opening the same version 7 store.
    let db = f.sql();
    drop(f.store);
    let version = |db: &rusqlite::Connection| {
        db.pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))
            .unwrap()
    };
    assert_eq!(version(&db), 7);
    db.execute_batch(include_str!("../../src/008_resource_backoff.sql"))
        .unwrap();
    db.pragma_update(None, "user_version", 8).unwrap();
    assert_eq!(version(&db), 8);
    drop(db);

    // Re-upgrade with Points disabled, then resume settlement after re-enabling.
    let path = f.dir.path();
    drop(Store::open(path, StoreOptions::default()).unwrap());
    assert_eq!(
        version(&rusqlite::Connection::open(path.join("pmev.sqlite3")).unwrap()),
        7
    );
    let store = Store::open(path, options(end)).unwrap();
    store.record_heartbeat("c", T0, true, Some(true)).unwrap();
    let window = store.uptime_window(end).unwrap().unwrap();
    assert_eq!((window.start_ms, window.next), (T0, 1));
    let roster: Vec<_> = window
        .workers
        .iter()
        .map(|w| (w.worker_id.as_str(), w.lcas_warm))
        .collect();
    assert_eq!(roster, [("a", true), ("b", false)]);
    store.acknowledge_uptime(T0, "b").unwrap();
    assert!(store.uptime_window(end).unwrap().is_none());
}
