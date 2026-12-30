//! Exercise custody decisions through sealed Points windows with a controlled clock.

mod common;
#[path = "common/custody_pack.rs"]
pub mod custody_pack;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use pmev_contract::cache_digest::BaselineFilter;
use pmev_contract::edge_v2::{edge_worker_id, BaselineDigest, CacheReport, CustodyResponse};
use pmev_server::scheduling::{Advice, Scheduler};
use pmev_store::{Store, StoreOptions, UPTIME_WINDOW_MS};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tempfile::TempDir;

const T: u64 = 1_800_000_000_000;

struct Rig {
    scheduler: Arc<Scheduler>,
    store: Store,
    clock: Arc<AtomicU64>,
    worker: String,
    key: u64,
    _dir: TempDir,
}

impl Rig {
    async fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let store = Store::open(
            dir.path(),
            StoreOptions {
                uptime_from_ms: Some(T - UPTIME_WINDOW_MS),
                ..StoreOptions::default()
            },
        )
        .unwrap();
        let worker = edge_worker_id("worker");
        common::register(&store, &worker);
        let clock = Arc::new(AtomicU64::new(T - 60_000));
        let now = clock.clone();
        // At T - 1 the arrival read lands in the old window. Any second
        // read (e.g. after the SQLite write) lands in the new one.
        let scheduler = Scheduler::new(
            store.clone(),
            &Default::default(),
            Arc::new(move || now.fetch_add(2, Ordering::SeqCst)),
            Arc::new(|bytes| getrandom::fill(bytes).is_ok()),
        );
        let scheduler = Arc::new(scheduler.with_references(dir.path()).unwrap());
        let pack = Arc::new(custody_pack::pack().await);
        pack.load_into(&scheduler).await;
        Self {
            scheduler,
            store,
            clock,
            worker,
            key: pack.key(),
            _dir: dir,
        }
    }

    fn send(&self, at: u64, cache: CacheReport, answer: Option<CustodyResponse>) -> Advice {
        self.clock.store(at, Ordering::SeqCst);
        let mut request = common::first_heartbeat(&self.worker);
        request.cache = CacheReport {
            incarnation: 1,
            ..cache
        };
        request.custody_response = answer;
        self.scheduler.heartbeat(false, &request).unwrap()
    }

    fn seal(&self, end: u64) -> bool {
        let window = self.store.uptime_window(end).unwrap().unwrap();
        assert_eq!(window.start_ms, end - UPTIME_WINDOW_MS);
        assert_eq!(window.workers.len(), 1);
        let worker = &window.workers[0];
        assert_eq!(worker.worker_id, self.worker);
        self.store
            .acknowledge_uptime(window.start_ms, &self.worker)
            .unwrap();
        worker.lcas_warm
    }
}

fn baseline(keys: &[u64]) -> CacheReport {
    CacheReport {
        baseline: Some(BaselineDigest {
            generation: 1,
            covers_seq: 0,
            filter_b64: STANDARD.encode(BaselineFilter::build(keys).unwrap().encode()),
        }),
        ..CacheReport::default()
    }
}

fn delta(seq: u64, added: &[u64], evicted: &[u64]) -> CacheReport {
    CacheReport {
        delta_seq: seq,
        delta_added: added.to_vec(),
        delta_evicted: evicted.to_vec(),
        ..CacheReport::default()
    }
}

#[tokio::test]
async fn disclaimed_eviction_leaves_the_other_baseline_key_warm() {
    let rig = Rig::new().await;
    let challenge = rig
        .send(T - 30_000, baseline(&[1, rig.key]), None)
        .custody_challenge
        .unwrap();
    let answer = CustodyResponse {
        nonce: challenge.nonce,
        digest: None,
    };
    let advice = rig.send(T - 15_000, delta(1, &[], &[rig.key]), Some(answer));
    assert!(!advice.need_baseline);
    assert!(rig.seal(T));
}

#[tokio::test]
async fn evicting_a_delta_addition_leaves_the_baseline_warm() {
    let rig = Rig::new().await;
    rig.send(T - 45_000, baseline(&[1]), None);
    rig.send(T - 30_000, delta(1, &[2], &[]), None);
    assert!(
        !rig.send(T - 15_000, delta(2, &[], &[2]), None)
            .need_baseline
    );
    assert!(rig.seal(T));
}

#[tokio::test]
async fn evicting_the_last_key_is_cold() {
    let rig = Rig::new().await;
    rig.send(T - 30_000, baseline(&[1]), None);
    assert!(
        !rig.send(T - 15_000, delta(1, &[], &[1]), None)
            .need_baseline
    );
    assert!(!rig.seal(T));
}

#[tokio::test]
async fn failed_answer_belongs_to_the_heartbeat_window() {
    let rig = Rig::new().await;
    let challenge = rig
        .send(T - 15_000, baseline(&[rig.key]), None)
        .custody_challenge
        .unwrap();
    let answer = CustodyResponse {
        nonce: challenge.nonce,
        digest: Some("00".repeat(32)),
    };
    assert!(
        rig.send(T - 1, CacheReport::default(), Some(answer))
            .need_baseline
    );
    assert!(!rig.send(T + 1, baseline(&[rig.key]), None).need_baseline);
    rig.send(T + 15_001, CacheReport::default(), None);
    assert_eq!([rig.seal(T), rig.seal(T + UPTIME_WINDOW_MS)], [false, true]);
}

#[tokio::test]
async fn sweep_uses_detection_time_without_granting_a_slot() {
    let rig = Rig::new().await;
    let issued = rig.send(T - 60_000, baseline(&[rig.key]), None);
    assert!(issued.custody_challenge.is_some());
    // The worker was heard from, but never answered its challenge.
    rig.send(T - 45_000, CacheReport::default(), None);

    let other = edge_worker_id("sweeper");
    common::register(&rig.store, &other);
    rig.clock.store(T - 1, Ordering::SeqCst);
    rig.scheduler
        .heartbeat(false, &common::first_heartbeat(&other))
        .unwrap();
    assert!(!rig.send(T + 1, baseline(&[rig.key]), None).need_baseline);

    let window = rig.store.uptime_window(T).unwrap().unwrap();
    let worker = window
        .workers
        .iter()
        .find(|w| w.worker_id == rig.worker)
        .unwrap();
    assert_eq!(worker.uptime_ratio, 2.0 / 120.0);
    assert!(!worker.lcas_warm);
    for worker in window.workers {
        rig.store
            .acknowledge_uptime(window.start_ms, &worker.worker_id)
            .unwrap();
    }
    assert!(rig.seal(T + UPTIME_WINDOW_MS));
}
