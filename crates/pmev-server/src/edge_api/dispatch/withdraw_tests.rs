use super::*;
use crate::metrics::Metrics;
use std::cell::Cell;
use std::sync::Barrier;
use tokio::time::timeout;

const WORKER: &str = "edge-a";
const A: &str = "0123456789abcdef0123456789abcdef";
const B: &str = "fedcba9876543210fedcba9876543210";

fn dispatcher(dir: &tempfile::TempDir) -> Dispatcher {
    let store = Store::open(dir.path(), Default::default()).unwrap();
    let metrics = Arc::new(Metrics::default());
    let desk = CanaryDesk::new(
        store.clone(),
        &[],
        Default::default(),
        metrics.clone(),
        metrics.capacity_reports(),
        Default::default(),
    );
    let scheduler = Scheduler::new(
        store.clone(),
        &Default::default(),
        Arc::new(now_ms),
        Arc::new(|_| false),
    );
    Dispatcher::new(
        store,
        BlockingGate::new(1, Duration::from_secs(2)),
        Arc::new(scheduler),
        Arc::new(desk),
        Arc::default(),
    )
}

#[tokio::test]
async fn only_the_registered_worker_and_id_can_withdraw_even_before_enqueue() {
    let dir = tempfile::tempdir().unwrap();
    let d = dispatcher(&dir);
    fn unexpected() {
        panic!("must not clear another poll's formal offer");
    }
    assert!(!d.withdraw_poll(WORKER, A, unexpected));
    let legacy = d.begin_poll(WORKER);
    assert!(!d.withdraw_poll(WORKER, A, unexpected));
    assert!(legacy.current());

    let (poll, guard) = d.register_poll(WORKER, Some(A), || {});
    let (other, _other_guard) = d.register_poll("edge-b", Some(B), || {});
    assert!(!legacy.current());
    assert!(!d.withdraw_poll("edge-b", A, unexpected));
    assert!(!d.withdraw_poll(WORKER, B, unexpected));
    assert!(!d.lock().handoff("edge-b", &poll));
    assert!(poll.current());
    let offered = Cell::new(false);
    d.publish(&poll, || offered.set(true));
    assert!(offered.get());
    assert!(d.withdraw_poll(WORKER, A, || offered.set(false)));
    // The handler can construct end_wait after the withdrawal has arrived.
    timeout(TICK, poll.cancelled()).await.unwrap();
    d.publish(&poll, || offered.set(true));
    assert!(!offered.get());
    assert!(!d.withdraw_poll(WORKER, A, unexpected));
    drop(guard);
    assert!(other.current());
}

#[test]
fn replacement_and_handler_exit_fence_stale_publications_and_cleanup() {
    let dir = tempfile::tempdir().unwrap();
    let d = dispatcher(&dir);
    let offer = Cell::new(None);
    let clear = || offer.set(None);
    let (old, old_guard) = d.register_poll(WORKER, Some(A), clear);
    d.publish(&old, || offer.set(Some(A)));
    let (new, guard) = d.register_poll(WORKER, Some(B), clear);
    assert!(!old.current());
    assert_eq!(offer.get(), None);
    d.publish(&new, || offer.set(Some(B)));
    assert!(!d.withdraw_poll(WORKER, A, clear));
    drop(old_guard);
    d.publish(&old, clear);
    assert_eq!(offer.get(), Some(B));
    assert!(new.current());
    // A background read still has a strong token when the handler exits.
    let reader = new.clone();
    drop(guard);
    assert!(!reader.current());
    assert_eq!(offer.get(), None);
    assert!(!d.withdraw_poll(WORKER, B, clear));
    assert!(d.lock().polls.is_empty());
}

fn demand() -> Arc<Demand> {
    Arc::new(Demand {
        worker_id: WORKER.into(),
        restricted: None,
        pilot_reviewer: None,
        trusted: false,
        filters: vec![],
        memory_cap_mb: 4096,
        idle_cap_mb: 4096,
        memory_class: None,
        active_leases: 1,
        slots: 4,
    })
}

// Keep the receiver alive so an attempted restore cannot be rejected merely
// because the HTTP handler dropped its end of the channel.
fn enqueue(d: &Dispatcher, poll: &Poll, demand: Arc<Demand>) -> oneshot::Receiver<Offer> {
    let (reply, rx) = oneshot::channel();
    let waiter = Waiter {
        poll: poll.clone(),
        probe: None,
        idle_member: None,
        demand,
        fresh: true,
        reply,
    };
    assert!(d.lock().waiting.insert(WORKER.into(), waiter).is_none());
    rx
}

#[test]
fn tagged_empty_claim_expires_without_clearing_or_renewing_its_formal_offer() {
    let dir = tempfile::tempdir().unwrap();
    let d = dispatcher(&dir);
    let expiry = Cell::new(None);
    let clear = || expiry.set(None);
    let (poll, guard) = d.register_poll(WORKER, Some(A), clear);
    let original = now_ms() + 30_000;
    d.publish(&poll, || expiry.set(Some(original)));
    let mut reply = enqueue(&d, &poll, demand());
    reply.close();
    assert!(reply.try_recv().is_err());
    guard.finish_empty();
    assert!(!poll.current());
    assert!(d.lock().waiting.is_empty());
    assert!(d.lock().polls.is_empty());
    assert!(!d.withdraw_poll(WORKER, A, clear));
    d.publish(&poll, clear);
    assert_eq!(expiry.get(), Some(original));
    let (_, _next) = d.register_poll(WORKER, Some(B), clear);
    assert_eq!(expiry.get(), None);
}

#[tokio::test]
async fn withdrawal_wakes_queued_and_taken_waiters_and_prevents_restore() {
    let dir = tempfile::tempdir().unwrap();
    let d = dispatcher(&dir);
    for (id, taken) in [(A, false), (B, true)] {
        let (poll, _guard) = d.register_poll(WORKER, Some(id), || {});
        let demand = demand();
        let mut reply = enqueue(&d, &poll, demand.clone());
        let wait = poll.cancelled();
        tokio::pin!(wait);
        tokio::select! {
            biased;
            _ = &mut wait => panic!("poll ended before withdrawal"),
            () = std::future::ready(()) => {}
        }
        let waiter = taken.then(|| d.lock().take(&demand).unwrap());
        assert!(d.withdraw_poll(WORKER, id, || {}));
        assert!(d.lock().waiting.is_empty());
        // A taken waiter still holds the reply sender. Notification alone
        // must end the long poll even while the store write is in flight.
        timeout(TICK, wait).await.unwrap();
        if let Some(waiter) = waiter {
            assert!(matches!(
                reply.try_recv(),
                Err(oneshot::error::TryRecvError::Empty)
            ));
            d.lock().restore(waiter);
            assert!(d.lock().waiting.is_empty());
        }
        assert!(matches!(
            reply.try_recv(),
            Err(oneshot::error::TryRecvError::Closed)
        ));
    }
}

#[test]
fn racing_withdrawal_and_handoff_have_exactly_one_winner() {
    let dir = tempfile::tempdir().unwrap();
    let d = dispatcher(&dir);
    let barrier = Barrier::new(2);
    for n in 1..=32 {
        let id = format!("{n:032x}");
        let (poll, _guard) = d.register_poll(WORKER, Some(&id), || {});
        std::thread::scope(|scope| {
            let delivery = scope.spawn(|| {
                barrier.wait();
                d.lock().handoff(WORKER, &poll)
            });
            barrier.wait();
            let withdrawn = d.withdraw_poll(WORKER, &id, || {});
            assert_ne!(delivery.join().unwrap(), withdrawn);
        });
        assert!(!d.withdraw_poll(WORKER, &id, || {}));
        assert!(!d.lock().handoff(WORKER, &poll));
    }
}

fn draft(store: &Store) -> ClaimFilter {
    use pmev_contract::edge_v2::NatType;
    use pmev_contract::pm_v1::{LeanPayload, Request};
    use pmev_contract::tier::MemoryTier;
    use pmev_store::{NewJob, WorkerProfile};

    let profile = WorkerProfile {
        worker_id: WORKER.into(),
        member_id: "member-a".into(),
        display_name: None,
        memory_tier: MemoryTier::T1_16G,
        total_ram_mb: 16_384,
        sandbox_cap_ram_mb: 4096,
        zram_cap_mb: 0,
        cpu_logical_cores: 4,
        nat_type: NatType::Cone,
        uplink_kbps: 10_000,
        isp_region_tag: "test".into(),
        iroh_node_id: None,
    };
    store.register_worker(profile, now_ms()).unwrap();
    let source = "theorem t : True := trivial";
    let payload = LeanPayload {
        request: Request {
            schema_version: 1,
            request_id: "job-a".into(),
            project_id: "project".into(),
            bench_id: "bench".into(),
            manifest_version: "one".into(),
            work_id: "work".into(),
            work_version: 1,
            delivery_id: "delivery".into(),
            capability: DRAFT_CAPABILITY.into(),
            environment_id: "env".into(),
            content_sha256: crate::edge_api::sha256_hex(source.as_bytes()),
        },
        source: source.into(),
        signatures: vec!["theorem t : True".into()],
        allowed_imports: None,
        required_modules: Default::default(),
        target_module: None,
        allow_sorry: false,
        submitter_member_id: Some("other".into()),
    };
    let job = NewJob {
        lane_id: "L1".into(),
        payload,
        request_envelope: None,
        schedule: Default::default(),
    };
    store.enqueue(job, now_ms()).unwrap();
    ClaimFilter {
        lane_id: "L1".into(),
        worker_id: WORKER.into(),
        capabilities: vec![DRAFT_CAPABILITY.into()],
        ip_prefix_16: "203.0".into(),
        environment_ids: vec!["env".into()],
        start_ttl_ms: 60_000,
        trusted: false,
        memory_cap_mb: 4096,
        request_id: Some("job-a".into()),
    }
}

#[tokio::test]
async fn only_undelivered_offers_are_given_back_and_a_later_poll_cannot_revoke_a_lease() {
    let dir = tempfile::tempdir().unwrap();
    let d = dispatcher(&dir);
    let filter = draft(&d.store);
    let claim = || d.offer(d.store.claim(filter.clone(), now_ms()).unwrap().unwrap());
    let active = || d.store.active_leases(WORKER, now_ms()).unwrap();
    let (first, _first_guard) = d.register_poll(WORKER, Some(A), || {});
    let undelivered = claim();
    assert!(d.withdraw_poll(WORKER, A, || {}));
    assert_eq!(active(), 1);
    let returned = d.wake.notified();
    assert!(!d
        .lock()
        .handoff(&undelivered.claimed.lease.worker_id, &first));
    drop(undelivered);
    timeout(Duration::from_secs(5), returned).await.unwrap();
    assert_eq!(active(), 0);

    let formal = Cell::new(false);
    let (second, guard) = d.register_poll(WORKER, Some(B), || formal.set(false));
    d.publish(&second, || formal.set(true));
    let delivered = claim();
    let lease = delivered.claimed.lease.lease_ref();
    {
        let mut queue = d.lock();
        assert!(queue.handoff(&delivered.claimed.lease.worker_id, &second));
        delivered.keep();
    }
    assert!(!d.withdraw_poll(WORKER, B, || panic!("already delivered")));
    drop(guard);
    assert!(!formal.get());
    let third = "11111111111111111111111111111111";
    let (_, _third_guard) = d.register_poll(WORKER, Some(third), || {});
    assert!(d.withdraw_poll(WORKER, third, || {}));
    assert_eq!(active(), 1);
    d.store.start(&lease, WORKER, 60_000, now_ms()).unwrap();
}
