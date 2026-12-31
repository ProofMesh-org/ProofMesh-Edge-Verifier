use super::*;
use pmev_store::FormalPermit;

const LANE: &str = "L1";

fn business(member: &str) -> Need {
    Need {
        permit: None,
        class: None,
        idle: false,
        member: member.into(),
        worker: format!("business-{member}"),
        memory_cap_mb: 4096,
        requested: Instant::now(),
        checked: false,
        cursor: None,
        idle_pages: VecDeque::new(),
        idle_read: None,
    }
}

fn idle(member: &str) -> Need {
    Need {
        idle: true,
        worker: format!("idle-{member}"),
        memory_cap_mb: 2048,
        class: Some(MemoryClass::Split),
        ..business(member)
    }
}

fn audit(member: &str) -> Need {
    let worker = format!("audit-{member}");
    Need {
        permit: Some(FormalPermit {
            permit_id: "grant".into(),
            worker_id: worker.clone(),
            member_id: member.into(),
            generation: 1,
            scope: "test".into(),
            environment_id: "test".into(),
            expires_at_ms: now_ms() + 300_000,
        }),
        worker,
        class: Some(MemoryClass::Whole),
        ..business(member)
    }
}

#[test]
fn a_targeted_refill_pages_the_idle_offer_before_the_shared_queue_head() {
    struct EmptyChecker;
    impl TrustedChecker for EmptyChecker {
        fn environment_fingerprint(&self) -> String {
            "test".into()
        }
        fn check(&mut self, _: &EdgeTask) -> CheckVerdict {
            panic!("no signed sources in this store")
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), Default::default()).unwrap();
    let metrics = Arc::new(crate::metrics::Metrics::default());
    let mut desk = CanaryDesk::new(
        store,
        &[],
        Default::default(),
        metrics.clone(),
        metrics.capacity_reports(),
        Default::default(),
    );
    desk.lanes.push(Lane {
        id: LANE.into(),
        capability: "lean4:l1".into(),
        environment: "test".into(),
        supports_canaries: true,
    });
    desk.attach("test", Box::new(EmptyChecker));
    // An empty source page resets the selected cursor. Check which
    // offer actually reached SQLite, including the regular round after it.
    let cursor = Some((42, 1));
    for mut n in [business("b"), idle("a"), business("A")] {
        n.cursor = cursor;
        lock(&desk.formal_needs).record(LANE, n);
    }
    let page = |worker: &str| {
        let q = lock(&desk.formal_needs);
        q.0[LANE]
            .iter()
            .find(|n| n.worker == worker)
            .unwrap()
            .cursor
    };
    desk.restock_waiting();
    assert_eq!(page("idle-a"), None);
    assert_eq!(page("business-b"), cursor);
    assert_eq!(page("business-A"), cursor);
    desk.restock_all();
    assert_eq!(page("business-b"), None);
    assert_eq!(page("business-A"), cursor);
    desk.restock_all();
    assert_eq!(page("business-A"), None);
}

#[test]
fn targeted_rounds_rotate_only_live_idle_requests_and_preserve_ordinary_order() {
    let mut q = FormalNeeds::default();
    for n in [
        business("b"),
        audit("c"),
        idle("a"),
        business("d"),
        idle("e"),
    ] {
        q.record(LANE, n);
    }
    for _ in 0..4 {
        assert_eq!(q.next(LANE, true).unwrap().worker, "idle-a");
        q.record(LANE, idle("a"));
        assert_eq!(q.next(LANE, true).unwrap().worker, "idle-e");
    }
    for worker in ["business-b", "audit-c", "business-d", "idle-a", "idle-e"] {
        assert_eq!(q.next(LANE, false).unwrap().worker, worker);
    }
    for need in q.0.get_mut(LANE).unwrap().iter_mut().filter(|n| n.idle) {
        need.requested -= NEED_TTL;
    }
    assert!(q.next(LANE, true).is_none());
    assert_eq!(q.next(LANE, false).unwrap().worker, "business-b");
}

#[test]
fn one_member_keeps_separate_offers_and_cursors_across_purposes() {
    let mut q = FormalNeeds::default();
    for n in [idle("a"), business("A"), audit("A")] {
        q.record(LANE, n);
    }
    let mut first = q.next(LANE, true).unwrap();
    assert_eq!(first.worker, "idle-a");
    assert_eq!(first.memory_cap_mb, 2048);
    assert_eq!(first.class, Some(MemoryClass::Split));
    first.cursor = Some((7, 8));
    q.advance(LANE, &first);
    q.record(LANE, idle("a"));
    let normal = q.next(LANE, false).unwrap();
    assert_eq!(normal.worker, "business-A");
    assert_eq!(normal.cursor, None);
    let mut public = q.next(LANE, false).unwrap();
    assert_eq!(public.worker, "audit-A");
    assert_eq!(public.class, Some(MemoryClass::Whole));
    public.cursor = Some((9, 10));
    q.advance(LANE, &public);
    let mut renewed = audit("A");
    renewed.permit.as_mut().unwrap().expires_at_ms += 10_000;
    q.record(LANE, renewed);
    assert_eq!(q.next(LANE, true).unwrap().cursor, first.cursor);
    assert_eq!(q.next(LANE, false).unwrap().cursor, None);
    assert_eq!(q.next(LANE, false).unwrap().cursor, public.cursor);

    let mut replaced = audit("A");
    replaced.permit.as_mut().unwrap().generation += 1;
    q.record(LANE, replaced);
    q.advance(LANE, &public);
    q.record(
        LANE,
        Need {
            memory_cap_mb: 1024,
            ..idle("a")
        },
    );
    q.advance(LANE, &first);
    assert_eq!(q.next(LANE, true).unwrap().cursor, None);
    assert_eq!(q.next(LANE, false).unwrap().worker, "business-A");
    assert_eq!(q.next(LANE, false).unwrap().cursor, None);
    assert_eq!(q.waiting(LANE).len(), 3);
}

#[test]
fn alternating_idle_devices_keep_paging_without_buying_an_extra_turn() {
    let mut q = FormalNeeds::default();
    let a = idle("m");
    let b = Need {
        worker: "second".into(),
        memory_cap_mb: 4096,
        class: Some(MemoryClass::Whole),
        ..idle("M")
    };
    for i in 0..4 {
        for (device, job) in [(&a, 1), (&b, 2)] {
            q.record(LANE, device.clone());
            assert_eq!(q.waiting(LANE).len(), 1);
            let mut turn = q.next(LANE, true).unwrap();
            assert_eq!(turn.worker, device.worker);
            assert_eq!(turn.cursor, (i > 0).then_some((100 - i, job)));
            turn.cursor = Some((99 - i, job));
            q.advance(LANE, &turn);
        }
    }
    let mut changed = a;
    changed.memory_cap_mb = 1024;
    q.record(LANE, changed);
    assert_eq!(q.next(LANE, true).unwrap().cursor, None);
}

#[test]
fn three_idle_devices_resume_their_own_pages_in_one_member_slot() {
    let mut q = FormalNeeds::default();
    for round in 0..4 {
        for (worker, job) in [("first", 1), ("second", 2), ("third", 3)] {
            let mut request = idle("m");
            request.worker = worker.into();
            q.record(LANE, request);
            let offers = q.waiting(LANE);
            assert_eq!(offers.len(), 1);
            assert_eq!(offers[0].worker, worker);
            let mut turn = q.next(LANE, true).unwrap();
            assert_eq!(turn.worker, worker);
            assert_eq!(turn.cursor, (round > 0).then_some((100 - round, job)));
            turn.cursor = Some((99 - round, job));
            q.advance(LANE, &turn);
        }
    }
}

#[test]
fn a_late_page_only_updates_the_matching_device_until_its_idle_window_expires() {
    let mut q = FormalNeeds::default();
    let original = idle("a");
    let second = Need {
        worker: "other".into(),
        ..idle("a")
    };
    q.record(LANE, original.clone());
    let mut read = q.next(LANE, true).unwrap();
    q.record(LANE, idle("a"));
    q.record(LANE, second.clone());
    q.record(
        LANE,
        Need {
            worker: "third".into(),
            ..idle("a")
        },
    );
    read.cursor = Some((5, 9));
    q.advance(LANE, &read);
    assert_eq!(q.next(LANE, true).unwrap().cursor, None);
    q.record(LANE, original.clone());
    let mut last = q.next(LANE, true).unwrap();
    assert_eq!(last.cursor, read.cursor);
    q.record(LANE, second.clone());
    last.cursor = None;
    q.advance(LANE, &last);
    q.record(LANE, original.clone());
    let mut fresh = q.next(LANE, true).unwrap();
    assert_eq!(fresh.cursor, None);
    fresh.cursor = Some((4, 2));
    q.advance(LANE, &fresh);
    q.record(LANE, second);
    let active = q.0.get_mut(LANE).unwrap().front_mut().unwrap();
    active.idle_pages.back_mut().unwrap().requested -=
        Duration::from_millis(crate::internal_api::ONLINE_WINDOW_MS + 1);
    q.record(LANE, original);
    assert_eq!(q.next(LANE, true).unwrap().cursor, None);
}

#[test]
fn a_full_idle_history_keeps_hits_but_ignores_reads_from_evicted_devices() {
    let mut q = FormalNeeds::default();
    let device = |id: usize| Need {
        worker: id.to_string(),
        ..idle("m")
    };
    for id in 0..=IDLE_HISTORY {
        q.record(LANE, device(id));
        let mut turn = q.next(LANE, true).unwrap();
        turn.cursor = Some((10, id as i64));
        q.advance(LANE, &turn);
    }
    // Hitting the oldest entry at capacity must not evict its neighbor.
    q.record(LANE, device(0));
    let mut late = q.next(LANE, true).unwrap();
    assert_eq!(late.cursor, Some((10, 0)));
    for id in 1..=IDLE_HISTORY {
        q.record(LANE, device(id));
        assert_eq!(q.next(LANE, true).unwrap().cursor, Some((10, id as i64)));
    }
    // One new key evicts only device 0. Its old read cannot skip page one
    // when that same device joins again before the read completes.
    q.record(LANE, device(IDLE_HISTORY + 1));
    q.record(LANE, device(1));
    assert_eq!(q.next(LANE, true).unwrap().cursor, Some((10, 1)));
    q.record(LANE, device(0));
    late.cursor = Some((9, 0));
    q.advance(LANE, &late);
    assert_eq!(q.next(LANE, true).unwrap().cursor, None);
    assert_eq!(q.waiting(LANE).len(), 1);
}

#[test]
fn overflow_never_removes_a_member_with_an_unexamined_purpose() {
    let mut q = FormalNeeds::default();
    for i in 0..WAITING_MEMBERS {
        let id = i.to_string();
        q.record(LANE, idle(&id));
        q.record(LANE, business(&id));
        q.record(LANE, audit(&id));
    }
    assert_eq!(q.waiting(LANE).len(), 3 * WAITING_MEMBERS);
    assert_eq!(q.next(LANE, true).unwrap().worker, "idle-0");
    q.record(LANE, idle("extra"));
    assert_eq!(q.next(LANE, false).unwrap().worker, "business-0");
    assert_eq!(q.next(LANE, false).unwrap().worker, "audit-0");
    q.record(LANE, idle("extra"));
    let offers = q.waiting(LANE);
    assert_eq!(offers.len(), 3 * (WAITING_MEMBERS - 1) + 1);
    assert!(!offers.iter().any(|o| o.worker.ends_with("-0")));
    assert_eq!(offers.last().unwrap().worker, "idle-extra");
}

#[test]
fn stale_and_expired_hints_cannot_suppress_a_fresh_offer() {
    let mut q = FormalNeeds::default();
    let mut expired = audit("a");
    expired.permit.as_mut().unwrap().expires_at_ms = now_ms();
    q.record(LANE, expired);
    q.record(LANE, idle("a"));
    q.record(LANE, business("A"));
    q.record(LANE, audit("b"));
    let age = Duration::from_millis(crate::internal_api::ONLINE_WINDOW_MS + 1);
    for n in q.0.get_mut(LANE).unwrap() {
        n.requested -= age;
        if let Some(p) = &mut n.permit {
            p.expires_at_ms = now_ms();
        }
    }
    assert!(q.next(LANE, true).is_none());
    assert_eq!(q.waiting(LANE).len(), 1);
    assert_eq!(q.next(LANE, false).unwrap().worker, "business-A");
}
