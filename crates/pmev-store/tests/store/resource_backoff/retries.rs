#[test]
fn legacy_retry_burst_counts_real_leases_not_refunded_attempts() {
    let f = Fixture::new();
    let now = T0 + 10;
    let mut edge = filter("b");
    let mut center = trusted("a");
    for offer in [&mut edge, &mut center] {
        offer.memory_cap_mb = 12_288;
        f.store
            .register_worker(profile(&offer.worker_id, MemoryTier::T4_128G), T0)
            .unwrap();
    }
    let run = |offer: &ClaimFilter, start| {
        f.store
            .claim_and_start(offer.clone(), TTL, start)
            .unwrap()
            .unwrap()
            .lease
    };
    for (i, id) in ["first", "second"].into_iter().enumerate() {
        let start = T0 + i as u64 * 5;
        f.store.enqueue(same(id), start).unwrap();
        // Flat legacy scheduler decisions, including a center that only
        // became available after the initial edge report.
        let retry = || oom(Some(MemoryTier::T1_16G));
        let b = run(&edge, start);
        f.submit(&b, retry(), start + 1).unwrap();
        let a = run(&center, start + 2);
        assert_eq!(f.submit(&a, retry(), start + 3).unwrap(), END);
        settle_limit(&f, &a, start + 4);
        assert_eq!(f.attempts(id), 1);
        assert_eq!(f.store.lease_history(LANE, id).unwrap().len(), 2);
    }
    for i in 2..230 {
        f.store.enqueue(same(&format!("shadow-{i}")), now).unwrap();
    }
    let mut page = f.store.waiting_jobs(LANE, None, 256, now).unwrap();
    assert_eq!(page.len(), 228);
    f.store
        .mark_resource_backoffs(&mut page, &[("a", 12_288), ("b", 12_288)], now)
        .unwrap();
    assert!(page.iter().all(|j| j.backing_off.len() == 2));
    assert!(f
        .store
        .claim_and_start(center.clone(), TTL, now)
        .unwrap()
        .is_none());
    assert!(f.store.claim(edge, now).unwrap().is_none());
    let actual: u32 = f
        .sql()
        .query_row("SELECT count(*) FROM job_leases", [], |r| r.get(0))
        .unwrap();
    assert_eq!(actual, 4);
    center.memory_cap_mb += 1;
    let larger = run(&center, now);
    assert_eq!(
        (larger.request_id.as_str(), larger.attempt),
        ("shadow-2", 1)
    );
}

#[test]
fn mixed_versions_cool_only_the_confirmed_edge_and_preserve_upgrades() {
    let f = Fixture::new();
    for (worker, version) in [("a", "0.4.0"), ("b", "0.2.0"), ("c", "0.2.0")] {
        f.store
            .touch_worker_with_version(worker, Some(version), T0, 0)
            .unwrap();
    }
    for (i, id) in ["first", "second"].into_iter().enumerate() {
        let now = T0 + i as u64 * 10;
        f.store.enqueue(same(id), now).unwrap();
        let edge = f.run("b", now);
        f.submit(&edge, oom(Some(MemoryTier::T1_16G)), now + 1)
            .unwrap();
        let center = f.run_trusted("a", now + 2);
        assert_eq!(f.submit(&center, limited(), now + 3).unwrap(), END);
        settle_limit(&f, &center, now + 4);
    }
    let f = f.reopen();
    let now = T0 + 20;
    f.store.enqueue(same("repeat"), now).unwrap();
    let mut page = f.store.waiting_jobs(LANE, None, 10, now).unwrap();
    f.store
        .mark_resource_backoffs(&mut page, &[("b", 4096), ("c", 4096)], now)
        .unwrap();
    assert_eq!(page[0].backing_off, ["b"]);
    assert!(f.try_claim("b", now).is_none());
    assert!(f
        .store
        .claim_and_start(trusted("a"), TTL, now)
        .unwrap()
        .is_none());
    assert!(eligible(&f, "repeat", filter("c"), now));
    let mut larger = filter("b");
    larger.memory_cap_mb += 1;
    assert!(eligible(&f, "repeat", larger, now));
    assert!(!eligible(&f, "repeat", filter("b"), T0 + WINDOW));
    assert!(eligible(&f, "repeat", filter("b"), T0 + WINDOW + 1));
    f.store
        .touch_worker_with_version("b", Some("0.4.1"), now, 0)
        .unwrap();
    assert_eq!(f.run("b", now).request_id, "repeat");
}
