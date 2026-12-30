#[test]
fn registration_limits_and_removal_keep_state_consistent() {
    let mut r = Router::new();
    let spec = |slots| NodeSpec {
        worker_id: "a".into(),
        member_id: "m".into(),
        tier: T2,
        slots,
        trusted: true,
    };
    assert_eq!(r.register(spec(0), 0), Err(RouterError::InvalidSlots));
    assert_eq!(
        r.register(spec(MAX_SLOTS + 1), 0),
        Err(RouterError::InvalidSlots)
    );
    r.register(spec(1), 0).unwrap();
    assert_eq!(r.register(spec(1), 0), Err(RouterError::DuplicateWorker));
    add(&mut r, "b", T4, 2);
    r.set_in_flight("b", u32::MAX);
    r.release("a");
    r.touch("b", 100);
    check_totals(&r);
    assert_eq!(r.evict_stale(100, 50), ["a"]);
    assert!(!r.remove("a") && !r.commit("a") && r.digest("a").is_none());
    check_totals(&r);
    // The freed index is reused without inheriting ring points or state.
    add(&mut r, "c", T1, 1);
    assert_eq!(r.rings.each_ref().map(Vec::len), [128, 64, 64, 64]);
    assert_eq!(chosen(&mut r, &job(closure(0..3, 1)), 0), "c");
    r.remove("b");
    r.remove("c");
    assert!(r.is_empty() && r.rings.iter().all(Vec::is_empty));
    assert_eq!(r.route(&job(closure(0..3, 1)), 0), Route::NoCapacity);
    check_totals(&r);
}

#[test]
fn batched_joins_and_expiry_preserve_clockwise_placement() {
    let mut lazy = Router::new();
    let mut eager = Router::new();
    for wave in 0..3 {
        for n in 0..96 {
            let id = format!("node-{wave}-{n}");
            for router in [&mut lazy, &mut eager] {
                add(router, &id, MemoryTier::ALL[n % 4], 2);
                if n % 3 == 0 {
                    router.touch(&id, 100);
                }
            }
            for ring in &mut eager.rings {
                ring.sort_unstable();
            }
            eager.unsorted.fill(false);
        }
        let expired = lazy.evict_stale(100, 50);
        assert_eq!(expired.len(), 64);
        for id in expired {
            assert!(eager.remove(&id));
        }
        check_totals(&lazy);
        for tier in MemoryTier::ALL.into_iter().rev() {
            for k in 0..32 {
                let request = JobDemand {
                    min_tier: tier,
                    preferred_tier: tier,
                    ..job(closure(k..k + 4, 1))
                };
                let expected = placed(eager.route(&request, 101));
                assert_eq!(placed(lazy.route(&request, 101)), expected);
            }
            let t = tier_index(tier);
            assert!(!lazy.unsorted[t]);
            assert_eq!(lazy.rings[t], eager.rings[t]);
        }
    }
}

#[test]
fn random_operations_never_panic_or_drift() {
    let mut r = Router::new();
    let tiers = MemoryTier::ALL;
    let mut x = 42;
    let mut rnd = |n: u64| {
        x = mix64(x);
        x % n
    };
    for now in 0..20_000 {
        let id = format!("n{}", rnd(30));
        match rnd(10) {
            0 => {
                let spec = NodeSpec {
                    worker_id: id.clone(),
                    member_id: format!("m{}", rnd(10)),
                    tier: tiers[rnd(4) as usize],
                    slots: 1 + rnd(4) as u32,
                    trusted: rnd(5) == 0,
                };
                let _ = r.register(spec, now);
            }
            1 => {
                r.remove(&id);
            }
            2 => {
                r.set_quarantined(&id, rnd(3) == 0);
            }
            3 => {
                r.release(&id);
            }
            4 => {
                r.set_draining(&id, rnd(3) == 0);
            }
            5 | 6 => {
                r.set_waiting(&id, true);
            }
            _ => {
                let k = rnd(50);
                let mut j = job(closure(k..k + 5, 10));
                j.min_tier = tiers[rnd(4) as usize];
                j.trusted_only = rnd(4) == 0;
                j.submitter = Some(format!("m{}", rnd(10)));
                match r.route(&j, u64::MAX) {
                    Route::Assigned(p) => {
                        let node = r.node(r.index[&p.worker_id]).unwrap();
                        assert!(node.ready() && node.allowed(&j));
                        r.commit(&p.worker_id);
                    }
                    // Work-conserving: nothing suitable was free.
                    _ => assert!(!r.nodes.iter().flatten().any(|n| n.ready() && n.allowed(&j))),
                }
            }
        }
        check_totals(&r);
    }
}
