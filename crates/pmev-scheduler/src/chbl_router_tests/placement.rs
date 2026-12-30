#[test]
fn a_batch_gives_each_node_one_job_and_balances() {
    let mut r = Router::new();
    for i in 0..10 {
        add(&mut r, &format!("n{i}"), T1, 4);
    }
    let jobs: Vec<_> = (0..25).map(|k| job(closure(k * 9..k * 9 + 9, 1))).collect();
    let placed = r.route_all(&jobs, u64::MAX);
    let order: Vec<usize> = placed.iter().map(|(i, _)| *i).collect();
    assert_eq!(order, (0..10).collect::<Vec<_>>());
    let workers: std::collections::HashSet<_> = placed.iter().map(|(_, p)| &p.worker_id).collect();
    assert_eq!(workers.len(), 10);
    assert!(r.route_all(&jobs, u64::MAX).is_empty());
    r.clear_waiting();
    r.set_offer("n3", Offer::default());
    check_totals(&r);
    assert_eq!(r.route_all(&jobs, u64::MAX)[0].1.worker_id, "n3");
}

#[test]
fn smaller_tier_is_preferred_until_the_data_saving_is_large() {
    let mut r = Router::new();
    add(&mut r, "small", T1, 1);
    add(&mut r, "large", T4, 1);
    let c = closure(0..10, 10);
    cache(&mut r, "large", 1, &c);
    // 100 MiB saved against three extra tiers.
    assert_eq!(chosen(&mut r, &job(c), 0), "small");
    let c = closure(0..10, 100);
    cache(&mut r, "large", 2, &c);
    let p = placed(r.route(&job(c), 0));
    assert_eq!((p.worker_id.as_str(), p.missing_bytes), ("large", 0));
}

/// After one report of too little memory, see decision D35.
#[test]
fn a_preferred_tier_is_tried_first_but_binds_nobody() {
    let mut r = Router::new();
    add(&mut r, "small", T1, 1);
    add(&mut r, "large", T3, 1);
    let j = JobDemand {
        preferred_tier: T2,
        hold_until_ms: 30_000,
        ..job(closure(0..4, 100))
    };
    // The saved download does not outweigh another run out of memory.
    cache(&mut r, "small", 1, &j.closure);
    assert_eq!(chosen(&mut r, &j, 0), "large");
    // Online, but not asking for work: wait a little.
    r.set_waiting("large", false);
    assert_eq!(r.route(&j, 29_999), Route::NoCapacity);
    assert_eq!(chosen(&mut r, &j, 30_000), "small");
    // A larger node that may not run the job is no reason to wait.
    let excluded = JobDemand {
        excluded_members: vec!["m-large".into()],
        ..j.clone()
    };
    assert_eq!(chosen(&mut r, &excluded, 0), "small");
    r.remove("large");
    assert_eq!(chosen(&mut r, &j, 0), "small");
}

#[test]
fn bounded_load_holds_for_a_single_hot_closure() {
    let mut r = Router::new();
    let c = closure(0..10, 100);
    for i in 0..40 {
        add(&mut r, &format!("n{i}"), T1, 16);
    }
    // Only one node has the data, so affinity alone would send everything there.
    cache(&mut r, "n0", 1, &c);
    let j = job(c);
    for placed_so_far in 1..=400u64 {
        let id = chosen(&mut r, &j, u64::MAX);
        r.commit(&id);
        r.set_waiting(&id, true);
        let max = r.nodes.iter().flatten().map(|n| n.in_flight).max().unwrap();
        let bound = (1.25 * placed_so_far as f64 / 40.0).ceil() as u32;
        assert!(max <= bound, "{max} > {bound} after {placed_so_far}");
        check_totals(&r);
    }
}

#[test]
fn fresh_jobs_wait_briefly_for_the_node_with_the_data() {
    let mut r = Router::new();
    let c = closure(0..10, 100);
    add(&mut r, "warm", T1, 1);
    add(&mut r, "cold", T1, 1);
    cache(&mut r, "warm", 1, &c);
    r.commit("warm");
    let mut j = job(c);
    j.queued_at_ms = 1_000;
    assert_eq!(
        r.route(&j, 1_000 + AFFINITY_PATIENCE_MS - 1),
        Route::Deferred
    );
    // A clock that runs backwards must not panic.
    assert_eq!(r.route(&j, 0), Route::Deferred);
    assert_eq!(chosen(&mut r, &j, 1_000 + AFFINITY_PATIENCE_MS), "cold");
    j.urgent = true;
    assert_eq!(chosen(&mut r, &j, 1_000), "cold");
}

#[test]
fn one_free_node_among_many_busy_ones_is_found() {
    let mut r = Router::new();
    for i in 0..500 {
        add(&mut r, &format!("n{i}"), T1, 1);
        if i != 321 {
            r.commit(&format!("n{i}"));
        }
    }
    for k in 0..50 {
        let j = job(closure(k * 10..k * 10 + 10, 1));
        assert_eq!(chosen(&mut r, &j, 0), "n321");
    }
}

#[test]
fn unplaceable_jobs_do_not_block_the_queue() {
    let mut r = Router::new();
    add(&mut r, "a", T1, 1);
    let mut heavy = job(closure(0..5, 1));
    heavy.min_tier = T4;
    let mut jobs = vec![heavy; 200];
    jobs.push(job(closure(0..5, 1)));
    let placed = r.route_all(&jobs, 20);
    assert_eq!(placed.len(), 1);
    assert_eq!((placed[0].0, placed[0].1.worker_id.as_str()), (200, "a"));
    // The placement took the only slot.
    assert!(r.route_all(&jobs, u64::MAX).is_empty());
}

#[test]
fn urgent_jobs_go_first_without_starving_the_rest() {
    let mut r = Router::new();
    add(&mut r, "a", T1, 1);
    let first = job(closure(0..5, 1));
    let second = job(closure(5..9, 1));
    let mut glue = job(closure(0..5, 1));
    glue.urgent = true;
    glue.queued_at_ms = 100;
    let jobs = [first, second, glue];
    let picks: Vec<usize> = (0..16)
        .map(|_| {
            r.release("a");
            r.set_waiting("a", true);
            let placed = r.route_all(&jobs, 20_000);
            assert_eq!(placed.len(), 1);
            placed[0].0
        })
        .collect();
    assert_eq!(picks, [2, 2, 2, 2, 2, 2, 2, 0, 2, 2, 2, 2, 2, 2, 2, 0]);
}
