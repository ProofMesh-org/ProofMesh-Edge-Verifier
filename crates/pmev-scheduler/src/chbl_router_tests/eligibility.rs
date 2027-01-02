#[test]
fn an_empty_eligibility_mask_skips_all_walks_without_consuming_a_slot() {
    let mut router = Router::default();
    add(&mut router, "available", T2, 1);
    let mut eligible = job(closure(1..3, 2));
    eligible.preferred_tier = T2;
    eligible.hold_until_ms = 200;
    let mut no_class = eligible.clone();
    no_class.classes = 0;
    let mut no_environment = eligible.clone();
    no_environment.environments = 0;
    no_environment.urgent = true;
    let before = router.stamp;
    for request in [&no_class, &no_environment] {
        assert_eq!(router.route(request, 100), Route::NoCapacity);
    }
    assert_eq!(router.stamp, before);
    let placed = router.route_all(&[no_class, no_environment, eligible], 100);
    assert_eq!(placed.len(), 1);
    assert_eq!(placed[0].0, 2);
    assert_eq!(placed[0].1.worker_id, "available");
    check_totals(&router);
}

#[test]
fn ineligible_nodes_are_never_chosen() {
    let mut r = Router::new();
    let c = closure(0..10, 100);
    for (id, tier) in [
        ("low", T1),
        ("own", T3),
        ("bad", T3),
        ("out", T3),
        ("gone", T3),
    ] {
        add(&mut r, id, tier, 1);
        cache(&mut r, id, 1, &c);
    }
    r.set_quarantined("bad", true);
    r.set_draining("gone", true);
    let mut j = job(c);
    j.min_tier = T2;
    j.submitter = Some("m-own".into());
    j.excluded_members = vec!["m-out".into()];
    assert_eq!(r.route(&j, 0), Route::NoCapacity);
    add(&mut r, "fresh", T4, 1);
    assert_eq!(chosen(&mut r, &j, u64::MAX), "fresh");
    j.trusted_only = true;
    assert_eq!(r.route(&j, u64::MAX), Route::NoCapacity);
    let spec = NodeSpec {
        worker_id: "center".into(),
        member_id: "m-center".into(),
        tier: T4,
        slots: 1,
        trusted: true,
    };
    r.register(spec, 0).unwrap();
    r.set_waiting("center", true);
    assert_eq!(chosen(&mut r, &j, u64::MAX), "center");
    j.submitter = None;
    assert!(placed(r.route(&j, u64::MAX)).submitter_unknown);
}

/// Every rule of `Store::claim` that the router can check, for both kinds of node.
#[test]
fn members_environments_and_limits_are_respected() {
    let c = closure(0..3, 1);
    let open = job(c.clone());
    let rejected = |trusted: bool, change: fn(&mut JobDemand)| {
        let mut r = Router::new();
        let spec = NodeSpec {
            worker_id: "w".into(),
            member_id: "Alice".into(),
            tier: T2,
            slots: 4,
            trusted,
        };
        r.register(spec, 0).unwrap();
        let offer = Offer {
            classes: 0b0110,
            memory_cap_mb: 4_096,
            memory_class: None,
            environments: 0b0011,
        };
        assert!(r.set_offer("w", offer));
        let mut j = open.clone();
        j.classes = 0b0100;
        j.environments = 0b0010;
        j.peak_ram_mb = 4_096;
        assert_eq!(chosen(&mut r, &j, u64::MAX), "w");
        change(&mut j);
        let route = r.route(&j, u64::MAX);
        assert_eq!(
            r.route_all(&[j], u64::MAX).is_empty(),
            route == Route::NoCapacity
        );
        route == Route::NoCapacity
    };
    for trusted in [false, true] {
        assert!(rejected(trusted, |j| j.classes = 0b1001));
        assert!(rejected(trusted, |j| j.peak_ram_mb = 4_097));
        assert!(rejected(trusted, |j| j.submitter = Some("aLICE".into())));
        assert!(rejected(trusted, |j| j.spent_members = vec!["alice".into()]));
        assert!(rejected(trusted, |j| j.environments = 0b0100));
        assert!(rejected(trusted, |j| j.environments = 0));
        assert!(rejected(trusted, |j| j.barred_workers = vec!["w".into()]));
        assert!(!rejected(trusted, |j| j.environments = 0b0001));
        // Only this list spares trusted nodes.
        let excluded = rejected(trusted, |j| j.excluded_members = vec!["ALICE".into()]);
        assert_eq!(excluded, !trusted);
    }
}

/// However long it has waited, a job nobody can run goes to nobody and holds up nothing.
#[test]
fn jobs_without_a_capable_node_do_not_block_the_others() {
    let mut r = Router::new();
    for i in 0..4 {
        add(&mut r, &format!("n{i}"), T1, 1);
        let offer = Offer {
            environments: 0b01,
            ..Offer::default()
        };
        assert!(r.set_offer(&format!("n{i}"), offer));
    }
    let mut jobs = Vec::new();
    for k in 0..100 {
        let mut stuck = job(closure(k..k + 1, 1));
        stuck.environments = 0b10;
        stuck.urgent = k % 2 == 0;
        jobs.push(stuck);
    }
    for k in 0..4 {
        let mut fine = job(closure(k..k + 1, 1));
        fine.environments = 0b01;
        fine.queued_at_ms = u64::MAX - 1;
        jobs.push(fine);
    }
    let mut placed: Vec<usize> = r
        .route_all(&jobs, u64::MAX)
        .into_iter()
        .map(|(index, _)| index)
        .collect();
    placed.sort_unstable();
    assert_eq!(placed, [100, 101, 102, 103]);
}

#[test]
fn grayscale_large_single_file_requires_16gib_budget_while_small_workers_skip_to_normal_jobs() {
    let mut r = Router::new();
    add(&mut r, "low-t1", T1, 1);
    assert!(r.set_offer(
        "low-t1",
        Offer {
            memory_cap_mb: 8_192,
            ..Offer::default()
        }
    ));
    add(&mut r, "tight-t2", T2, 1);
    assert!(r.set_offer(
        "tight-t2",
        Offer {
            memory_cap_mb: 12_288,
            ..Offer::default()
        }
    ));

    let mut large_6m = job(closure(0..4, 1));
    large_6m.apply_grayscale_single_file_guard("lean4:l1", 6 * 1024 * 1024);
    assert_eq!(large_6m.min_tier, T2);
    assert_eq!(large_6m.peak_ram_mb, 16_384);

    let mut normal_2m = job(closure(4..8, 1));
    normal_2m.peak_ram_mb = 3_072;
    normal_2m.apply_grayscale_single_file_guard("lean4:l1", 2 * 1024 * 1024);
    assert_eq!(normal_2m.min_tier, T1);
    assert_eq!(normal_2m.peak_ram_mb, 3_072);

    // Low-memory and <16 GiB workers skip the 6 MiB job at the head and claim the <=2 MiB job.
    let placed = r.route_all(&[large_6m.clone(), normal_2m], 100);
    assert_eq!(placed.len(), 1);
    assert_eq!(placed[0].0, 1);
    assert!(matches!(
        placed[0].1.worker_id.as_str(),
        "low-t1" | "tight-t2"
    ));

    // A high-memory worker (>= 16384 MiB, or unrestricted Offer::default() on T2+) claims the 6 MiB job.
    add(&mut r, "high-16g", T2, 1);
    assert!(r.set_offer(
        "high-16g",
        Offer {
            memory_cap_mb: 16_384,
            ..Offer::default()
        }
    ));
    assert_eq!(chosen(&mut r, &large_6m, 100), "high-16g");
    assert!(r.commit("high-16g"));

    let mut large_draft = job(closure(0..4, 1));
    large_draft.apply_grayscale_single_file_guard("lean4:l1-draft", 6 * 1024 * 1024);
    add(&mut r, "unrestricted-t3", T3, 1);
    assert_eq!(chosen(&mut r, &large_draft, u64::MAX), "unrestricted-t3");
}
