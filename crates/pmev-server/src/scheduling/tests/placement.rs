#[test]
fn jobs_go_where_their_packs_are() {
    let rig = Rig::new();
    let (a, b) = (node(1, T1), node(2, T1));
    for (node, byte) in [(&a, 1), (&b, 2)] {
        rig.join(node);
        let root = [byte; 32];
        rig.holds(node, &[digest_key(&root)]);
    }
    for round in 0..10 {
        let (for_a, for_b) = (format!("a-{round}"), format!("b-{round}"));
        rig.leaf(&for_b, "env-b");
        rig.leaf(&for_a, "env-a");
        let mut picks = rig.plan(&[&a, &b]);
        picks.sort();
        assert_eq!(
            picks,
            [
                (a.worker_id.clone(), for_a.clone()),
                (b.worker_id.clone(), for_b.clone())
            ]
        );
        for (node, id) in [(&a, for_a), (&b, for_b)] {
            assert!(rig.claim(node, &id).is_some());
        }
        rig.wait(1_000);
    }
}

#[test]
fn jobs_without_a_node_for_their_toolchain_hold_up_nobody() {
    let rig = Rig::new();
    let node_a = node(1, T1).only("env-a");
    rig.join(&node_a);
    // Older, urgent, and more than one plan reads.
    for i in 0..2_000 {
        let urgent = JobSchedule {
            priority: 100,
            ..JobSchedule::default()
        };
        rig.enqueue(&format!("b-{i}"), "env-b", "member-submitter", urgent);
    }
    rig.wait(HOUR);
    for i in 0..3 {
        rig.leaf(&format!("a-{i}"), "env-a");
    }
    let mut done = Vec::new();
    for _ in 0..12 {
        for (worker, id) in rig.plan(&[&node_a]) {
            assert_eq!(worker, node_a.worker_id);
            assert!(id.starts_with("a-"), "{id} needs another toolchain");
            assert!(rig.claim(&node_a, &id).is_some());
            done.push(id);
        }
        rig.wait(1_000);
    }
    done.sort();
    assert_eq!(done, ["a-0", "a-1", "a-2"]);
    // The store would not have given them out either.
    assert!(rig.claim(&node_a, "b-0").is_none());
    // They run as soon as somebody can.
    let node_b = node(2, T1).only("env-b");
    rig.join(&node_b);
    let picks = rig.plan(&[&node_a, &node_b]);
    assert_eq!(picks, [(node_b.worker_id.clone(), "b-0".into())]);
}

#[test]
fn only_a_large_enough_machine_of_the_center_counts_as_the_center() {
    let rig = Rig::new();
    let member = node(1, T4);
    let center = Node {
        trusted: true,
        ..node(2, T2).only("env-a")
    };
    rig.join(&member);
    rig.join(&center);
    rig.plan(&[&member]);
    assert!(!rig.scheduler.center_can_run("env-a", T1));
    rig.plan(&[&center]);
    assert!(rig.scheduler.center_can_run("env-a", T2));
    assert!(!rig.scheduler.center_can_run("env-a", T4));
    assert!(!rig.scheduler.center_can_run("env-b", T1));
    // Gone for a while.
    rig.wait(HOUR);
    rig.plan(&[&member]);
    assert!(!rig.scheduler.center_can_run("env-a", T1));
}

#[test]
fn nobody_gets_a_job_of_their_own() {
    let rig = Rig::new();
    let own = node(1, T1);
    // Another machine of the same member, and even one of the center.
    let second = Node {
        member_id: "MEMBER-1".into(),
        trusted: true,
        ..node(2, T1)
    };
    let other = node(3, T1);
    for node in [&own, &second, &other] {
        rig.join(node);
    }
    rig.enqueue("r1", "env-a", "member-1", JobSchedule::default());
    for _ in 0..5 {
        assert_eq!(rig.plan(&[&own, &second]), []);
        rig.wait(HOUR);
    }
    assert_eq!(
        rig.plan(&[&own, &second, &other]),
        [(other.worker_id.clone(), "r1".into())]
    );
}

#[test]
fn refused_picks_go_to_somebody_else_first() {
    let rig = Rig::new();
    let (a, b) = (node(1, T1), node(2, T1));
    rig.join(&a);
    rig.join(&b);
    rig.leaf("r1", "env-a");
    let (worker_id, request_id) = rig.plan(&[&a, &b]).remove(0);
    let first = if worker_id == a.worker_id { &a } else { &b };
    rig.scheduler.refused(&Pick {
        worker_id: worker_id.clone(),
        lane_id: LANE.into(),
        request_id,
        is_draft: false,
        backfill_until_ms: None,
        exact_fit: true,
    });
    assert_eq!(rig.plan(&[first]), []);
    assert_ne!(rig.plan(&[&a, &b])[0].0, worker_id);
    rig.wait(REFUSAL_MS);
    assert_eq!(rig.plan(&[first]).len(), 1);
}

#[test]
fn malformed_cache_reports_do_no_harm() {
    let rig = Rig::new();
    let a = node(1, T1);
    // Not registered yet.
    assert_eq!(rig.holds(&a, &[1]), Advice::default());
    rig.join(&a);
    assert!(!rig.holds(&a, &[1]).need_baseline);
    let b = node(2, T1);
    rig.join(&b);
    let mut state = rig.scheduler.state();
    let record = rig.store.worker(&b.worker_id).unwrap().unwrap();
    state.admit(&record, false, rig.now());
    for filter_b64 in [String::new(), "!".into(), STANDARD.encode([0xff; 64])] {
        let report = CacheReport {
            incarnation: 1,
            delta_seq: 0,
            delta_added: Vec::new(),
            delta_evicted: Vec::new(),
            baseline: Some(BaselineDigest {
                generation: 1,
                covers_seq: 0,
                filter_b64,
            }),
        };
        state.absorb(&b.worker_id, &report);
        assert!(state.router.wants_baseline(&b.worker_id));
    }
}

#[test]
fn runtime_key_tracks_toolchains_and_pack_contents_not_urls() {
    use crate::app::resource_runtime;
    let mut envs = environments();
    let base = resource_runtime(&envs);
    envs.get_mut("env-a").unwrap().base_packs[0]
        .r2_url
        .push_str("?updated");
    assert_eq!(resource_runtime(&envs), base);
    envs.get_mut("env-a").unwrap().toolchain.push_str("-new");
    let changed = resource_runtime(&envs);
    assert_ne!(changed, base);
    envs.get_mut("env-a")
        .unwrap()
        .extension_packs
        .push(pack(4, 100));
    assert_ne!(resource_runtime(&envs), changed);
}

#[test]
fn tier_fit_is_soft_and_age_beats_both_affinity_and_recent_usage() {
    let rig = Rig::new();
    let high = node(1, MemoryTier::T3_64G);
    let low = node(2, T1);
    rig.join(&high);
    rig.join(&low);
    let first = || rig.plan(&[&high]).remove(0).1;
    rig.enqueue("light", "env-a", "busy", JobSchedule::default());
    assert_eq!(first(), "light");
    rig.wait(1_000);
    rig.enqueue(
        "medium",
        "env-a",
        "other",
        JobSchedule {
            min_memory_tier: T2,
            ..JobSchedule::default()
        },
    );
    assert_eq!(first(), "medium");
    rig.enqueue(
        "heavy",
        "env-a",
        "other",
        JobSchedule {
            min_memory_tier: high.tier,
            ..JobSchedule::default()
        },
    );
    assert_eq!(first(), "heavy");
    let mut picks = rig.plan(&[&low, &high]);
    picks.sort();
    assert_eq!(
        picks,
        [
            (high.worker_id.clone(), "heavy".into()),
            (low.worker_id.clone(), "light".into())
        ]
    );

    let rig = Rig::new();
    rig.join(&high);
    rig.enqueue("old", "env-a", "busy", JobSchedule::default());
    rig.wait(300_000);
    for _ in 0..50 {
        rig.scheduler.state().policy.record(Some("BUSY"), rig.now());
    }
    rig.enqueue(
        "fresh",
        "env-a",
        "quiet",
        JobSchedule {
            min_memory_tier: high.tier,
            ..JobSchedule::default()
        },
    );
    assert_eq!(rig.plan(&[&high])[0].1, "old");
    rig.wait(600_000);
    rig.holds(&high, &[7]);
    assert_eq!(rig.plan(&[&high])[0].1, "old");
}

#[test]
fn reservations_ignore_ineligible_work_and_do_not_slide_on_renewal() {
    let rig = Rig::new();
    let worker = Node {
        memory_cap_mb: 4096,
        ..node(1, T2).only("env-a")
    };
    rig.join(&worker);
    let light = |timeout_secs| JobSchedule {
        timeout_secs,
        est_peak_ram_mb: 3072,
        ..JobSchedule::default()
    };
    rig.enqueue("running", "env-a", "other", light(90));
    let running = rig.claim(&worker, "running").unwrap().lease.lease_ref();
    rig.store
        .start(&running, &worker.worker_id, 90_000, rig.now())
        .unwrap();
    let offer = Demand {
        restricted: None,
        pilot_reviewer: None,
        worker_id: worker.worker_id.clone(),
        trusted: false,
        filters: vec![worker.filter()],
        memory_cap_mb: worker.memory_cap_mb,
        idle_cap_mb: 8192,
        memory_class: Some(MemoryClass::Split),
        active_leases: 1,
        slots: 4,
    };
    let plan = || {
        rig.scheduler
            .plan(&[Seeker {
                demand: &offer,
                active_leases: 1,
                slots: 4,
            }])
            .unwrap()
    };
    let heavy = JobSchedule {
        min_memory_tier: T2,
        est_peak_ram_mb: 8192,
        ..JobSchedule::default()
    };
    rig.enqueue("own", "env-a", "MEMBER-1", heavy.clone());
    rig.enqueue("wrong-env", "env-b", "author", heavy.clone());
    rig.enqueue(
        "too-large",
        "env-a",
        "author",
        JobSchedule {
            min_memory_tier: T4,
            ..heavy.clone()
        },
    );
    rig.enqueue("long", "env-a", "author", light(180));
    assert_eq!(plan()[0].request_id, "long");
    rig.enqueue("head", "env-a", "author", heavy);
    assert!(plan().is_empty());
    rig.enqueue("short", "env-a", "author", light(30));
    let picks = plan();
    assert_eq!(picks[0].request_id, "short");
    assert_eq!(picks[0].backfill_until_ms, Some(rig.now() + 90_000));
    rig.wait(60_001);
    rig.store
        .renew(&running, &worker.worker_id, 90_000, rig.now())
        .unwrap();
    assert!(plan().is_empty());
    assert_eq!(
        rig.scheduler.metrics.scheduler_backfill_reservations.get(),
        1
    );
    assert_eq!(rig.scheduler.metrics.scheduler_backfill_dispatches.get(), 0);
}

#[test]
fn a_drained_split_poll_keeps_its_guard_against_draft_probes() {
    let rig = Rig::new();
    let worker = Node {
        memory_cap_mb: 4096,
        ..node(1, T2).only("env-a")
    };
    rig.join(&worker);
    rig.enqueue(
        "running",
        "env-a",
        "author",
        JobSchedule {
            timeout_secs: 90,
            est_peak_ram_mb: 3072,
            ..Default::default()
        },
    );
    let running = rig.claim(&worker, "running").unwrap().lease.lease_ref();
    rig.enqueue(
        "head",
        "env-a",
        "author",
        JobSchedule {
            min_memory_tier: T2,
            est_peak_ram_mb: 8192,
            ..Default::default()
        },
    );
    let split = Demand {
        restricted: None,
        pilot_reviewer: None,
        worker_id: worker.worker_id.clone(),
        trusted: false,
        filters: vec![worker.filter()],
        memory_cap_mb: 4096,
        idle_cap_mb: 8192,
        memory_class: Some(MemoryClass::Split),
        active_leases: 1,
        slots: 4,
    };
    let plan = |demand: &Demand| {
        rig.scheduler
            .plan(&[Seeker {
                demand,
                active_leases: demand.active_leases,
                slots: demand.slots,
            }])
            .unwrap()
    };
    assert!(plan(&split).is_empty());
    assert!(rig.scheduler.reserved(&split));
    rig.store
        .give_back(&running, &worker.worker_id, 60_000, rig.now())
        .unwrap();
    let idle = Demand {
        active_leases: 0,
        ..split
    };
    assert!(plan(&idle).is_empty());
    assert!(rig.scheduler.reserved(&idle));
    // A draft-only renewal strips the last business filter. There is no
    // subsequent placement call that can release a stale split reservation.
    let renewal = Demand {
        filters: vec![],
        ..idle.clone()
    };
    assert!(!rig.scheduler.reserved(&renewal));
    // A concurrent mixed poll must still protect the actual head.
    assert!(rig.scheduler.reserved(&idle));
    let whole = Demand {
        memory_class: Some(MemoryClass::Whole),
        memory_cap_mb: 8192,
        filters: vec![ClaimFilter {
            memory_cap_mb: 8192,
            ..worker.filter()
        }],
        ..idle
    };
    assert_eq!(plan(&whole)[0].request_id, "head");
    assert!(!rig.scheduler.reserved(&whole));
}
