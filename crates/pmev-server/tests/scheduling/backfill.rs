#[tokio::test(flavor = "multi_thread")]
async fn backfill_drains_for_a_whole_tier_two_claim_and_exports_counters() {
    let rig = rig().await;
    let big = rig.node("big", T2).await;
    let split = MemoryClass::Split;
    let light = |timeout_secs| JobSchedule {
        timeout_secs,
        est_peak_ram_mb: 3_072,
        ..JobSchedule::default()
    };
    rig.enqueue("running", "owner", light(90));
    let running = big.claim_class(split).await.unwrap();
    rig.store
        .renew(
            &running.lease_ref(),
            &big.worker_id,
            90_000,
            running.acquired_at_ms,
        )
        .unwrap();
    rig.enqueue("long", "owner", light(180));
    rig.enqueue(
        "heavy",
        "owner",
        JobSchedule {
            min_memory_tier: T2,
            est_peak_ram_mb: 12_288,
            ..JobSchedule::default()
        },
    );
    rig.enqueue("short", "owner", light(30));
    let short = big.claim_class(split).await.unwrap();
    assert_eq!(short.request_id, "short");
    assert_eq!(big.claim_class(split).await, None);
    // An incapable node can take the long job immediately.
    let small = rig.node("small", T1).await;
    assert_eq!(small.claim_class(split).await.unwrap().request_id, "long");
    for lease in [running, short] {
        rig.store
            .give_back(&lease.lease_ref(), &big.worker_id, 60_000, now_ms())
            .unwrap();
    }
    let heavy = big.claim_class(MemoryClass::Whole).await.unwrap();
    assert_eq!(heavy.request_id, "heavy");
    let mut metrics = String::new();
    rig.metrics.render(&mut metrics);
    for (counter, count) in [
        ("backfill_dispatches", 1),
        ("backfill_reservations", 1),
        ("best_fit_hits", 2),
    ] {
        assert!(metrics.contains(&format!("# TYPE pmev_scheduler_{counter}_total counter\n")));
        assert!(metrics.contains(&format!("pmev_scheduler_{counter}_total {count}\n")));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn fair_share_prefers_a_quiet_member_and_keeps_all_legacy_slots_busy() {
    let rig = rig().await;
    let worker = rig.node("multi", T2).await;
    for i in 0..20 {
        rig.enqueue(&format!("flood-{i}"), "Flood", JobSchedule::default());
    }
    assert_eq!(worker.takes(2).await.as_deref(), Some("flood-0"));
    rig.enqueue("quiet", "other", JobSchedule::default());
    assert_eq!(worker.takes(2).await.as_deref(), Some("quiet"));
    for _ in 2..16 {
        assert!(worker.takes(2).await.unwrap().starts_with("flood-"));
    }
    assert_eq!(
        rig.store
            .active_leases(&worker.worker_id, now_ms())
            .unwrap(),
        16
    );
    assert_eq!(worker.takes(1).await, None);
}

#[tokio::test(flavor = "multi_thread")]
async fn host_backfill_uses_the_execution_budget_across_edge_renewals() {
    let rig = rig().await;
    let mut env = vars(rig.dir.path());
    env.insert("PM_VERIFY_LARGE_LEAF_TIMEOUT_SECS".into(), "300".into());
    let cfg = config(&env);
    let lane = LaneState::new(
        &cfg.lanes[0],
        rig.store.clone(),
        StoreGates::default(),
        cfg.limits.body_timeout,
        rig.metrics.clone(),
        rig.wake.clone(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let host = common::Host::new(listener.local_addr().unwrap(), common::SUBMIT);
    let server = tokio::spawn(async move {
        axum::serve(listener, internal_router(lane)).await.unwrap();
    });

    // All jobs go through /v1/enqueue-lean. Large standalone leaves get
    // 300 s, ordinary ones 180 s. A Mathlib umbrella needs a Whole offer.
    let node = rig.node("budget", T2).await;
    let large = format!(
        "theorem Demo.ok : True := trivial\n{}",
        " ".repeat(256 * 1024)
    );
    let enqueue = |id: &str, source: &str| payload_for(id, "lean4:l1", "env-v1", source);
    assert_eq!(host.enqueue(&enqueue("running", &large)).await.0, 200);
    let (_, active) = node.offer(MemoryClass::Split, 3072).await.unwrap();
    assert_eq!(active.execution_spec.timeout_secs, 300);
    let start = StartRequest {
        protocol_version: EDGE_PROTOCOL_VERSION,
        worker_id: node.worker_id.clone(),
        lease: active.lease.lease_ref(),
    };
    let (status, body) = node.json(PATH_START, &start).await;
    assert_eq!(status, 200);
    let expires = StartResponse::decode(&body).unwrap().expires_at_ms;
    let release = expires - 120_000 + 300_000;
    assert_eq!(
        rig.store.active_allocations(now_ms()).unwrap()[0].release_ms,
        release
    );
    let heavy = enqueue(
        "heavy",
        "import Mathlib\ntheorem Demo.ok : True := trivial\n",
    );
    for body in [heavy, enqueue("long", &large), common::payload("short")] {
        assert_eq!(host.enqueue(&body).await.0, 200);
    }
    let schedule = |id| rig.store.job("L1", id).unwrap().unwrap().schedule;
    assert_eq!(schedule("heavy").est_peak_ram_mb, 4096);
    assert_eq!(schedule("long").timeout_secs, 300);
    let (short, assignment) = node.offer(MemoryClass::Split, 3072).await.unwrap();
    assert_eq!(short.request_id, "short");
    assert_eq!(assignment.execution_spec.timeout_secs, 180);
    assert!(node.offer(MemoryClass::Split, 3072).await.is_none());

    let renew = RenewRequest {
        protocol_version: EDGE_PROTOCOL_VERSION,
        worker_id: node.worker_id.clone(),
        lease: start.lease,
        phase: ExecutionPhase::ElaboratingTarget,
        rss_mb: 100,
        zram_used_mb: 0,
        psi_some_avg10: 0.0,
    };
    let (status, body) = node.json(PATH_RENEW, &renew).await;
    assert_eq!(status, 200);
    assert!(RenewResponse::decode(&body).unwrap().expires_at_ms > expires);
    let allocations = rig.store.active_allocations(now_ms()).unwrap();
    assert_eq!(
        allocations.iter().map(|a| a.release_ms).max(),
        Some(release)
    );
    assert!(node.offer(MemoryClass::Split, 3072).await.is_none());
    let mut metrics = String::new();
    rig.metrics.render(&mut metrics);
    assert!(metrics.contains("pmev_scheduler_backfill_reservations_total 1\n"));
    assert!(metrics.contains("pmev_scheduler_backfill_dispatches_total 1\n"));
    server.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn missed_whole_probes_keep_split_workers_busy_until_capacity_recovers() {
    let rig = rig().await;
    let nodes = [rig.node("one", T2).await, rig.node("two", T2).await];
    let light = |timeout_secs| JobSchedule {
        est_peak_ram_mb: 3072,
        timeout_secs,
        ..JobSchedule::default()
    };
    let mut first = Vec::new();
    for (n, node) in nodes.iter().enumerate() {
        rig.enqueue(&format!("first-{n}"), "owner", light(180));
        first.push(node.offer(MemoryClass::Split, 3072).await.unwrap().0);
    }
    rig.enqueue(
        "oversized",
        "owner",
        JobSchedule {
            min_memory_tier: T2,
            est_peak_ram_mb: 15_360,
            ..JobSchedule::default()
        },
    );
    for i in 0..16 {
        rig.enqueue(&format!("leaf-{i}"), "owner", light(300));
    }
    let release = |lease: pmev_store::JobLease| {
        rig.store
            .postpone(&lease.lease_ref(), &lease.worker_id, 300_000, now_ms())
            .unwrap();
    };
    // The first miss on one machine must not suppress the other's reservation.
    for (node, lease) in nodes.iter().zip(first) {
        assert!(node.offer(MemoryClass::Split, 3072).await.is_none());
        release(lease);
        assert!(node.offer(MemoryClass::Whole, 13_260).await.is_none());
    }
    for cycle in 0..2 {
        let mut held = Vec::new();
        for node in &nodes {
            if cycle > 0 {
                assert!(node.offer(MemoryClass::Whole, 13_260).await.is_none());
            }
            for _ in 0..4 {
                let (lease, _) = node.offer(MemoryClass::Split, 3072).await.unwrap();
                assert!(lease.request_id.starts_with("leaf-"));
                held.push(lease);
            }
            assert_eq!(
                rig.store.active_leases(&node.worker_id, now_ms()).unwrap(),
                4
            );
        }
        held.into_iter().for_each(release);
    }
    let mut metrics = String::new();
    rig.metrics.render(&mut metrics);
    assert!(metrics.contains("pmev_scheduler_backfill_reservations_total 2\n"));
    let (lease, _) = nodes[0].offer(MemoryClass::Whole, 15_360).await.unwrap();
    assert_eq!(lease.request_id, "oversized");
}
