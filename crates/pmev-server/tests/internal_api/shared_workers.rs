fn assert_shared_worker(l1: &Value, ax: &Value, busy: u64, queued: u64, leased: u64) {
    for sources in [[l1, ax], [ax, l1]] {
        // A duplicate would make pm-service ignore that source's slot totals.
        let mut workers = sources
            .iter()
            .flat_map(|s| s["workers"].as_array().unwrap());
        let worker = workers.next().unwrap();
        assert!(workers.next().is_none());
        assert_eq!(worker["worker_id"], "shared");
        assert_eq!(worker["active_jobs"], busy);
        assert!(worker.get("max_concurrency").is_none());
        assert!(worker.get("available_slots").is_none());
        assert!(worker.get("available_trusted_slots").is_none());
        assert!(worker.get("available_draft_slots").is_none());
        assert_eq!(worker["effective_kinds"], json!([]));
        assert_eq!(worker["jobs_reported"], false);
        // Legacy claims remain supported, but no current heartbeat offer
        // proves the worker has a matching draft environment.
        assert_eq!(worker["participant_shared_drafts"], false);
        assert_eq!(worker["capacity_reason"], "unreported");
        let worker_totals = sources
            .iter()
            .map(|source| source["online_workers"].as_u64().unwrap())
            .sum::<u64>();
        let listed_totals = sources
            .iter()
            .map(|source| source["total_workers"].as_u64().unwrap())
            .sum::<u64>();
        assert_eq!(worker_totals, 1);
        assert_eq!(listed_totals, 1);
        for source in sources {
            assert_eq!(source["total_slots"], busy);
            assert_eq!(source["busy_slots"], busy);
            assert_eq!(source["queued_jobs"], queued);
            assert_eq!(source["leased_jobs"], leased);
            let lane_queued: u64 = source["lanes"]
                .as_array()
                .unwrap()
                .iter()
                .map(|lane| {
                    lane["formal_queued"].as_u64().unwrap() + lane["draft_queued"].as_u64().unwrap()
                })
                .sum();
            let lane_leased: u64 = source["lanes"]
                .as_array()
                .unwrap()
                .iter()
                .map(|lane| {
                    lane["formal_leased"].as_u64().unwrap() + lane["draft_leased"].as_u64().unwrap()
                })
                .sum();
            assert_eq!(lane_queued, queued);
            assert_eq!(lane_leased, leased);
        }
    }
}

#[tokio::test]
async fn ready_legacy_worker_marks_capacity_partial_on_non_owner_lane() {
    let dir = tempfile::tempdir().unwrap();
    let running = Running::start(config(&vars(dir.path()))).await;
    register(running.store(), "legacy");
    running
        .store()
        .update_trust("legacy", |trust| trust.state = TrustState::Active)
        .unwrap();
    let stats = read_stats(&running.host("AXIOMS")).await;
    assert_eq!(stats["workers"], json!([])); // L1 owns the idle worker.
    assert_eq!(stats["capacity_partial"], true);
    running.stop().await;
}

#[tokio::test]
async fn stats_count_shared_worker_once_across_lanes_and_central_review() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(&vars(dir.path()));
    cfg.lanes.reverse();
    let running = Running::start(cfg).await;
    let l1 = running.host("L1");
    let ax = running.host("AXIOMS");
    let store = running.store();
    register(store, "shared");
    store
        .update_trust("shared", |trust| trust.state = TrustState::Active)
        .unwrap();
    let snapshot = async || (read_stats(&l1).await, read_stats(&ax).await);
    let (left, right) = snapshot().await;
    assert_shared_worker(&left, &right, 0, 0, 0);
    assert_eq!(left["total_workers"], 1);

    assert_eq!(l1.enqueue(&payload("l1-job")).await.0, 200);
    assert_eq!(ax.enqueue(&axioms_payload("ax-job")).await.0, 200);
    let ax_job = run_job(store, "AXIOMS", "lean4:axioms", "shared");
    let (left, right) = snapshot().await;
    assert_shared_worker(&left, &right, 1, 1, 1);
    assert_eq!(left["queued_jobs"], 1);
    assert_eq!(right["total_workers"], 1);
    assert_eq!(right["leased_jobs"], 1);

    let l1_job = run_job(store, "L1", "lean4:l1", "shared");
    let (left, right) = snapshot().await;
    assert_shared_worker(&left, &right, 2, 0, 2);
    for source in [&left, &right] {
        assert_eq!(source["leased_jobs"], 2);
        assert_eq!(source["busy_slots"], 2);
        assert_eq!(source["total_slots"], 2);
    }

    let report = || WorkerReport::KproofUploaded {
        sha256: "a".repeat(64),
        size_bytes: 1,
    };
    submit(store, &ax_job, report());
    let (left, right) = snapshot().await;
    assert_shared_worker(&left, &right, 1, 0, 2);
    assert_eq!(left["total_workers"], 1);
    assert_eq!(right["busy_slots"], 1);
    assert_eq!(right["leased_jobs"], 2);
    submit(store, &l1_job, report());
    let (left, right) = snapshot().await;
    assert_shared_worker(&left, &right, 0, 0, 2);
    assert_eq!(store.active_leases("shared", now_ms()).unwrap(), 0);
    running.stop().await;
}

#[tokio::test]
async fn stats_single_specialized_lane_owns_idle_workers() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(&vars(dir.path()));
    cfg.lanes.retain(|lane| lane.id == "AXIOMS");
    let running = Running::start(cfg).await;
    register(running.store(), "solo");
    let stats = read_stats(&running.host("AXIOMS")).await;
    assert_eq!(stats["total_workers"], 1);
    assert_eq!(stats["workers"][0]["worker_id"], "solo");
    assert_eq!(stats["workers"][0]["active_jobs"], 0);
    assert_eq!(stats["total_slots"], 0);
    running.stop().await;
}
