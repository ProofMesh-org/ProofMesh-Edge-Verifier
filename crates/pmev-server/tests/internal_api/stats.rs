#[tokio::test]
async fn stats_describe_queue_and_workers() {
    let dir = tempfile::tempdir().unwrap();
    let running = Running::start(config(&vars(dir.path()))).await;
    let host = running.host("L1");
    for id in ["req-1", "req-2"] {
        host.enqueue(&payload(id)).await;
    }
    register(running.store(), "edge-1");
    run_job(running.store(), "L1", "lean4:l1", "edge-1");
    let (status, text) = host.get("/v1/stats").await;
    assert_eq!(status, 200);
    let stats: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(
        (&stats["queued_jobs"], &stats["leased_jobs"]),
        (&json!(1), &json!(1))
    );
    let lane_queued: u64 = stats["lanes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|lane| {
            lane["formal_queued"].as_u64().unwrap() + lane["draft_queued"].as_u64().unwrap()
        })
        .sum();
    let lane_leased: u64 = stats["lanes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|lane| {
            lane["formal_leased"].as_u64().unwrap() + lane["draft_leased"].as_u64().unwrap()
        })
        .sum();
    assert_eq!(stats["queued_jobs"].as_u64().unwrap(), lane_queued);
    assert_eq!(stats["leased_jobs"].as_u64().unwrap(), lane_leased);
    assert_eq!(stats["workers"][0]["worker_id"], "edge-1");
    assert_eq!(stats["workers"][0]["status"], "PROBING");
    assert!(stats["workers"][0].get("worker_version").is_none());
    // Recording a client_version updates `/v1/stats` immediately, even within the
    // 30 s heartbeat touch throttle window (e.g. right after self-upgrade).
    let now = now_ms();
    running
        .store()
        .touch_worker_with_version("edge-1", Some("0.1.0"), now, 30_000)
        .unwrap();
    let stats = read_stats(&host).await;
    assert_eq!(stats["workers"][0]["worker_version"], "pmev-0.1.0");
    running
        .store()
        .touch_worker_with_version("edge-1", Some("0.2.0"), now + 1_000, 30_000)
        .unwrap();
    let stats = read_stats(&host).await;
    assert_eq!(stats["workers"][0]["worker_version"], "pmev-0.2.0");
    // A new node is not trusted, so it adds no capacity yet.
    assert_eq!(stats["online_workers"], 0);

    // Hundreds of nodes still fit into an answer the Host accepts.
    for n in 0..900 {
        register(running.store(), &format!("edge-{n:04}-{}", "x".repeat(100)));
    }
    let (status, text) = host.get("/v1/stats").await;
    assert_eq!(status, 200);
    assert!(text.len() < 262_144);
    let stats: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(stats["total_workers"], 901);
    assert!(stats["workers"].as_array().unwrap().len() < 901);
    running.stop().await;
}

#[tokio::test]
async fn stats_do_not_turn_newcomer_exams_into_leased_business_jobs() {
    let dir = tempfile::tempdir().unwrap();
    let running = Running::start(config(&vars(dir.path()))).await;
    let store = running.store();
    register(store, "newcomer");
    let draft = pmev_contract::pm_v1::DRAFT_CAPABILITY;
    let probe = pmev_store::NewCanary {
        canary_id: "exam".into(),
        record: "test".into(),
        job: NewJob {
            lane_id: "L1".into(),
            payload: serde_json::from_value(payload_for(
                "exam-1",
                draft,
                "env-v1",
                "theorem Demo.ok : True := trivial\n",
            ))
            .unwrap(),
            request_envelope: None,
            schedule: JobSchedule {
                canary_kind: Some("draft_probe".into()),
                max_attempts: 1,
                ..Default::default()
            },
        },
    };
    assert!(store.insert_canary(probe, now_ms()).unwrap());
    let job = store
        .claim_draft_probe(
            ClaimFilter {
                lane_id: "L1".into(),
                worker_id: "newcomer".into(),
                capabilities: vec![draft.into()],
                ip_prefix_16: "203.0".into(),
                environment_ids: vec!["env-v1".into()],
                start_ttl_ms: 30_000,
                trusted: false,
                memory_cap_mb: 8_192,
                request_id: Some("exam-1".into()),
            },
            &Default::default(),
            now_ms(),
        )
        .unwrap()
        .unwrap();
    store
        .start(&job.lease.lease_ref(), "newcomer", 60_000, now_ms())
        .unwrap();
    let stats = read_stats(&running.host("L1")).await;
    assert_eq!(stats["busy_slots"], 0);
    assert_eq!(stats["leased_jobs"], 0);
    assert_eq!(stats["workers"][0]["active_jobs"], 0);
    assert_eq!(store.active_leases("newcomer", now_ms()).unwrap(), 1);
    submit(store, &job, WorkerReport::DraftPassed { detail: None });
    let now = now_ms();
    let stats = store
        .host_stats("L1", "L1", now, now - 86_400_000, now - 120_000, 2_000)
        .unwrap();
    assert!(stats.capacity_workers[0].pending_draft_probe);
    running.stop().await;
}

#[test]
fn stats_contract_sample_is_checked_in_and_has_the_v1_shape() {
    let sample: Value =
        serde_json::from_str(include_str!("../../../../docs/stats-v1.json")).unwrap();
    let object = sample.as_object().unwrap();
    for key in [
        "max_concurrency",
        "available_slots",
        "available_trusted_slots",
        "available_draft_slots",
        "capacity_partial",
        "historical_counters",
        "worker_details_total",
        "worker_details_returned",
        "worker_details_truncated",
        "lanes",
        "workers",
    ] {
        assert!(object.contains_key(key), "sample is missing {key}");
    }
    assert_eq!(sample["historical_counters"], "uncollected");
    assert!(sample
        .get("lanes")
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .all(|lane| {
            lane.get("lane_id").is_some()
                && lane.get("formal_queued").is_some()
                && lane.get("formal_leased").is_some()
                && lane.get("draft_queued").is_some()
                && lane.get("draft_leased").is_some()
        }));
}

#[tokio::test]
async fn stats_keep_full_totals_beyond_both_detail_limits() {
    let dir = tempfile::tempdir().unwrap();
    let running = Running::start(config(&vars(dir.path()))).await;
    let store = running.store();
    let l1 = running.host("L1");
    let ax = running.host("AXIOMS");
    register(store, "busy");
    store
        .update_trust("busy", |trust| trust.state = TrustState::Active)
        .unwrap();
    assert_eq!(l1.enqueue(&payload("job")).await.0, 200);
    run_job(store, "L1", "lean4:l1", "busy");
    // Keep the 1 ms cutoff exact for store snapshots, but give the live HTTP
    // clock room to step back while the synthetic pool is being populated.
    let now = now_ms().saturating_sub(5_000);
    store.touch_worker("busy", now - 60_000).unwrap();
    register(store, "outside");
    store.touch_worker("outside", now - 86_400_001).unwrap();
    let at_cutoff = store
        .host_stats("L1", "L1", now - 1, now - 86_400_001, now - 120_001, 2_000)
        .unwrap();
    assert_eq!(at_cutoff.total_workers, 2);

    // Bulk-load the synthetic pool in the test database. Each group of five
    // has two ready workers, one probing, one quarantined and one offline.
    // "busy" is worker zero and older than every other ready worker.
    let mut db = rusqlite::Connection::open(dir.path().join("store/pmev.sqlite3")).unwrap();
    let mut previous = 1;
    for (size, online, quarantined) in [
        (1_999, 800, 400),
        (2_000, 800, 400),
        (2_001, 801, 400),
        (10_000, 4_000, 2_000),
    ] {
        let tx = db.transaction().unwrap();
        {
            let mut insert = tx
                .prepare(
                    "INSERT INTO workers (worker_id, member_id, memory_tier, total_ram_mb,
                         sandbox_cap_ram_mb, zram_cap_mb, cpu_logical_cores, nat_type, uplink_kbps,
                         isp_region_tag, trust_state, last_seen_at_ms)
                     VALUES (?1, ?1, 1, 16384, 8192, 0, 8, 'cone', 20000, 'test', ?2, ?3)",
                )
                .unwrap();
            for i in previous..size {
                let (trust, age) = match i % 5 {
                    0 => ("active", 0),
                    1 => ("high_trust", 0),
                    2 => ("probation", 0),
                    3 => ("quarantined", 0),
                    _ => ("active", 180_000),
                };
                let seen_at = i64::try_from(now - age).unwrap();
                insert
                    .execute(rusqlite::params![format!("node-{i}"), trust, seen_at])
                    .unwrap();
            }
        }
        tx.commit().unwrap();
        previous = size;
        let snapshot = store
            .host_stats("L1", "L1", now, now - 86_400_000, now - 120_000, 2_000)
            .unwrap();
        assert_eq!(snapshot.total_workers, size as u64);
        assert_eq!(snapshot.workers.len(), size.min(2_000));
        if size == 10_000 {
            assert!(snapshot
                .workers
                .iter()
                .all(|w| w.record.profile.worker_id != "busy"));
        }
        let stats = read_stats(&l1).await;
        assert_eq!(stats["total_workers"], size);
        assert_eq!(stats["online_workers"], online, "{size} workers");
        assert_eq!(stats["trusted_workers"], 0);
        assert_eq!(stats["draft_workers"], 0);
        assert_eq!(stats["total_slots"], 1);
        assert_eq!(stats["capacity_partial"], true);
        assert_eq!(stats["jobs_reported"], false);
        assert_eq!(stats["quarantined_workers"], quarantined);
        assert_eq!(stats["busy_slots"], 1);
        assert_eq!(stats["leased_jobs"], 1);
        let rows = stats["workers"].as_array().unwrap();
        assert!(!rows.is_empty() && rows.len() < snapshot.workers.len());
        assert!(rows.iter().all(|r| r["worker_id"] != "busy"));
    }

    // The same old node now belongs to AXIOMS, yet it still contributes a
    // busy slot to L1 beyond the detail cutoff. Host sums are order independent.
    assert_eq!(ax.enqueue(&axioms_payload("other")).await.0, 200);
    run_job(store, "AXIOMS", "lean4:axioms", "busy");
    let left = read_stats(&l1).await;
    let right = read_stats(&ax).await;
    assert_eq!(right["workers"][0]["worker_id"], "busy");
    assert_eq!(right["workers"][0]["active_jobs"], 2);
    assert_eq!(right["total_workers"], 1);
    assert_eq!(left["busy_slots"], 2);
    assert_eq!(right["busy_slots"], 2);
    for sources in [[&left, &right], [&right, &left]] {
        let mut ids = std::collections::BTreeSet::new();
        for source in sources {
            for row in source["workers"].as_array().unwrap() {
                assert!(ids.insert(row["worker_id"].as_str().unwrap()));
            }
        }
        let sum = |key: &str| {
            sources
                .iter()
                .map(|s| s[key].as_u64().unwrap())
                .sum::<u64>()
        };
        assert_eq!(sum("total_workers"), 10_000);
        assert_eq!(sum("online_workers"), 4_000);
        assert_eq!(sum("total_slots"), 4);
        assert_eq!(sum("busy_slots"), 4);
        assert_eq!(sum("leased_jobs"), 4);
    }
    running.stop().await;
}
