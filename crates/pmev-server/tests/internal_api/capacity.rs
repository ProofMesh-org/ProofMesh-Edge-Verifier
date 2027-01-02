#[tokio::test]
async fn reported_capacity_tracks_center_leases_through_stats_route() {
    let dir = tempfile::tempdir().unwrap();
    let server_config = config(&vars(dir.path()));
    let lane_config = server_config
        .lanes
        .iter()
        .find(|lane| lane.id == "L1")
        .unwrap();
    let store = Store::open(&dir.path().join("store"), StoreOptions::default()).unwrap();
    register(&store, "capacity-worker");
    store
        .update_trust("capacity-worker", |trust| trust.state = TrustState::Active)
        .unwrap();
    let gates = StoreGates::default();
    let metrics = Arc::new(Metrics::default());
    let report = CapacityReport {
        configured_slots: 4,
        effective_slots: 4,
        active_slots: 0,
        available_slots: 4,
        capabilities: ["lean4:l1".to_owned(), "lean4:l1-draft".to_owned()].into(),
        toolchains: ["leanprover/lean4:v4.36.0".to_owned()].into(),
        private_packs: false,
        capacity_reason: "ok".into(),
    };
    report.validate().unwrap();
    let capacity_reports = metrics.capacity_reports();
    capacity_reports.report(
        "capacity-worker",
        report.clone(),
        vec!["L1".into(), "L1_MATHLIB".into()],
        true,
        now_ms(),
    );
    let lane = LaneState::for_pool(
        lane_config,
        &server_config.lanes,
        store.clone(),
        gates,
        server_config.limits.body_timeout,
        metrics.clone(),
        Arc::new(Notify::new()),
        None,
        StatusWaiters::new(),
        watch::channel(false).1,
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        axum::serve(listener, internal_router(lane)).await.unwrap();
    });
    let host = Host::new(address, SUBMIT);
    let assert_capacity = |stats: &Value, busy: u64, shared: u64, trusted: u64, draft: u64| {
        assert_eq!(stats["busy_slots"], busy);
        assert_eq!(stats["total_slots"], 4);
        assert_eq!(stats["max_concurrency"], 4);
        assert_eq!(stats["available_slots"], shared);
        assert_eq!(stats["available_trusted_slots"], trusted);
        assert_eq!(stats["available_draft_slots"], draft);
        assert_eq!(stats["capacity_partial"], false);
        assert_eq!(stats["jobs_reported"], false);
        let worker = &stats["workers"][0];
        assert_eq!(worker["active_jobs"], busy);
        assert_eq!(worker["max_concurrency"], 4);
        assert_eq!(worker["available_slots"], shared);
        assert_eq!(worker["available_trusted_slots"], trusted);
        assert_eq!(worker["available_draft_slots"], draft);
        assert_eq!(worker["effective_kinds"], json!(["L1", "L1_MATHLIB"]));
        assert_eq!(worker["mathlib"], false);
        assert_eq!(worker["jobs_reported"], false);
    };
    assert_capacity(&read_stats(&host).await, 0, 4, 4, 4);
    metrics.formal_limit(
        pmev_server::metrics::FormalLimit::Certificates,
        "member-capacity-worker",
        true,
    );
    assert_capacity(&read_stats(&host).await, 0, 4, 0, 4);
    metrics.formal_limit(
        pmev_server::metrics::FormalLimit::Certificates,
        "member-capacity-worker",
        false,
    );

    // The same four-slot worker has one active lease in each lane. The pool
    // snapshot must count both leases once, regardless of the stats listener.
    for (lane_id, body) in [
        ("L1", payload("cross-l1")),
        ("AXIOMS", axioms_payload("cross-axioms")),
    ] {
        store
            .enqueue(
                NewJob {
                    lane_id: lane_id.into(),
                    payload: serde_json::from_value(body).unwrap(),
                    request_envelope: None,
                    schedule: JobSchedule::default(),
                },
                now_ms(),
            )
            .unwrap();
    }
    let cross_l1 = store
        .claim(
            ClaimFilter {
                lane_id: "L1".into(),
                worker_id: "capacity-worker".into(),
                capabilities: vec!["lean4:l1".into()],
                ip_prefix_16: "203.0".into(),
                environment_ids: vec!["env-v1".into()],
                start_ttl_ms: 30_000,
                trusted: true,
                memory_cap_mb: 8_192,
                request_id: None,
            },
            now_ms(),
        )
        .unwrap()
        .unwrap();
    let cross_axioms = store
        .claim(
            ClaimFilter {
                lane_id: "AXIOMS".into(),
                worker_id: "capacity-worker".into(),
                capabilities: vec!["lean4:axioms".into()],
                ip_prefix_16: "203.0".into(),
                environment_ids: vec!["env-ax".into()],
                start_ttl_ms: 30_000,
                trusted: true,
                memory_cap_mb: 8_192,
                request_id: None,
            },
            now_ms(),
        )
        .unwrap()
        .unwrap();
    let cross_stats = read_stats(&host).await;
    assert_eq!(cross_stats["busy_slots"], 2);
    assert_eq!(cross_stats["available_slots"], 2);
    assert_eq!(cross_stats["total_slots"], 4);
    store
        .decline(
            &cross_l1.lease.lease_ref(),
            "capacity-worker",
            None,
            now_ms(),
        )
        .unwrap();
    store
        .decline(
            &cross_axioms.lease.lease_ref(),
            "capacity-worker",
            None,
            now_ms(),
        )
        .unwrap();
    metrics.formal_limit(
        pmev_server::metrics::FormalLimit::Certificates,
        "member-capacity-worker",
        true,
    );

    for index in 0..8 {
        let id = format!("capacity-{index}");
        let payload = serde_json::from_value(payload(&id)).unwrap();
        store
            .enqueue(
                NewJob {
                    lane_id: "L1".into(),
                    payload,
                    request_envelope: None,
                    schedule: JobSchedule::default(),
                },
                now_ms(),
            )
            .unwrap();
    }
    let mut leases = Vec::new();
    for expected_busy in 1..=4 {
        let job = store
            .claim(
                ClaimFilter {
                    lane_id: "L1".into(),
                    worker_id: "capacity-worker".into(),
                    capabilities: vec!["lean4:l1".into()],
                    ip_prefix_16: "203.0".into(),
                    environment_ids: vec!["env-v1".into()],
                    start_ttl_ms: 30_000,
                    trusted: true,
                    memory_cap_mb: 8_192,
                    request_id: None,
                },
                now_ms(),
            )
            .unwrap()
            .unwrap();
        leases.push(job);
        let stats = read_stats(&host).await;
        if expected_busy == 1 {
            assert_capacity(&stats, 1, 3, 0, 3);
            let worker = &stats["workers"][0];
            let sample = json!({
                "busy_slots": stats["busy_slots"],
                "total_slots": stats["total_slots"],
                "max_concurrency": stats["max_concurrency"],
                "available_slots": stats["available_slots"],
                "available_trusted_slots": stats["available_trusted_slots"],
                "available_draft_slots": stats["available_draft_slots"],
                "capacity_partial": stats["capacity_partial"],
                "jobs_reported": stats["jobs_reported"],
                "worker": {
                    "worker_id": worker["worker_id"],
                    "member_id": worker["member_id"],
                    "status": worker["status"],
                    "ready": worker["ready"],
                    "trusted": worker["trusted"],
                    "participant_shared_drafts": worker["participant_shared_drafts"],
                    "configured_slots": worker["configured_slots"],
                    "max_concurrency": worker["max_concurrency"],
                    "available_slots": worker["available_slots"],
                    "available_trusted_slots": worker["available_trusted_slots"],
                    "available_draft_slots": worker["available_draft_slots"],
                    "effective_kinds": worker["effective_kinds"],
                    "capacity_reason": worker["capacity_reason"],
                    "mathlib": worker["mathlib"],
                    "jobs_reported": worker["jobs_reported"]
                }
            });
            let expected: Value =
                serde_json::from_str(include_str!("../fixtures/worker-capacity-v1.json")).unwrap();
            assert_eq!(sample, expected);
            metrics.formal_limit(
                pmev_server::metrics::FormalLimit::Certificates,
                "member-capacity-worker",
                false,
            );
        } else {
            let free = 4 - expected_busy;
            assert_capacity(&stats, expected_busy, free, free, free);
        }
    }
    for job in leases {
        store
            .decline(&job.lease.lease_ref(), "capacity-worker", None, now_ms())
            .unwrap();
    }
    assert_capacity(&read_stats(&host).await, 0, 4, 4, 4);

    capacity_reports.report(
        "capacity-worker",
        report.clone(),
        vec!["L1".into(), "L1_MATHLIB".into()],
        true,
        now_ms().saturating_sub(31_000),
    );
    let expired = read_stats(&host).await;
    assert_eq!(expired["available_slots"], 0);
    assert_eq!(expired["total_slots"], 0);
    assert_eq!(expired["trusted_workers"], 0);
    assert_eq!(expired["draft_workers"], 0);
    assert_eq!(expired["workers"][0]["participant_shared_drafts"], false);
    assert_eq!(expired["available_trusted_slots"], 0);
    assert_eq!(expired["available_draft_slots"], 0);
    assert_eq!(expired["capacity_partial"], true);
    assert_eq!(
        expired["workers"][0]["capacity_reason"],
        "heartbeat_expired"
    );
    capacity_reports.report(
        "capacity-worker",
        report.clone(),
        vec!["L1".into(), "L1_MATHLIB".into()],
        true,
        now_ms(),
    );
    assert_capacity(&read_stats(&host).await, 0, 4, 4, 4);

    capacity_reports.set_center_draining("capacity-worker", true);
    let center_draining = read_stats(&host).await;
    assert_eq!(center_draining["available_slots"], 0);
    assert_eq!(center_draining["trusted_workers"], 0);
    assert_eq!(center_draining["draft_workers"], 0);
    assert_eq!(center_draining["workers"][0]["capacity_reason"], "draining");
    capacity_reports.set_center_draining("capacity-worker", false);
    assert_capacity(&read_stats(&host).await, 0, 4, 4, 4);

    // A worker that explicitly reports a local admission block contributes no
    // available slots, and restoring the same report restores exactly the
    // original four-slot total.
    for reason in ["paused", "draining", "insufficient_memory"] {
        // Even a contradictory nonzero free count must not override the
        // worker's admission block.
        let mut blocked = small_capacity_report(4, 4, 0, 4, reason);
        blocked.capabilities = ["lean4:l1".to_owned(), "lean4:l1-draft".to_owned()].into();
        capacity_reports.report(
            "capacity-worker",
            blocked,
            vec!["L1".into(), "L1_MATHLIB".into()],
            true,
            now_ms(),
        );
        let blocked_stats = read_stats(&host).await;
        assert_eq!(blocked_stats["available_slots"], 0, "{reason}");
        assert_eq!(blocked_stats["available_trusted_slots"], 0, "{reason}");
        assert_eq!(blocked_stats["available_draft_slots"], 0, "{reason}");
        assert_eq!(blocked_stats["draft_workers"], 0, "{reason}");
        assert_eq!(blocked_stats["trusted_workers"], 0, "{reason}");
        assert_eq!(blocked_stats["workers"][0]["capacity_reason"], reason);
        capacity_reports.report(
            "capacity-worker",
            report.clone(),
            vec!["L1".into(), "L1_MATHLIB".into()],
            true,
            now_ms(),
        );
        assert_capacity(&read_stats(&host).await, 0, 4, 4, 4);
    }

    // The pool summary counts the complete owner set, even after both the
    // SQL detail sample and the response byte limit trim worker rows.
    let now = now_ms();
    let db = rusqlite::Connection::open(dir.path().join("store/pmev.sqlite3")).unwrap();
    let tx = db.unchecked_transaction().unwrap();
    {
        let mut insert = tx
            .prepare(
                "INSERT INTO workers (worker_id, member_id, memory_tier, total_ram_mb,
                     sandbox_cap_ram_mb, zram_cap_mb, cpu_logical_cores, nat_type, uplink_kbps,
                     isp_region_tag, trust_state, last_seen_at_ms)
                 VALUES (?1, ?1, 1, 16384, 8192, 0, 1, 'cone', 20000, 'test', 'active', ?2)",
            )
            .unwrap();
        for index in 0..2_001 {
            insert
                .execute(rusqlite::params![
                    format!("capacity-pool-{index}"),
                    now as i64
                ])
                .unwrap();
        }
    }
    tx.commit().unwrap();
    let small_report = CapacityReport {
        configured_slots: 1,
        effective_slots: 1,
        active_slots: 0,
        available_slots: 1,
        capabilities: ["lean4:l1".to_owned()].into(),
        toolchains: ["leanprover/lean4:v4.36.0".to_owned()].into(),
        private_packs: false,
        capacity_reason: "ok".into(),
    };
    for index in 0..2_001 {
        capacity_reports.report(
            &format!("capacity-pool-{index}"),
            small_report.clone(),
            vec!["L1".into()],
            true,
            now,
        );
    }
    let stats = read_stats(&host).await;
    assert_eq!(stats["total_workers"], 2_002);
    assert_eq!(stats["max_concurrency"], 2_005);
    assert_eq!(stats["total_slots"], 2_005);
    assert_eq!(stats["available_slots"], 2_005);
    assert_eq!(stats["trusted_workers"], 2_002);
    assert_eq!(stats["capacity_partial"], false);
    assert_eq!(stats["workers_truncated"], true);
    assert_eq!(stats["worker_details_truncated"], true);
    assert_eq!(stats["worker_details_total"], 2_002);
    assert!(stats["worker_details_returned"].as_u64().unwrap() < 2_002);
    assert!(matches!(
        stats["worker_details_truncation_reason"].as_str(),
        Some("row_limit") | Some("byte_limit")
    ));
    assert!(stats["workers"].as_array().unwrap().len() < 2_002);
    task.abort();
}

fn small_capacity_report(
    configured_slots: u16,
    effective_slots: u16,
    active_slots: u16,
    available_slots: u16,
    capacity_reason: &str,
) -> CapacityReport {
    CapacityReport {
        configured_slots,
        effective_slots,
        active_slots,
        available_slots,
        capabilities: ["lean4:l1".to_owned()].into(),
        toolchains: ["leanprover/lean4:v4.36.0".to_owned()].into(),
        private_packs: false,
        capacity_reason: capacity_reason.into(),
    }
}

#[test]
fn negotiated_capacity_expires_to_unknown() {
    let reports = Metrics::default().capacity_reports();
    let report = CapacityReport {
        configured_slots: 1,
        effective_slots: 1,
        active_slots: 0,
        available_slots: 1,
        capabilities: ["lean4:l1".to_owned()].into(),
        toolchains: ["leanprover/lean4:v4.36.0".to_owned()].into(),
        private_packs: false,
        capacity_reason: "ok".into(),
    };
    reports.report("worker", report, vec!["L1".into()], true, 1_000);
    assert!(reports.get("worker", 30_999).is_some());
    assert!(reports.get("worker", 31_000).is_none());
    assert!(reports.snapshot(30_999)["worker"].expired);
    assert!(reports.get("worker", 30_999).is_none());
}

#[tokio::test]
async fn stats_separate_authorized_probation_and_ignore_invalid_peers() {
    let dir = tempfile::tempdir().unwrap();
    let config = config(&vars(dir.path()));
    let store = Store::open(&dir.path().join("store"), StoreOptions::default()).unwrap();
    let metrics = Arc::new(Metrics::default());
    let reports = metrics.capacity_reports();
    for id in ["candidate", "legacy", "quarantined", "established"] {
        register(&store, id);
        if id != "candidate" {
            store
                .update_trust(id, |trust| trust.state = TrustState::Active)
                .unwrap();
        }
        if id != "legacy" {
            let mut report = small_capacity_report(2, 2, 0, 2, "ok");
            report.capabilities.insert("lean4:l1-draft".into());
            reports.report(
                id,
                report,
                vec!["L1".into(), "L1_MATHLIB".into()],
                true,
                now_ms(),
            );
        }
    }
    store
        .quarantine_worker(
            pmev_store::QuarantineOrder {
                worker_id: "quarantined".into(),
                reason: "test".into(),
                canary_kind: None,
                sample_request_id: None,
            },
            now_ms(),
        )
        .unwrap();
    let lane = LaneState::new(
        config.lanes.iter().find(|l| l.id == "L1").unwrap(),
        store.clone(),
        StoreGates::default(),
        config.limits.body_timeout,
        metrics.clone(),
        Arc::new(Notify::new()),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let host = Host::new(listener.local_addr().unwrap(), SUBMIT);
    let task = tokio::spawn(async move {
        axum::serve(listener, internal_router(lane)).await.unwrap();
    });
    let stats = read_stats(&host).await;
    assert_eq!(stats["capacity_partial"], true);
    assert_eq!(stats["quarantined_workers"], 1);
    assert_eq!(stats["probation_workers"], 1);
    assert_eq!(stats["trusted_workers"], 1);
    assert_eq!(stats["draft_workers"], 1);
    assert_eq!(stats["available_probation_slots"], 2);
    assert_eq!(stats["available_trusted_slots"], 2);
    assert_eq!(stats["available_draft_slots"], 2);
    assert_eq!(stats["available_slots"], 4);
    assert_eq!(stats["total_slots"], 4);
    let row = |id: &str| {
        stats["workers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["worker_id"] == id)
            .unwrap()
    };
    assert_eq!(row("legacy")["capacity_reason"], "unreported");
    assert!(row("legacy").get("available_slots").is_none());
    assert_eq!(row("quarantined")["capacity_reason"], "quarantined");
    assert_eq!(row("quarantined")["available_slots"], 0);
    assert_eq!(row("candidate")["trusted"], true);
    assert_eq!(row("candidate")["formal_qualified"], false);
    assert_eq!(row("candidate")["formal_probation"], true);
    assert_eq!(row("candidate")["available_trusted_slots"], 0);
    assert_eq!(row("candidate")["available_probation_slots"], 2);
    metrics.formal_limit(
        pmev_server::metrics::FormalLimit::Faults,
        "member-candidate",
        true,
    );
    let limited = read_stats(&host).await;
    assert_eq!(limited["probation_workers"], 0);
    assert_eq!(limited["available_probation_slots"], 0);
    assert_eq!(limited["available_slots"], 2);
    assert_eq!(limited["available_draft_slots"], 2);

    // After a restart metrics have no record of the cap. The existing
    // pending certificates must still prevent a fresh formal offer.
    for i in 0..4 {
        store
            .enqueue(
                NewJob {
                    lane_id: "L1".into(),
                    payload: serde_json::from_value(payload(&format!("pending-{i}"))).unwrap(),
                    request_envelope: None,
                    schedule: JobSchedule::default(),
                },
                now_ms(),
            )
            .unwrap();
        let job = run_job(&store, "L1", "lean4:l1", "established");
        submit(
            &store,
            &job,
            WorkerReport::KproofUploaded {
                sha256: "a".repeat(64),
                size_bytes: 1,
            },
        );
    }
    assert_eq!(store.pending_certificates("member-established").unwrap(), 4);
    assert!(!metrics.formal_limited("member-established"));
    let pending = read_stats(&host).await;
    assert_eq!(pending["trusted_workers"], 0);
    assert_eq!(pending["available_trusted_slots"], 0);
    assert_eq!(pending["available_draft_slots"], 2);
    assert_eq!(pending["available_slots"], 2);
    task.abort();
}
