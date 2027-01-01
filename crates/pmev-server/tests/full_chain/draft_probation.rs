// A local identity service replaces only the Host account lookup. Both sides run
// real sandboxed Lean with the tiny signed Chain.Base pack and an empty database.
async fn new_draft_member(enabled: bool) -> RealChain {
    let origin = identity_host_with_role("draft_verifier").await;
    real_chain_configured(false, false, &origin, |vars| {
        if enabled {
            vars.insert("PM_VERIFY_EDGE_DRAFT_PROBATION".into(), "1".into());
        }
    })
    .await
}

async fn draft_pool(host: &Host) -> Value {
    let (code, body) = host.get("/v1/stats").await;
    assert_eq!(code, 200);
    let stats: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(stats["trusted_workers"], 0);
    assert_eq!(stats["queued_jobs"], 0);
    assert_eq!(stats["leased_jobs"], 0);
    stats
}

fn probe_db(rig: &RealChain) -> rusqlite::Connection {
    rusqlite::Connection::open_with_flags(
        rig.dir.path().join("store").join(DATABASE),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs pmev-worker, a sandbox, PMEV_TEST_LEAN, PMEV_KPROOF_EXPORT and PMEV_REPLAY"]
async fn real_draft_worker_stays_idle_without_opt_in() {
    let rig = new_draft_member(false).await;
    let admin = Host::new(rig.server.address("admin"), ADMIN);
    let worker = start_worker(rig.home.path(), &rig.config);
    until(120, "no empty claim", [&rig.server, &worker], async || {
        let (status, metrics) = admin.get("/metrics").await;
        assert_eq!(status, 200);
        (metrics.contains("pmev_canary_checker_attached{lane=\"L1\"} 1\n")
            && metrics.contains("listener=\"edge\",endpoint=\"claim\",status=\"204\""))
        .then_some(())
    })
    .await;
    let stats = draft_pool(&rig.host).await;
    assert_eq!(stats["online_workers"], 0);
    assert_eq!(stats["workers"][0]["status"], "PROBING");
    let jobs: u32 = probe_db(&rig)
        .query_row("SELECT COUNT(*) FROM jobs", [], |row| row.get(0))
        .unwrap();
    assert_eq!(jobs, 0);
    println!("checker attached, empty poll 204, worker PROBING, no jobs");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs pmev-worker, a sandbox, PMEV_TEST_LEAN, PMEV_KPROOF_EXPORT and PMEV_REPLAY"]
async fn real_draft_worker_qualifies_without_business_jobs() {
    let mut rig = new_draft_member(true).await;
    let started = Instant::now();
    let mut worker = start_worker(rig.home.path(), &rig.config);
    let both = [&rig.server, &worker];
    let db = probe_db(&rig);
    let id = edge_worker_id(WORKER_TOKEN);
    until(180, "no first probe", both, async || {
        let stats = draft_pool(&rig.host).await;
        assert_eq!(stats["online_workers"], 0);
        let active: bool = db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM job_leases l JOIN jobs j USING(job_id)
                 WHERE l.worker_id = ?1 AND j.canary_kind='draft_probe'
                 AND l.started_at_ms IS NOT NULL)",
                [&id],
                |row| row.get(0),
            )
            .unwrap();
        active.then_some(())
    })
    .await;
    let first_ms = started.elapsed().as_millis();
    let ready = until(480, "no draft qualification", both, async || {
        let stats = draft_pool(&rig.host).await;
        (stats["online_workers"] == 1
            && stats["draft_workers"] == 1
            && stats["available_draft_slots"]
                .as_u64()
                .is_some_and(|n| n > 0))
        .then_some(stats)
    })
    .await;
    assert_eq!(ready["available_trusted_slots"], 0);
    assert_eq!(
        ready["available_l1_draft_slots"],
        ready["available_draft_slots"]
    );
    assert_eq!(ready["available_slots"], ready["available_draft_slots"]);
    assert_eq!(ready["workers"][0]["status"], "ONLINE");
    assert_eq!(ready["workers"][0]["trusted"], false);
    let (forbidden, rejected, accepted): (u32, u32, u32) = db
        .query_row(
            "SELECT COUNT(*) FILTER (WHERE canary_kind IS NOT 'draft_probe'
                          OR capability <> 'lean4:l1-draft'
                          OR signed_payload IS NOT NULL OR signed_mac IS NOT NULL),
                    COUNT(*) FILTER (WHERE state='completed' AND outcome='failed'),
                    COUNT(*) FILTER (WHERE state='completed' AND outcome='passed')
             FROM jobs",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap();
    assert_eq!(forbidden, 0);
    assert_eq!((rejected, accepted), (4, 4));
    let evidence: bool = db
        .query_row(
            "SELECT d.ready AND NOT r.blocked AND d.passed = 4 AND d.positive = 4
                AND w.trust_state = 'probation' AND w.canary_passed = 0
             FROM draft_progress d JOIN workers w USING(worker_id)
             JOIN draft_restrictions r USING(worker_id)
             WHERE worker_id = ?1",
            [&id],
            |row| row.get(0),
        )
        .unwrap();
    assert!(evidence, "invalid draft evidence or formal promotion");
    let probe: String = db
        .query_row(
            "SELECT request_id FROM jobs WHERE state='completed' LIMIT 1",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(rig.host.status(&probe).await.0, 404);
    println!(
        "first_started_ms={first_ms} ready_ms={} negative={rejected} positive={accepted} business=0 trusted=0",
        started.elapsed().as_millis()
    );

    // Keep both time-triggered renewals independent of the random
    // business-triggered retest countdown.
    drop(db);
    for round in 0..=2 {
        drop(worker);
        (rig, worker) = draft_reopen(rig, round).await;
    }
    let both = [&rig.server, &worker];
    let payload = job(
        "first-draft",
        DRAFT,
        "theorem Demo.ok : Chain.two + Chain.two = 4",
        "rfl",
        &["Chain.Base"],
    );
    assert_eq!(rig.host.enqueue(&payload).await.1["status"], "enqueued");
    let result = until(180, "no ordinary draft result", both, async || {
        let verdict = judged(&rig.host, &payload).await;
        (!matches!(verdict, TrustedJobStatus::Pending { .. })).then_some(verdict)
    })
    .await;
    assert!(matches!(result, TrustedJobStatus::DraftCompleted {
        outcome, worker_id: Some(w), ..
    } if outcome == "passed" && w == id));
    assert_eq!(
        rig.host.status("first-draft").await.1.get("signed"),
        Some(&Value::Null)
    );
    println!("first business draft passed, signed=null");

    drop(worker);
    if std::env::var_os("PMEV_PREVIOUS_SERVER").is_some() {
        read_draft_snapshot(&rig, &payload, &probe).await;
    }
}

// An older binary cannot judge draft probes or enforce draft restrictions.
// Give it only a consistent, isolated copy, with no worker or callback port.
async fn read_draft_snapshot(rig: &RealChain, payload: &Value, probe: &str) {
    let previous = setting("PMEV_PREVIOUS_SERVER");
    assert_ne!(sha256(&previous), sha256(&common::real_server_binary()));
    let before = rig.host.status("first-draft").await;
    let snapshot = tempfile::tempdir().unwrap();
    let target = snapshot.path().join("store");
    fs::create_dir(&target).unwrap();
    probe_db(rig)
        .execute("VACUUM INTO ?1", [target.join(DATABASE).to_str().unwrap()])
        .unwrap();
    for entry in fs::read_dir(rig.dir.path().join("store")).unwrap() {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &target.join(entry.file_name()));
        }
    }
    let mut old = Command::new(previous);
    old.env_clear().envs(common::vars(snapshot.path()));
    // Winsock needs the system directory to initialize its service provider.
    #[cfg(windows)]
    old.env("SystemRoot", std::env::var_os("SystemRoot").unwrap());
    let server = Process::spawn(old);
    let host = Host::new(server.address("L1"), SUBMIT);
    assert_eq!(host.status("first-draft").await, before);
    assert!(says_passed(&judged(&host, payload).await));
    assert_eq!(host.status(probe).await.0, 404);
    println!("previous server read identical business result and hid probe on isolated snapshot");
}

async fn draft_reopen(mut rig: RealChain, round: u32) -> (RealChain, Process) {
    let id = edge_worker_id(WORKER_TOKEN);
    drop(rig.server);
    if round > 0 {
        // Advance only the eligibility deadline in this stopped, disposable
        // test store. No credit or pending bits are manufactured by the test.
        let db = rusqlite::Connection::open_with_flags(
            rig.dir.path().join("store").join(DATABASE),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE,
        )
        .unwrap();
        assert_eq!(
            db.execute(
                "UPDATE draft_restrictions SET retest_due_ms=1
                 WHERE worker_id=?1 AND retest_due_ms>1 AND NOT blocked
                   AND NOT retest_negative_pending AND NOT retest_positive_pending",
                [&id],
            )
            .unwrap(),
            1
        );
    }
    rig.server = launch_real_center(&rig.vars).await;
    rig.host = Host::new(rig.server.address("L1"), SUBMIT);
    assert_eq!(draft_pool(&rig.host).await["online_workers"], 0);
    let mut config: Value = serde_json::from_slice(&fs::read(&rig.config).unwrap()).unwrap();
    config["server_url"] = json!(format!("http://{}", rig.server.address("edge")));
    fs::write(&rig.config, config.to_string()).unwrap();
    let worker = start_worker(rig.home.path(), &rig.config);
    let db = probe_db(&rig);
    let counts = until(
        180,
        "no readmission after restart",
        [&rig.server, &worker],
        async || {
            let stats = draft_pool(&rig.host).await;
            let counts: (u32, u32, u32) = db
                .query_row(
                    "SELECT COUNT(*), COUNT(*) FILTER (WHERE outcome='failed'),
                        COUNT(*) FILTER (WHERE outcome='passed')
                 FROM jobs WHERE canary_kind='draft_probe' AND state='completed'",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .unwrap();
            if stats["draft_workers"] != 1 || stats["online_workers"] != 1 {
                return None;
            }
            Some(counts)
        },
    )
    .await;
    assert_eq!(counts, (8 + 2 * round, 4 + round, 4 + round));
    let clear: bool = db
        .query_row(
            "SELECT NOT blocked AND NOT retest_negative_pending AND NOT retest_positive_pending
                 AND retest_due_ms>1 AND trust_state='probation' AND canary_passed=0
             FROM draft_restrictions JOIN workers USING(worker_id) WHERE worker_id=?1",
            [&id],
            |r| r.get(0),
        )
        .unwrap();
    assert!(clear);
    println!(
        "restart round={round} completed={} negative={} positive={} trusted=0",
        counts.0, counts.1, counts.2
    );
    (rig, worker)
}

// Script the fault cases to control exactly when a worker fails or gives
// a wrong answer. Keep the checker, server, lease and restart paths real.
async fn claim_probe(server: &Process, token: &'static str, wait: u8) -> Option<LeaseRef> {
    let admin = Host::new(server.address("admin"), ADMIN);
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        let (status, metrics) = admin.get("/metrics").await;
        assert_eq!(status, 200);
        if metrics.contains("pmev_canary_checker_attached{lane=\"L1\"} 1\n") {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "checker not attached: {}",
            checked_log(server)
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let id = edge_worker_id(token);
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let post = |path: &str| {
        client
            .post(format!("http://{}{path}", server.address("edge")))
            .bearer_auth(token)
            .header(header::CONTENT_TYPE, "application/json")
    };
    let report = CapacityReport {
        configured_slots: 1,
        effective_slots: 1,
        active_slots: 0,
        available_slots: 1,
        capabilities: [DRAFT.into()].into(),
        toolchains: [TOOLCHAIN.into()].into(),
        private_packs: false,
        capacity_reason: "ok".into(),
    };
    let heartbeat = post(PATH_HEARTBEAT)
        .header(
            HEADER_CAPACITY_REPORT,
            serde_json::to_string(&report).unwrap(),
        )
        .body(first_heartbeat(&id).encode().unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(heartbeat.status(), StatusCode::OK);
    assert!(heartbeat
        .headers()
        .contains_key(HEADER_ACCEPT_CAPACITY_REPORT));
    let response = post(PATH_CLAIM)
        .body(claim_request(&id, DRAFT, wait).encode().unwrap())
        .send()
        .await
        .unwrap();
    if response.status() == StatusCode::NO_CONTENT {
        return None;
    }
    assert_eq!(response.status(), StatusCode::OK);
    let assignment = ClaimAssignment::decode(&response.bytes().await.unwrap()).unwrap();
    assert_eq!(
        assignment.execution_spec.delivery_mode,
        DeliveryMode::DraftDiagnostics
    );
    let lease = assignment.lease.lease_ref();
    let start = StartRequest {
        protocol_version: EDGE_PROTOCOL_VERSION,
        worker_id: id,
        lease: lease.clone(),
    };
    assert_eq!(
        post(PATH_START)
            .body(start.encode().unwrap())
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    Some(lease)
}

fn cooldown_evidence(rig: &RealChain) -> (u32, i64) {
    probe_db(rig).query_row(
        "SELECT consecutive_failures, cooldown_until_ms FROM draft_restrictions WHERE worker_id=?1",
        [edge_worker_id(OTHER_TOKEN)], |r| Ok((r.get(0)?, r.get(1)?)),
    ).unwrap()
}

fn blocked_once(rig: &RealChain, lease: &LeaseRef) -> bool {
    probe_db(rig)
        .query_row(
            "SELECT EXISTS(
             SELECT 1 FROM jobs j JOIN job_leases l USING(job_id)
             JOIN workers w ON w.worker_id=l.worker_id
             JOIN draft_restrictions r ON r.worker_id=l.worker_id
             JOIN canaries c USING(job_id)
             WHERE l.lease_id=?1 AND l.released_at_ms IS NOT NULL AND j.state='completed'
               AND r.blocked AND r.failed=1 AND r.blocked_by=c.canary_id
               AND w.trust_state='probation' AND w.canary_failed=0 AND w.canary_passed=0
               AND j.signed_payload IS NULL AND j.signed_mac IS NULL)",
            [&lease.lease_id],
            |r| r.get(0),
        )
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a sandbox, PMEV_TEST_LEAN, PMEV_KPROOF_EXPORT and PMEV_REPLAY"]
async fn real_center_drains_inflight_draft_probes_without_issuing_more() {
    let mut rig = new_draft_member(true).await;
    let lease = claim_probe(&rig.server, WORKER_TOKEN, MAX_CLAIM_WAIT_SECS)
        .await
        .expect("missing first probe");
    let fault = claim_probe(&rig.server, OTHER_TOKEN, MAX_CLAIM_WAIT_SECS)
        .await
        .expect("missing second probe");
    let report = EdgeResult::InfraFault(InfraFaultReport {
        failure_class: FailureClass::Environment,
        detail: None,
    });
    let fault_ack = Node::new(&rig.server, OTHER_TOKEN)
        .try_submit(fault.clone(), report.clone(), None)
        .await;
    assert_eq!(fault_ack.0, 200);
    let cooldown = cooldown_evidence(&rig);
    assert_eq!(cooldown.0, 1);
    assert!(cooldown.1 > 0);
    let probe: String = probe_db(&rig)
        .query_row(
            "SELECT j.request_id FROM jobs j JOIN job_leases l USING(job_id)
         WHERE l.lease_id=?1 AND j.canary_kind='draft_probe' AND l.lease_state='started'",
            [&lease.lease_id],
            |r| r.get(0),
        )
        .unwrap();

    // Roll back issuance on the compatible binary. Deliver an in-flight
    // answer while the checker is unavailable and retry a lost acknowledgement.
    drop(rig.server);
    rig.vars.remove("PM_VERIFY_EDGE_DRAFT_PROBATION");
    let mut offline = rig.vars.clone();
    offline.remove("PM_VERIFY_CENTRAL_REVIEW");
    rig.server = launch_real_center(&offline).await;
    rig.host = Host::new(rig.server.address("L1"), SUBMIT);
    let wrong = EdgeResult::DraftPassed(DraftPassedReport { diagnostics: None });
    let node = Node::new(&rig.server, WORKER_TOKEN);
    let ack = node.try_submit(lease.clone(), wrong.clone(), None).await;
    assert_eq!(ack.0, 200);
    assert_eq!(
        node.try_submit(lease.clone(), wrong.clone(), None).await,
        ack
    );
    assert_eq!(rig.host.status(&probe).await.0, 404);
    // Span a full judge interval. The queued report must still be recoverable.
    tokio::time::sleep(Duration::from_secs(6)).await;
    let pending: bool = probe_db(&rig).query_row(
        "SELECT lease_state='submitted' AND released_at_ms IS NULL AND reported_outcome='passed'
         FROM job_leases WHERE lease_id=?1",
        [&lease.lease_id], |r| r.get(0),
    ).unwrap();
    assert!(pending, "checker outage discarded a submitted probe");
    drop(rig.server);

    // Restore only the checker. The first probe is a negative control.
    rig.server = launch_real_center(&rig.vars).await;
    rig.host = Host::new(rig.server.address("L1"), SUBMIT);
    let deadline = Instant::now() + Duration::from_secs(120);
    while !blocked_once(&rig, &lease) {
        assert!(
            Instant::now() < deadline,
            "no verdict with issuance off: {}",
            checked_log(&rig.server)
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(claim_probe(&rig.server, THIRD_TOKEN, 2).await.is_none());
    assert_eq!(draft_pool(&rig.host).await["draft_workers"], 0);
    assert_eq!(rig.host.status(&probe).await.0, 404);
    drop(rig.server);

    rig.vars
        .insert("PM_VERIFY_EDGE_DRAFT_PROBATION".into(), "1".into());
    rig.server = launch_real_center(&rig.vars).await;
    let node = Node::new(&rig.server, WORKER_TOKEN);
    assert_eq!(node.try_submit(lease.clone(), wrong, None).await, ack);
    assert_eq!(
        Node::new(&rig.server, OTHER_TOKEN)
            .try_submit(fault, report, None)
            .await,
        fault_ack
    );
    assert_eq!(cooldown_evidence(&rig), cooldown);
    assert!(claim_probe(&rig.server, WORKER_TOKEN, 2).await.is_none());
    assert!(blocked_once(&rig, &lease));
    let host = Host::new(rig.server.address("L1"), SUBMIT);
    let stats = draft_pool(&host).await;
    let id = edge_worker_id(WORKER_TOKEN);
    let row = stats["workers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["worker_id"] == id)
        .unwrap();
    assert_eq!(row["draft_blocked"], true);
    assert_eq!(row["available_draft_slots"], 0);
    assert_eq!(row["trusted"], false);
    println!("inflight=accepted checker_outage=pending issuance_off=judged block=1 cooldown=1 replay=identical");
}
