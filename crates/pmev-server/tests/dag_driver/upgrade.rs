#[test]
fn reused_parent_replaces_queued_child_and_excludes_the_new_submitter() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path();
    let store = Store::open(&state.join("store"), StoreOptions::default()).unwrap();
    let (manifest, sources) = single_proof_manifest();
    let clock = Arc::new(AtomicU64::new(START));
    let driver = scoped_driver(
        &store,
        state,
        "base",
        &clock,
        Arc::new(ScriptedReviewer::pass_all()),
    );
    register_worker(&store, WORKER, MEMBER, START);
    enqueue_dag_for(&store, "reuse", &manifest, &sources, "alice", START);
    driver.pass().unwrap();
    let child = store
        .bound_dag_modules(LANE, "reuse")
        .unwrap()
        .pop()
        .unwrap();
    complete_before_retirement(&store, state, "reuse");
    assert_eq!(store.prune_settled(START + LIMIT + 1, 10).unwrap().len(), 1);
    let old = store.job(LANE, &child).unwrap().unwrap();
    assert_eq!(old.state, InternalJobState::Queued);
    assert_eq!(old.submitter_member_id.as_deref(), Some("alice"));

    clock.store(START + LIMIT + 2, Ordering::Relaxed);
    enqueue_dag_for(
        &store,
        "reuse",
        &manifest,
        &sources,
        MEMBER,
        START + LIMIT + 2,
    );
    driver.pass().unwrap();
    let fresh = store.job(LANE, &child).unwrap().unwrap();
    assert_eq!(fresh.submitter_member_id.as_deref(), Some(MEMBER));
    assert!(store.owns_dag_module(LANE, "reuse", &child).unwrap());
    let claim = store
        .claim(
            ClaimFilter {
                lane_id: LANE.into(),
                worker_id: WORKER.into(),
                capabilities: vec![MODULE_CAPABILITY.into()],
                ip_prefix_16: "198.51".into(),
                environment_ids: vec![ENV.into()],
                start_ttl_ms: 60_000,
                trusted: false,
                memory_cap_mb: 8_192,
                request_id: Some(child.clone()),
            },
            START + LIMIT + 3,
        )
        .unwrap();
    assert!(claim.is_none());
    let other = "draft-fedcba987654";
    register_worker(&store, other, "alice", START + LIMIT + 3);
    edge_complete_module_with_kproof(
        &store,
        state,
        other,
        Some(&child),
        b"fresh",
        START + LIMIT + 4,
    );
    driver.pass().unwrap();
    assert_eq!(
        parse_receipt_from_status(&store, &make_signer(state), "reuse").outcome,
        Outcome::Passed
    );
}

#[test]
fn child_id_collision_faults_the_new_order_without_retiring_an_unrelated_parent() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path();
    let store = Store::open(&state.join("store"), StoreOptions::default()).unwrap();
    let (manifest, sources) = single_proof_manifest();
    let clock = Arc::new(AtomicU64::new(START));
    let driver = scoped_driver(
        &store,
        state,
        "base",
        &clock,
        Arc::new(ScriptedReviewer::pass_all()),
    );
    // Derive the future ID without dispatching it.
    let plan = Plan::parse(&manifest).unwrap();
    let payload =
        serde_json::from_value(payload_for("future", DAG_CAPABILITY, ENV, &manifest)).unwrap();
    let collision = module_task_id(
        &payload,
        &Progress::new(&plan).order(&plan, "Solo.Root").unwrap(),
    );
    enqueue_dag_direct(&store, &collision, &manifest, &sources, START);
    complete_before_retirement(&store, state, &collision);
    let original = store.job_status(LANE, &collision).unwrap();
    enqueue_dag_direct(&store, "future", &manifest, &sources, START + LIMIT);
    driver.pass().unwrap();
    assert!(store.open_dags(LANE, 10).unwrap().is_empty());
    assert_eq!(store.job_status(LANE, &collision).unwrap(), original);
    assert!(store
        .dag_module_binding(LANE, &collision)
        .unwrap()
        .is_none());
    let receipt = parse_receipt_from_status(&store, &make_signer(state), "future");
    assert_eq!(
        (receipt.outcome, receipt.failure_class),
        (Outcome::InfraFault, Some(FailureClass::Environment))
    );
}

#[tokio::test]
async fn disabled_dag_listener_frees_orphan_quota_but_keeps_live_submissions() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path();
    let (manifest, sources) = single_proof_manifest();
    let clock = Arc::new(AtomicU64::new(START));
    let live = {
        let store = Store::open(&state.join("store"), StoreOptions::default()).unwrap();
        let driver = scoped_driver(
            &store,
            state,
            "base",
            &clock,
            Arc::new(ScriptedReviewer::pass_all()),
        );
        register_worker(&store, WORKER, MEMBER, START);
        for id in ["old1", "old2", "old3", "old4", "live"] {
            enqueue_dag_direct(&store, id, &manifest, &sources, START);
        }
        driver.pass().unwrap();
        for id in ["old1", "old2", "old3", "old4", "live"] {
            let child = store.bound_dag_modules(LANE, id).unwrap().pop().unwrap();
            edge_complete_module_with_kproof(
                &store,
                state,
                WORKER,
                Some(&child),
                id.as_bytes(),
                START,
            );
            if id != "live" {
                complete_before_retirement(&store, state, id);
            }
        }
        assert_eq!(store.pending_certificates(MEMBER).unwrap(), 5);
        store
            .bound_dag_modules(LANE, "live")
            .unwrap()
            .pop()
            .unwrap()
    };
    // No generation tables are available on a pre-upgrade database.
    rusqlite::Connection::open(state.join("store/pmev.sqlite3"))
        .unwrap()
        .execute_batch("DROP TABLE dag_dispatch; DROP TABLE dag_artifacts;")
        .unwrap();
    let cfg = config(&vars(state));
    assert!(cfg.dag.is_none());
    let app = Running::start(cfg).await;
    assert_eq!(app.store().pending_certificates(MEMBER).unwrap(), 1);
    assert!(app.store().lease_history(LANE, &live).unwrap()[0].active);
    assert_eq!(app.store().open_dags(LANE, 10).unwrap(), ["live"]);
    app.stop().await;
}

#[test]
fn legacy_late_clock_is_corrected_even_when_the_earliest_sibling_is_sealed() {
    for sealed in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path();
        let open = || Store::open(&state.join("store"), StoreOptions::default()).unwrap();
        let (manifest, sources) = diamond_manifest();
        let plan = Plan::parse(&manifest).unwrap();
        let clock = Arc::new(AtomicU64::new(START));
        {
            let store = open();
            let driver = scoped_driver(
                &store,
                state,
                "base",
                &clock,
                Arc::new(ScriptedReviewer::pass_all()),
            );
            register_worker(&store, WORKER, MEMBER, START);
            enqueue_dag_direct(&store, "legacy-clock", &manifest, &sources, START);
            driver.pass().unwrap();
            let rec = store.dag(LANE, "legacy-clock").unwrap().unwrap();
            let progress = Progress::from_json(&plan, &rec.progress).unwrap();
            let ids = progress
                .running(&plan)
                .into_iter()
                .map(|name| module_task_id(&rec.payload, &progress.order(&plan, name).unwrap()))
                .collect::<Vec<_>>();
            edge_complete_module_with_kproof(&store, state, WORKER, Some(&ids[1]), b"early", START);
            if sealed {
                driver.pass().unwrap();
                assert_eq!(
                    store.job(LANE, &ids[1]).unwrap().unwrap().state,
                    InternalJobState::Exhausted
                );
            }
            edge_complete_module_with_kproof(
                &store,
                state,
                WORKER,
                Some(&ids[0]),
                b"late",
                START + 300_000,
            );
            let rec = store.dag(LANE, "legacy-clock").unwrap().unwrap();
            let mut snapshot: Value = serde_json::from_str(&rec.progress).unwrap();
            snapshot["started_at_ms"] = json!(START + 300_000);
            store
                .save_dag(
                    LANE,
                    "legacy-clock",
                    rec.revision,
                    snapshot.to_string(),
                    START + 300_000,
                )
                .unwrap();
        }
        if sealed {
            // Repeat against the file-only dispatch layout used by dev.
            let lane = state.join("dag").join(LANE);
            let original = fs::read_dir(&lane).unwrap().next().unwrap().unwrap().path();
            fs::rename(original, lane.join(sha(b"legacy-clock"))).unwrap();
            rusqlite::Connection::open(state.join("store/pmev.sqlite3"))
                .unwrap()
                .execute_batch("DROP TABLE dag_dispatch; DROP TABLE dag_artifacts;")
                .unwrap();
        }
        clock.store(START + LIMIT + 1, Ordering::Relaxed);
        let store = open();
        let reviewer = Arc::new(ScriptedReviewer::pass_all());
        let driver = scoped_driver(&store, state, "base", &clock, reviewer.clone());
        driver.check_recovery().unwrap();
        driver.pass().unwrap();
        assert!(reviewer.calls.lock().unwrap().is_empty());
        let rec = store.dag(LANE, "legacy-clock").unwrap().unwrap();
        assert_eq!(
            Progress::from_json(&plan, &rec.progress)
                .unwrap()
                .started_at_ms(),
            Some(START)
        );
        let receipt = parse_receipt_from_status(&store, &make_signer(state), "legacy-clock");
        assert_eq!(
            (receipt.outcome, receipt.failure_class),
            (Outcome::InfraFault, Some(FailureClass::Timeout))
        );
    }
}

#[test]
fn corrupt_progress_retires_bound_submissions_before_signing() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path();
    let store = Store::open(&state.join("store"), StoreOptions::default()).unwrap();
    let (manifest, sources) = single_proof_manifest();
    let clock = Arc::new(AtomicU64::new(START));
    let driver = scoped_driver(
        &store,
        state,
        "base",
        &clock,
        Arc::new(ScriptedReviewer::pass_all()),
    );
    register_worker(&store, WORKER, MEMBER, START);
    enqueue_dag_direct(&store, "broken", &manifest, &sources, START);
    driver.pass().unwrap();
    edge_complete_module_with_kproof(&store, state, WORKER, None, b"proof", START);
    let rec = store.dag(LANE, "broken").unwrap().unwrap();
    store
        .save_dag(LANE, "broken", rec.revision, "{".into(), START)
        .unwrap();
    assert_eq!(store.pending_certificates(MEMBER).unwrap(), 1);
    driver.pass().unwrap();
    assert_eq!(store.pending_certificates(MEMBER).unwrap(), 0);
    let receipt = parse_receipt_from_status(&store, &make_signer(state), "broken");
    assert_eq!(receipt.failure_class, Some(FailureClass::Environment));
}

#[test]
fn expiry_during_review_preparation_skips_kernel_execution() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path();
    let store = Store::open(&state.join("store"), StoreOptions::default()).unwrap();
    let (manifest, sources) = single_proof_manifest();
    let clock = Arc::new(AtomicU64::new(START));
    let reviewer = Arc::new(ScriptedReviewer::pass_all());
    let driver = scoped_driver(&store, state, "base", &clock, reviewer.clone());
    register_worker(&store, WORKER, MEMBER, START);
    enqueue_dag_direct(&store, "slow", &manifest, &sources, START);
    driver.pass().unwrap();
    edge_complete_module_with_kproof(&store, state, WORKER, None, b"proof", START);
    // Advance only after begin_verification, when review inputs are assembled.
    let db = state.join("store/pmev.sqlite3");
    let driver = driver.with_clock(Arc::new(move || {
        let preparing: bool =
            rusqlite::Connection::open_with_flags(&db, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
                .unwrap()
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM job_leases WHERE central_attempts > 0)",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
        if preparing {
            START + LIMIT
        } else {
            START
        }
    }));
    driver.pass().unwrap();
    assert!(reviewer.calls.lock().unwrap().is_empty());
    let receipt = parse_receipt_from_status(&store, &make_signer(state), "slow");
    assert_eq!(receipt.failure_class, Some(FailureClass::Timeout));
}

#[test]
fn legacy_chain_reopens_and_dispatches_but_cannot_be_newly_admitted() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path();
    let open = || Store::open(&state.join("store"), StoreOptions::default()).unwrap();
    // Share source digests so today's storage writer can seed an old 66-module graph.
    let code = "theorem Legacy.M0.main : True := trivial\n";
    let digest = sha(code.as_bytes());
    let sources = BTreeMap::from([(digest.clone(), code.into())]);
    let modules: Vec<_> = (0..66).map(|i| json!({
        "module_name":format!("Legacy.M{i}"), "role":"proof", "source_sha256":digest,
        "imports":["Init"], "deps":if i == 0 {vec![]} else {vec![format!("Legacy.M{}", i-1)]},
        "signatures":[format!("theorem Legacy.M{i}.main : True")]
    })).collect();
    let manifest = json!({"schema_version":1, "modules":modules,"root":"Legacy.M65"}).to_string();
    assert!(Plan::parse(&manifest).is_err());
    let plan = Plan::parse_stored(&manifest).unwrap();
    persist_dag(
        &open(),
        "legacy",
        &manifest,
        &sources,
        "alice",
        START,
        &plan,
    );
    let store = open();
    let driver = scoped_driver(
        &store,
        state,
        "base",
        &Arc::new(AtomicU64::new(START)),
        Arc::new(ScriptedReviewer::pass_all()),
    );
    driver.check_recovery().unwrap();
    driver.pass().unwrap();
    let child = store
        .bound_dag_modules(LANE, "legacy")
        .unwrap()
        .pop()
        .unwrap();
    let mut payload = store.load_payload(LANE, &child).unwrap();
    payload.submitter_member_id = None;
    driver.checked_dispatch(&payload, "base").unwrap();
}
