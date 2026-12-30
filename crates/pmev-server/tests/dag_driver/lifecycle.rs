#[test]
fn overall_deadline_expiry_respects_d29_clock_and_retires_inflight_modules() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("store"), StoreOptions::default()).unwrap();
    let t0 = 1_700_000_000_000u64;
    let deadline_ms = 60_000u64;
    register_worker(&store, "draft-0123456789ab", "member-worker", t0);

    // Part A: Proof-only DAG waits in queue past deadline -> MUST NOT expire (D29)!
    let (solo_manifest, solo_sources) = single_proof_manifest();
    enqueue_dag_direct(&store, "dag-timeout", &solo_manifest, &solo_sources, t0);

    let clock = Arc::new(AtomicU64::new(t0));
    let clock_ref = clock.clone();
    let mut cfg = DagDriverConfig::new(LANE, ENV);
    cfg.deadline_ms = deadline_ms;
    let driver = DagDriver::new(
        cfg.clone(),
        store.clone(),
        make_signer(dir.path()),
        dir.path().to_path_buf(),
        Arc::new(RecordingCompiler::default()),
        Arc::new(ScriptedReviewer::pass_all()),
        Arc::new(Metrics::default()),
        Arc::new(Notify::new()),
    )
    .unwrap()
    .with_clock(Arc::new(move || clock_ref.load(Ordering::Relaxed)));

    // Pass 1 dispatches Solo.Root (still queued, never started).
    assert_eq!(driver.pass().unwrap(), 1);
    // Advance clock well beyond deadline while queued -> still open (D29)!
    clock.store(t0 + deadline_ms * 5, Ordering::Relaxed);
    assert_eq!(driver.pass().unwrap(), 1);
    assert_eq!(store.open_dags(LANE, 10).unwrap(), ["dag-timeout"]);

    // Worker claims and starts Solo.Root at `t_start`.
    let t_start = t0 + deadline_ms * 5 + 1_000;
    let claimed = store
        .claim(
            ClaimFilter {
                lane_id: LANE.into(),
                worker_id: "draft-0123456789ab".into(),
                capabilities: vec![MODULE_CAPABILITY.into()],
                ip_prefix_16: "198.51".into(),
                environment_ids: vec![ENV.into()],
                start_ttl_ms: 60_000,
                trusted: false,
                memory_cap_mb: 8_192,
                request_id: None,
            },
            t_start,
        )
        .unwrap()
        .unwrap();
    store
        .start(
            &claimed.lease.lease_ref(),
            "draft-0123456789ab",
            120_000,
            t_start,
        )
        .unwrap();
    let mod_req_id = claimed.lease.request_id.clone();

    // Halfway through deadline: clock starts at `t_start`, still running!
    clock.store(t_start + deadline_ms / 2, Ordering::Relaxed);
    assert_eq!(driver.pass().unwrap(), 1);
    assert_eq!(store.open_dags(LANE, 10).unwrap(), ["dag-timeout"]);

    // Deadline expires -> DAG settles as InfraFault/Timeout & retires in-flight module!
    clock.store(t_start + deadline_ms, Ordering::Relaxed);
    assert_eq!(driver.pass().unwrap(), 1);
    assert!(store.open_dags(LANE, 10).unwrap().is_empty());

    let receipt = parse_receipt_from_status(&store, &make_signer(dir.path()), "dag-timeout");
    assert_eq!(receipt.outcome, Outcome::InfraFault);
    assert_eq!(receipt.failure_class, Some(FailureClass::Timeout));
    assert!(!receipt.trusted);
    assert_eq!(
        store.job(LANE, &mod_req_id).unwrap().unwrap().state,
        InternalJobState::Exhausted
    );

    // Part B: Diamond DAG where Big.A faults with ResourceLimit while Big.B is still running;
    // when deadline expires, overall verdict preserves earlier ResourceLimit fault class!
    let t_diamond = t_start + deadline_ms + 1_000;
    clock.store(t_diamond, Ordering::Relaxed);
    let (diamond_manifest, diamond_sources) = diamond_manifest();
    enqueue_dag_direct(
        &store,
        "dag-diamond-exp",
        &diamond_manifest,
        &diamond_sources,
        t_diamond,
    );
    assert_eq!(driver.pass().unwrap(), 1);
    let plan = Plan::parse(&diamond_manifest).unwrap();
    let rec = store.dag(LANE, "dag-diamond-exp").unwrap().unwrap();
    let prog = Progress::from_json(&plan, &rec.progress).unwrap();
    let mod_a = module_task_id(&rec.payload, &prog.order(&plan, "Big.A").unwrap());
    let mod_b = module_task_id(&rec.payload, &prog.order(&plan, "Big.B").unwrap());

    // Big.A hits OOM ResourceLimit; Big.B stays running.
    edge_fail_module(
        &store,
        "draft-0123456789ab",
        Some(&mod_a),
        WorkerReport::OomExceededTier {
            detail: "oom".into(),
            next: pmev_store::ResourceDecision::Finish,
            exclude_member: false,
            state: "{}".into(),
        },
        t_diamond + 100,
    );
    clock.store(t_diamond + 200, Ordering::Relaxed);
    assert_eq!(driver.pass().unwrap(), 1);
    // Still waiting for in-flight Big.B before deadline!
    assert_eq!(store.open_dags(LANE, 10).unwrap(), ["dag-diamond-exp"]);

    // Deadline expires -> settles with earlier ResourceLimit class and retires Big.B!
    clock.store(t_diamond + deadline_ms, Ordering::Relaxed);
    assert_eq!(driver.pass().unwrap(), 1);
    assert!(store.open_dags(LANE, 10).unwrap().is_empty());
    let receipt = parse_receipt_from_status(&store, &make_signer(dir.path()), "dag-diamond-exp");
    assert_eq!(receipt.outcome, Outcome::InfraFault);
    assert_eq!(receipt.failure_class, Some(FailureClass::ResourceLimit));
    assert_eq!(
        store.job(LANE, &mod_b).unwrap().unwrap().state,
        InternalJobState::Exhausted
    );
}

#[tokio::test]
async fn async_run_loop_drives_dag_and_shuts_down_cleanly() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("store"), StoreOptions::default()).unwrap();
    let now = 1_700_000_000_000u64;
    let (manifest, sources) = chain_manifest();
    enqueue_dag_direct(&store, "dag-async", &manifest, &sources, now);

    let mut cfg = DagDriverConfig::new(LANE, ENV);
    cfg.poll_interval = Duration::from_millis(25);
    let compiler = Arc::new(RecordingCompiler::default());
    let driver = Arc::new(
        DagDriver::new(
            cfg,
            store.clone(),
            make_signer(dir.path()),
            dir.path().to_path_buf(),
            compiler.clone(),
            Arc::new(ScriptedReviewer::pass_all()),
            Arc::new(Metrics::default()),
            Arc::new(Notify::new()),
        )
        .unwrap(),
    );

    let (stop_tx, stop_rx) = watch::channel(false);
    let handle = tokio::spawn(driver.run(stop_rx));

    // Wait briefly for the background driver loop to compile Big.Defs and dispatch Big.A.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while compiler.compiled_defs.lock().unwrap().is_empty() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "DagDriver::run did not compile definitions in time"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    stop_tx.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(5), handle)
        .await
        .expect("DagDriver::run did not stop on shutdown")
        .unwrap();
}

#[test]
fn shutdown_during_compile_or_seal_leaves_dag_unfailed_and_cursor_paginates_all_open_dags() {
    // 1. Audit HIGH #6: CompileError::Shutdown on definitions & seals leaves DAG intact.
    struct ShutdownCompiler;
    impl DagCompiler for ShutdownCompiler {
        fn compile_definition(
            &self,
            _: DefinitionCompileRequest,
        ) -> Result<CompiledModule, CompileError> {
            Err(CompileError::Shutdown)
        }
        fn compile_seal(&self, _: SealCompileRequest) -> Result<CompiledSeal, CompileError> {
            Err(CompileError::Shutdown)
        }
        fn compile_statement(&self, _: StatementCompileRequest) -> Result<Vec<u8>, CompileError> {
            Err(CompileError::Shutdown)
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("store"), StoreOptions::default()).unwrap();
    let now = 1_700_000_000_000u64;
    let (manifest, sources) = chain_manifest();
    enqueue_dag_direct(&store, "dag-shutdown", &manifest, &sources, now);

    let driver = DagDriver::new(
        DagDriverConfig::new(LANE, ENV),
        store.clone(),
        make_signer(dir.path()),
        dir.path().to_path_buf(),
        Arc::new(ShutdownCompiler),
        Arc::new(ScriptedReviewer::pass_all()),
        Arc::new(Metrics::default()),
        Arc::new(Notify::new()),
    )
    .unwrap();
    assert_eq!(driver.pass().unwrap(), 1);
    // DAG must remain open and unfailed!
    assert_eq!(store.open_dags(LANE, 10).unwrap(), ["dag-shutdown"]);
    let rec = store.dag(LANE, "dag-shutdown").unwrap().unwrap();
    let plan = Plan::parse(&manifest).unwrap();
    let prog = Progress::from_json(&plan, &rec.progress).unwrap();
    assert!(prog.outcome(&plan).is_none());

    // 2. Audit MEDIUM #11: rotating cursor advances > max_open_dags_per_pass DAGs fairly.
    let dir2 = tempfile::tempdir().unwrap();
    let store2 = Store::open(&dir2.path().join("store"), StoreOptions::default()).unwrap();
    let (solo_m, solo_s) = single_proof_manifest();
    let solo_plan = Plan::parse(&solo_m).unwrap();
    for i in 1..=5 {
        enqueue_dag_direct(&store2, &format!("dag-page-{i}"), &solo_m, &solo_s, now + i);
    }
    let mut cfg = DagDriverConfig::new(LANE, ENV);
    cfg.max_open_dags_per_pass = 2;
    let driver2 = DagDriver::new(
        cfg,
        store2.clone(),
        make_signer(dir2.path()),
        dir2.path().to_path_buf(),
        Arc::new(RecordingCompiler::default()),
        Arc::new(ScriptedReviewer::pass_all()),
        Arc::new(Metrics::default()),
        Arc::new(Notify::new()),
    )
    .unwrap();

    // Pass 1 -> DAGs 1, 2; Pass 2 -> DAGs 3, 4; Pass 3 -> DAG 5!
    assert_eq!(driver2.pass().unwrap(), 2);
    assert_eq!(driver2.pass().unwrap(), 2);
    assert_eq!(driver2.pass().unwrap(), 1);
    for i in 1..=5 {
        let rec = store2.dag(LANE, &format!("dag-page-{i}")).unwrap().unwrap();
        let prog = Progress::from_json(&solo_plan, &rec.progress).unwrap();
        assert_eq!(
            prog.running(&solo_plan),
            ["Solo.Root"],
            "dag-page-{i} must have been dispatched via rotating cursor"
        );
    }
}
