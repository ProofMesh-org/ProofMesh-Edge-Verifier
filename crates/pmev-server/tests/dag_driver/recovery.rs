#[test]
fn recovery_preflight_checks_pending_scope_without_reissuing_a_completed_receipt() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path();
    let now = 1_700_000_000_000u64;
    let (manifest, sources) = single_proof_manifest();
    let open = || Store::open(&state.join("store"), StoreOptions::default()).unwrap();
    let driver = |store: &Store, env: &str, scope: &str| {
        let mut config = DagDriverConfig::new(LANE, env);
        config.max_open_dags_per_pass = 1;
        config.dispatch_scope = Some(scope.into());
        DagDriver::new(
            config,
            store.clone(),
            make_signer(state),
            state.to_owned(),
            Arc::new(RecordingCompiler::default()),
            Arc::new(ScriptedReviewer::pass_all()),
            Arc::new(Metrics::default()),
            Arc::new(Notify::new()),
        )
        .unwrap()
        .with_clock(Arc::new(move || now + 1000))
    };
    let signed = {
        let store = open();
        register_worker(&store, "draft-0123456789ab", "member-worker", now);
        enqueue_dag_direct(&store, "finished", &manifest, &sources, now);
        let first = driver(&store, ENV, "base-A");
        first.check_recovery().unwrap();
        assert_eq!(first.pass().unwrap(), 1);
        edge_complete_module_with_kproof(
            &store,
            state,
            "draft-0123456789ab",
            None,
            b"KPRF\x01finished",
            now + 1100,
        );
        assert_eq!(first.pass().unwrap(), 1);
        assert_eq!(
            parse_receipt_from_status(&store, &make_signer(state), "finished").outcome,
            Outcome::Passed
        );
        // A terminal DAG does not pin an old environment.
        driver(&store, "other-env", "base-B")
            .check_recovery()
            .unwrap();
        for id in ["pending-one", "pending-two"] {
            enqueue_dag_direct(&store, id, &manifest, &sources, now + 1200);
        }
        store
            .job_status(LANE, "finished")
            .unwrap()
            .unwrap()
            .view
            .signed
            .unwrap()
    };
    let store = open();
    assert!(driver(&store, "other-env", "base-B")
        .check_recovery()
        .is_err());
    let restarted = driver(&store, ENV, "base-A");
    restarted.check_recovery().unwrap();
    for id in ["pending-one", "pending-two"] {
        assert_eq!(restarted.pass().unwrap(), 1);
        let rec = store.dag(LANE, id).unwrap().unwrap();
        let plan = Plan::parse(&rec.payload.source).unwrap();
        assert_eq!(
            Progress::from_json(&plan, &rec.progress)
                .unwrap()
                .running(&plan),
            ["Solo.Root"]
        );
    }
    let previous = store
        .job_status(LANE, "finished")
        .unwrap()
        .unwrap()
        .view
        .signed
        .unwrap();
    assert_eq!(previous, signed);
    assert_eq!(store.lease_history(LANE, "finished").unwrap().len(), 1);

    restarted.check_recovery().unwrap();
    let other = driver(&store, ENV, "base-B");
    let err = other.check_recovery().unwrap_err();
    assert!(err.to_string().contains("base packs"), "{err}");
    let scope = restarted.dag_dir("pending-one").join("order-scope.json");
    let saved = std::fs::read(&scope).unwrap();
    std::fs::remove_file(&scope).unwrap();
    assert!(restarted.check_recovery().is_err());
    std::fs::write(&scope, saved).unwrap();
    restarted.check_recovery().unwrap();

    // Older binaries could persist a proposal now barred by the module policy.
    // Refuse it before any listener or compiler can pick it up on restart.
    let (manifest, mut sources) = chain_manifest();
    let raw = "set_option autoImplicit true\ndef Big.two : Nat := 2\n";
    let old = sha(DEFS_SRC.as_bytes());
    let new = sha(raw.as_bytes());
    sources.remove(&old);
    sources.insert(new.clone(), raw.into());
    enqueue_dag_direct(
        &store,
        "legacy",
        &manifest.replace(&old, &new),
        &sources,
        now + 1400,
    );
    let err = restarted.check_recovery().unwrap_err();
    assert!(err.to_string().contains("module policy"), "{err}");
    assert!(store.lease_history(LANE, "legacy").unwrap().is_empty());
}

#[test]
fn crash_and_restart_recovery_mid_dag_and_before_settlement() {
    let dir = tempfile::tempdir().unwrap();
    let now = pmev_server::now_ms();
    let (manifest, sources) = chain_manifest();
    let plan = Plan::parse(&manifest).unwrap();

    // --- Phase 1: Driver #1 compiles Big.Defs, dispatches & seals Big.A, dispatches Big.Root ---
    let (mod_a_id, mod_root_id) = {
        let store = Store::open(&dir.path().join("store"), StoreOptions::default()).unwrap();
        register_worker(&store, "draft-0123456789ab", "member-worker", now);
        enqueue_dag_direct(&store, "dag-crash", &manifest, &sources, now);

        let compiler = Arc::new(RecordingCompiler::default());
        let driver = DagDriver::new(
            DagDriverConfig::new(LANE, ENV),
            store.clone(),
            make_signer(dir.path()),
            dir.path().to_path_buf(),
            compiler.clone(),
            Arc::new(ScriptedReviewer::pass_all()),
            Arc::new(Metrics::default()),
            Arc::new(Notify::new()),
        )
        .unwrap();

        assert_eq!(driver.pass().unwrap(), 1);
        let mod_a = edge_complete_module_with_kproof(
            &store,
            dir.path(),
            "draft-0123456789ab",
            None,
            b"KPRF\x01crash-a",
            now + 100,
        );
        assert_eq!(driver.pass().unwrap(), 1);
        let rec = store.dag(LANE, "dag-crash").unwrap().unwrap();
        let prog = Progress::from_json(&plan, &rec.progress).unwrap();
        assert_eq!(prog.running(&plan), ["Big.Root"]);
        let mod_root = module_task_id(&rec.payload, &prog.order(&plan, "Big.Root").unwrap());
        (mod_a, mod_root)
    }; // Driver #1 AND Store dropped here (simulated process crash #1)!

    // --- Phase 2: Reopen Store & Driver #2; verify no recompilation of sealed upstream ---
    let expected_closure_sha = {
        let store = Store::open(&dir.path().join("store"), StoreOptions::default()).unwrap();
        let compiler2 = Arc::new(RecordingCompiler::default());
        let reviewer2 = Arc::new(ScriptedReviewer::pass_all());
        let driver2 = DagDriver::new(
            DagDriverConfig::new(LANE, ENV),
            store.clone(),
            make_signer(dir.path()),
            dir.path().to_path_buf(),
            compiler2.clone(),
            reviewer2.clone(),
            Arc::new(Metrics::default()),
            Arc::new(Notify::new()),
        )
        .unwrap();

        // Pass while Big.Root is still queued: neither Big.Defs nor Big.A is recompiled!
        assert_eq!(driver2.pass().unwrap(), 1);
        assert!(compiler2.compiled_defs.lock().unwrap().is_empty());
        assert!(compiler2.compiled_seals.lock().unwrap().is_empty());

        // Simulate crash #2: Root is sealed in Progress (via `save_dag`) BEFORE `settle_dag`
        // / `complete_dag_passed` runs!
        let rec = store.dag(LANE, "dag-crash").unwrap().unwrap();
        let mut prog = Progress::from_json(&plan, &rec.progress).unwrap();
        let order_root = prog.order(&plan, "Big.Root").unwrap();
        let closure_sha = sha(b"verified-root-closure-after-crash");
        let root_cert = Certificate {
            module_name: "Big.Root".into(),
            artifact_sha256: closure_sha.clone(),
            dependencies: order_root.dependencies,
            theorems: BTreeMap::from([("Big.Root.main".into(), sha(b"type-digest:Big.Root.main"))]),
            axioms: BTreeSet::new(),
            assumed: BTreeMap::new(),
        };
        prog.seal(&plan, &root_cert).unwrap();
        store
            .save_dag(LANE, "dag-crash", rec.revision, prog.to_json(), now + 500)
            .unwrap();
        closure_sha
    }; // Driver #2 AND Store dropped here (simulated process crash #2 right before settle)!

    // --- Phase 3: Reopen Store & Driver #3; settles cleanly with idempotent receipt ---
    let store = Store::open(&dir.path().join("store"), StoreOptions::default()).unwrap();
    let compiler3 = Arc::new(RecordingCompiler::default());
    let driver3 = DagDriver::new(
        DagDriverConfig::new(LANE, ENV),
        store.clone(),
        make_signer(dir.path()),
        dir.path().to_path_buf(),
        compiler3.clone(),
        Arc::new(ScriptedReviewer::pass_all()),
        Arc::new(Metrics::default()),
        Arc::new(Notify::new()),
    )
    .unwrap()
    .with_clock(Arc::new(|| pmev_server::now_ms() + 2 * 86_400_000));

    assert_eq!(driver3.pass().unwrap(), 1);
    assert!(store.open_dags(LANE, 10).unwrap().is_empty());
    assert!(compiler3.compiled_defs.lock().unwrap().is_empty());
    assert!(compiler3.compiled_seals.lock().unwrap().is_empty());

    // Subsequent pass is a clean idempotent no-op.
    assert_eq!(driver3.pass().unwrap(), 0);

    let receipt = parse_receipt_from_status(&store, &make_signer(dir.path()), "dag-crash");
    assert_eq!(receipt.outcome, Outcome::Passed);
    assert!(receipt.trusted);
    let leases = store.lease_history(LANE, "dag-crash").unwrap();
    assert_eq!(
        leases.last().unwrap().kproof_sha256.as_deref(),
        Some(expected_closure_sha.as_str())
    );
    for mod_id in [mod_a_id, mod_root_id] {
        assert_eq!(
            store.job(LANE, &mod_id).unwrap().unwrap().state,
            InternalJobState::Exhausted
        );
        assert!(store.job_status(LANE, &mod_id).unwrap().is_none());
    }
}

#[test]
fn corrupt_progress_settles_cleanly_as_environment_fault_without_panicking() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("store"), StoreOptions::default()).unwrap();
    let now = 1_700_000_000_000u64;
    let (manifest, sources) = chain_manifest();
    enqueue_dag_direct(&store, "dag-corrupt", &manifest, &sources, now);

    let rec = store.dag(LANE, "dag-corrupt").unwrap().unwrap();
    store
        .save_dag(
            LANE,
            "dag-corrupt",
            rec.revision,
            "{not valid progress json".into(),
            now + 10,
        )
        .unwrap();

    let driver = DagDriver::new(
        DagDriverConfig::new(LANE, ENV),
        store.clone(),
        make_signer(dir.path()),
        dir.path().to_path_buf(),
        Arc::new(RecordingCompiler::default()),
        Arc::new(ScriptedReviewer::pass_all()),
        Arc::new(Metrics::default()),
        Arc::new(Notify::new()),
    )
    .unwrap();

    assert_eq!(driver.pass().unwrap(), 1);
    assert!(store.open_dags(LANE, 10).unwrap().is_empty());
    let receipt = parse_receipt_from_status(&store, &make_signer(dir.path()), "dag-corrupt");
    assert_eq!(receipt.outcome, Outcome::InfraFault);
    assert_eq!(receipt.failure_class, Some(FailureClass::Environment));
    assert!(!receipt.trusted);
}

#[test]
fn crash_after_marking_proof_building_before_enqueue_recovers_cleanly() {
    let dir = tempfile::tempdir().unwrap();
    let now = pmev_server::now_ms();
    let (manifest, sources) = chain_manifest();
    let plan = Plan::parse(&manifest).unwrap();

    // Compile Big.Defs, then simulate crash right after marking Big.A as Building in
    // Progress BEFORE `store.enqueue` created Big.A's module job.
    {
        let store = Store::open(&dir.path().join("store"), StoreOptions::default()).unwrap();
        register_worker(&store, "draft-0123456789ab", "member-worker", now);
        enqueue_dag_direct(&store, "dag-half-dispatch", &manifest, &sources, now);

        // Drive pass 1 to compile Big.Defs and persist its artifacts; then manually rewind
        // to simulate a crash where Big.Root is Building in Progress but not yet enqueued.
        let driver = DagDriver::new(
            DagDriverConfig::new(LANE, ENV),
            store.clone(),
            make_signer(dir.path()),
            dir.path().to_path_buf(),
            Arc::new(RecordingCompiler::default()),
            Arc::new(ScriptedReviewer::pass_all()),
            Arc::new(Metrics::default()),
            Arc::new(Notify::new()),
        )
        .unwrap();
        assert_eq!(driver.pass().unwrap(), 1);
        let mod_a = edge_complete_module_with_kproof(
            &store,
            dir.path(),
            "draft-0123456789ab",
            None,
            b"KPRF\x01half-a",
            now + 50,
        );
        assert_eq!(driver.pass().unwrap(), 1);
        assert_eq!(
            store.job(LANE, &mod_a).unwrap().unwrap().state,
            InternalJobState::Exhausted
        );
        // Simulate a brand-new DAG whose Solo.Root was marked Building before `store.enqueue`.
        let (solo_m, solo_s) = single_proof_manifest();
        let solo_plan = Plan::parse(&solo_m).unwrap();
        enqueue_dag_direct(&store, "dag-solo-crash", &solo_m, &solo_s, now);
        let rec = store.dag(LANE, "dag-solo-crash").unwrap().unwrap();
        let mut prog = Progress::from_json(&solo_plan, &rec.progress).unwrap();
        prog.start(&solo_plan, "Solo.Root").unwrap();
        let mod_solo = module_task_id(&rec.payload, &prog.order(&solo_plan, "Solo.Root").unwrap());
        assert!(store.job(LANE, &mod_solo).unwrap().is_none());
        store
            .save_dag(
                LANE,
                "dag-solo-crash",
                rec.revision,
                prog.to_json(),
                now + 10,
            )
            .unwrap();
    }

    // Restart: reopen store & driver, verify `pass()` enqueues Solo.Root and completes it!
    let store = Store::open(&dir.path().join("store"), StoreOptions::default()).unwrap();
    let driver = DagDriver::new(
        DagDriverConfig::new(LANE, ENV),
        store.clone(),
        make_signer(dir.path()),
        dir.path().to_path_buf(),
        Arc::new(RecordingCompiler::default()),
        Arc::new(ScriptedReviewer::pass_all()),
        Arc::new(Metrics::default()),
        Arc::new(Notify::new()),
    )
    .unwrap();
    assert_eq!(driver.pass().unwrap(), 2);

    let (solo_m, _) = single_proof_manifest();
    let solo_plan = Plan::parse(&solo_m).unwrap();
    let rec = store.dag(LANE, "dag-solo-crash").unwrap().unwrap();
    let prog = Progress::from_json(&solo_plan, &rec.progress).unwrap();
    let mod_solo = module_task_id(&rec.payload, &prog.order(&solo_plan, "Solo.Root").unwrap());
    // Missing module job was recovered and enqueued by `pass()`!
    assert_eq!(
        store.job(LANE, &mod_solo).unwrap().unwrap().state,
        InternalJobState::Queued
    );
    edge_complete_module_with_kproof(
        &store,
        dir.path(),
        "draft-0123456789ab",
        Some(&mod_solo),
        b"KPRF\x01solo-ok",
        now + 200,
    );
    assert_eq!(driver.pass().unwrap(), 2);
    let receipt = parse_receipt_from_status(&store, &make_signer(dir.path()), "dag-solo-crash");
    assert_eq!(receipt.outcome, Outcome::Passed);
    assert!(receipt.trusted);

    // Finish the remaining Big.Root on `dag-half-dispatch` too to confirm isolation.
    let rec = store.dag(LANE, "dag-half-dispatch").unwrap().unwrap();
    let prog = Progress::from_json(&plan, &rec.progress).unwrap();
    let mod_root = module_task_id(&rec.payload, &prog.order(&plan, "Big.Root").unwrap());
    edge_complete_module_with_kproof(
        &store,
        dir.path(),
        "draft-0123456789ab",
        Some(&mod_root),
        b"KPRF\x01half-root",
        now + 300,
    );
    assert_eq!(driver.pass().unwrap(), 1);
    assert!(store.open_dags(LANE, 10).unwrap().is_empty());
}
