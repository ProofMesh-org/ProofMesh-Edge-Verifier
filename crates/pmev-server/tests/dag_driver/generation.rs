const START: u64 = 1_700_000_000_000;
const LIMIT: u64 = 3_600_000;
const WORKER: &str = "draft-0123456789ab";
const MEMBER: &str = "member-worker";

fn scoped_driver(
    store: &Store,
    state: &Path,
    scope: &str,
    clock: &Arc<AtomicU64>,
    reviewer: Arc<ScriptedReviewer>,
) -> DagDriver {
    let clock = clock.clone();
    DagDriver::new(
        DagDriverConfig {
            dispatch_scope: Some(scope.into()),
            deadline_ms: LIMIT,
            ..DagDriverConfig::new(LANE, ENV)
        },
        store.clone(),
        make_signer(state),
        state.to_owned(),
        Arc::new(RecordingCompiler::default()),
        reviewer,
        Arc::new(Metrics::default()),
        Arc::new(Notify::new()),
    )
    .unwrap()
    .with_clock(Arc::new(move || clock.load(Ordering::Relaxed)))
}

#[test]
fn pruned_generation_cannot_pin_reused_request_to_old_packs() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path();
    let open = || Store::open(&state.join("store"), StoreOptions::default()).unwrap();
    let clock = Arc::new(AtomicU64::new(START));
    let make = |store: &Store, scope| {
        scoped_driver(
            store,
            state,
            scope,
            &clock,
            Arc::new(ScriptedReviewer::pass_all()),
        )
    };
    let (manifest, sources) = single_proof_manifest();
    let (old, child) = {
        let store = open();
        register_worker(&store, WORKER, MEMBER, START);
        enqueue_dag_direct(&store, "reuse", &manifest, &sources, START);
        let driver = make(&store, "base-A");
        driver.pass().unwrap();
        let id = edge_complete_module_with_kproof(&store, state, WORKER, None, b"old", START);
        driver.pass().unwrap();
        assert_eq!(
            parse_receipt_from_status(&store, &make_signer(state), "reuse").outcome,
            Outcome::Passed
        );
        let old = driver.dag_dir("reuse");
        assert!(old.join("order-scope.json").is_file());
        assert!(old.join("modules").is_dir());
        assert!(store.dag_module_binding(LANE, &id).unwrap().is_some());
        // A batch boundary can leave the old exhausted child behind. Its
        // deterministic request ID must not replay the old generation.
        assert_eq!(store.prune_settled(START + 1, 1).unwrap()[0].1, "reuse");
        assert!(store.job(LANE, &id).unwrap().is_some());
        assert!(store.dag_module_binding(LANE, &id).unwrap().is_none());
        // Stop between the pruning transaction and filesystem cleanup.
        (old, id)
    };
    let new = {
        let store = open();
        enqueue_dag_direct(&store, "reuse", &manifest, &sources, START + 1);
        let driver = make(&store, "base-B");
        let new = driver.dag_dir("reuse");
        assert_ne!(new, old);
        // A failed unlink must not prevent the new generation from advancing.
        let backup = old.with_extension("backup");
        fs::rename(&old, &backup).unwrap();
        fs::write(&old, b"blocked").unwrap();
        driver.check_recovery().unwrap();
        assert_eq!(driver.pass().unwrap(), 1);
        assert!(new.join("order-scope.json").is_file());
        assert_eq!(store.retired_dags(LANE, 0, 10).unwrap().len(), 1);
        fs::remove_file(&old).unwrap();
        fs::rename(backup, &old).unwrap();
        new
    };
    let store = open();
    let driver = make(&store, "base-B");
    driver.check_recovery().unwrap();
    assert!(!old.exists());
    assert!(store.retired_dags(LANE, 0, 10).unwrap().is_empty());
    assert_eq!(driver.dag_dir("reuse"), new);
    assert!(make(&store, "base-A").check_recovery().is_err());
    let mut payload = store.load_payload(LANE, &child).unwrap();
    payload.submitter_member_id = None;
    driver.checked_dispatch(&payload, "base-B").unwrap();
    edge_complete_module_with_kproof(&store, state, WORKER, Some(&child), b"new", START + 2);
    driver.pass().unwrap();
    assert_eq!(
        parse_receipt_from_status(&store, &make_signer(state), "reuse").outcome,
        Outcome::Passed
    );
}

#[test]
fn recovery_keeps_legacy_directory_and_binding_until_retention() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path();
    let open = || Store::open(&state.join("store"), StoreOptions::default()).unwrap();
    let clock = Arc::new(AtomicU64::new(START));
    let make = |store: &Store, scope| {
        scoped_driver(
            store,
            state,
            scope,
            &clock,
            Arc::new(ScriptedReviewer::pass_all()),
        )
    };
    let (manifest, sources) = single_proof_manifest();
    let lane = state.join("dag").join(LANE);
    let legacy = lane.join(sha(b"legacy"));
    let (child, binding) = {
        let store = open();
        register_worker(&store, WORKER, MEMBER, START);
        enqueue_dag_direct(&store, "legacy", &manifest, &sources, START);
        let driver = make(&store, "base-A");
        driver.pass().unwrap();
        fs::rename(driver.dag_dir("legacy"), &legacy).unwrap();
        let rec = store.dag(LANE, "legacy").unwrap().unwrap();
        let plan = Plan::parse(&manifest).unwrap();
        let progress = Progress::from_json(&plan, &rec.progress).unwrap();
        let child = module_task_id(&rec.payload, &progress.order(&plan, "Solo.Root").unwrap());
        let binding = lane.join("bindings").join(sha(child.as_bytes()));
        fs::create_dir_all(lane.join("bindings")).unwrap();
        fs::write(
            &binding,
            store.dag_module_binding(LANE, &child).unwrap().unwrap(),
        )
        .unwrap();
        (child, binding)
    };
    // Recreate the pre-upgrade schema with an in-flight dispatch.
    rusqlite::Connection::open(state.join("store/pmev.sqlite3"))
        .unwrap()
        .execute_batch("DROP TABLE dag_dispatch; DROP TABLE dag_artifacts;")
        .unwrap();
    let store = open();
    let driver = make(&store, "base-A");
    let orphan = lane.join(sha(b"pruned-before-upgrade"));
    fs::create_dir(&orphan).unwrap();
    fs::write(orphan.join("order-scope.json"), b"old scope").unwrap();
    driver.check_recovery().unwrap();
    assert!(!orphan.exists());
    assert!(make(&store, "base-B").check_recovery().is_err());
    let mut payload = store.load_payload(LANE, &child).unwrap();
    payload.submitter_member_id = None;
    driver.checked_dispatch(&payload, "base-A").unwrap();
    edge_complete_module_with_kproof(&store, state, WORKER, None, b"legacy", START);
    driver.pass().unwrap();
    store.prune_settled(START + 1, 10).unwrap();
    driver.pass().unwrap();
    assert!(!legacy.exists() && !binding.exists());
}

#[test]
fn restart_after_unobserved_submission_and_review_crossing_deadline_both_time_out() {
    for during_review in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path();
        let open = || Store::open(&state.join("store"), StoreOptions::default()).unwrap();
        let (manifest, sources) = single_proof_manifest();
        let clock = Arc::new(AtomicU64::new(START));
        let after = clock.clone();
        let reviewer = Arc::new(ScriptedReviewer::new(move |req| {
            after.store(START + LIMIT, Ordering::Relaxed);
            ScriptedReviewer::pass_all().review_closure(req.clone())
        }));
        {
            let store = open();
            register_worker(&store, WORKER, MEMBER, START);
            enqueue_dag_direct(&store, "late", &manifest, &sources, START);
            let driver = scoped_driver(&store, state, "base", &clock, reviewer.clone());
            driver.pass().unwrap();
            edge_complete_module_with_kproof(&store, state, WORKER, None, b"valid", START);
            let rec = store.dag(LANE, "late").unwrap().unwrap();
            let plan = Plan::parse(&manifest).unwrap();
            assert_eq!(
                Progress::from_json(&plan, &rec.progress)
                    .unwrap()
                    .started_at_ms(),
                None
            );
        }
        let store = open();
        if !during_review {
            clock.store(START + LIMIT + 1, Ordering::Relaxed);
        }
        let driver = scoped_driver(&store, state, "base", &clock, reviewer.clone());
        driver.check_recovery().unwrap();
        assert_eq!(driver.pass().unwrap(), 1);
        assert_eq!(
            reviewer.calls.lock().unwrap().len(),
            usize::from(during_review)
        );
        let receipt = parse_receipt_from_status(&store, &make_signer(state), "late");
        assert_eq!(
            (receipt.outcome, receipt.failure_class),
            (Outcome::InfraFault, Some(FailureClass::Timeout))
        );
        assert_eq!(store.pending_certificates(MEMBER).unwrap(), 0);
    }
}

#[test]
fn timeout_retirement_failure_leaves_parent_open_and_releases_all_four_on_restart() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path();
    let open = || Store::open(&state.join("store"), StoreOptions::default()).unwrap();
    let clock = Arc::new(AtomicU64::new(START));
    let reviewer = Arc::new(ScriptedReviewer::pass_all());
    let make = |store: &Store| scoped_driver(store, state, "base", &clock, reviewer.clone());
    let mut modules = Vec::new();
    let mut sources = BTreeMap::new();
    let deps = ["Fan.A", "Fan.B", "Fan.C", "Fan.D"];
    for name in deps.into_iter().chain(["Fan.Root"]) {
        let sig = format!("theorem {name}.main : True");
        let source = format!("{sig} := trivial\n");
        let digest = sha(source.as_bytes());
        modules.push(json!({
            "module_name": name, "role":"proof", "source_sha256":digest,
            "imports":["Init"], "signatures":[sig],
            "deps": if name == "Fan.Root" { &deps[..] } else { &[] }
        }));
        sources.insert(digest, source);
    }
    let manifest = json!({"schema_version":1,"root":"Fan.Root","modules":modules}).to_string();
    let plan = Plan::parse(&manifest).unwrap();
    let children = {
        let store = open();
        register_worker(&store, WORKER, MEMBER, START);
        enqueue_dag_direct(&store, "quota", &manifest, &sources, START);
        let driver = make(&store);
        driver.pass().unwrap();
        let rec = store.dag(LANE, "quota").unwrap().unwrap();
        let progress = Progress::from_json(&plan, &rec.progress).unwrap();
        // Start the last topological child first. Only its clock has expired.
        let mut children = Vec::new();
        for (i, name) in progress.running(&plan).into_iter().rev().enumerate() {
            let child = module_task_id(&rec.payload, &progress.order(&plan, name).unwrap());
            edge_complete_module_with_kproof(
                &store,
                state,
                WORKER,
                Some(&child),
                name.as_bytes(),
                START + i as u64,
            );
            children.push(child);
        }
        assert_eq!(store.pending_certificates(MEMBER).unwrap(), 4);
        let db = rusqlite::Connection::open(state.join("store/pmev.sqlite3")).unwrap();
        db.execute_batch(
            "CREATE TRIGGER fail_retirement BEFORE UPDATE OF lease_state ON job_leases
            WHEN NEW.lease_state='revoked' BEGIN SELECT RAISE(ABORT,'retirement failed'); END;",
        )
        .unwrap();
        clock.store(START + LIMIT, Ordering::Relaxed);
        driver.pass().unwrap();
        let rec = store.dag(LANE, "quota").unwrap().unwrap();
        let progress = Progress::from_json(&plan, &rec.progress).unwrap();
        assert_eq!(progress.started_at_ms(), Some(START));
        assert!(progress.outcome(&plan).is_some());
        assert_eq!(store.open_dags(LANE, 10).unwrap(), ["quota"]);
        assert_eq!(store.pending_certificates(MEMBER).unwrap(), 4);
        assert!(store.lease_history(LANE, "quota").unwrap().is_empty());
        db.execute_batch("DROP TRIGGER fail_retirement").unwrap();
        children
    };
    let store = open();
    let driver = make(&store);
    driver.check_recovery().unwrap();
    driver.pass().unwrap();
    assert_eq!(store.pending_certificates(MEMBER).unwrap(), 0);
    assert!(reviewer.calls.lock().unwrap().is_empty());
    for child in children {
        assert_eq!(
            store.job(LANE, &child).unwrap().unwrap().state,
            InternalJobState::Exhausted
        );
        assert!(!store.lease_history(LANE, &child).unwrap()[0].active);
    }
    let receipt = parse_receipt_from_status(&store, &make_signer(state), "quota");
    assert_eq!(
        (receipt.outcome, receipt.failure_class),
        (Outcome::InfraFault, Some(FailureClass::Timeout))
    );
    assert_eq!(driver.pass().unwrap(), 0);
}

#[test]
fn recovery_releases_old_completed_parent_submissions_and_preserves_live_orders() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path();
    let open = || Store::open(&state.join("store"), StoreOptions::default()).unwrap();
    let clock = Arc::new(AtomicU64::new(START));
    let make = |store: &Store| {
        scoped_driver(
            store,
            state,
            "base",
            &clock,
            Arc::new(ScriptedReviewer::pass_all()),
        )
    };
    let (manifest, sources) = single_proof_manifest();
    {
        let store = open();
        register_worker(&store, WORKER, MEMBER, START);
        let driver = make(&store);
        for id in ["stranded", "live"] {
            enqueue_dag_direct(&store, id, &manifest, &sources, START);
            driver.pass().unwrap();
        }
        for id in ["stranded", "live"] {
            edge_complete_module_with_kproof(&store, state, WORKER, None, id.as_bytes(), START);
        }
        complete_before_retirement(&store, state, "stranded");
        assert_eq!(store.pending_certificates(MEMBER).unwrap(), 2);
    }
    let store = open();
    let driver = make(&store);
    driver.check_recovery().unwrap();
    assert_eq!(store.pending_certificates(MEMBER).unwrap(), 1);
    driver.pass().unwrap();
    assert_eq!(store.pending_certificates(MEMBER).unwrap(), 0);
    let signer = make_signer(state);
    assert_eq!(
        parse_receipt_from_status(&store, &signer, "live").outcome,
        Outcome::Passed
    );
    assert_eq!(
        parse_receipt_from_status(&store, &signer, "stranded").failure_class,
        Some(FailureClass::Timeout)
    );
}

fn complete_before_retirement(store: &Store, state: &Path, id: &str) {
    // Simulate the old completion order and crash before any retirement.
    let parent = store.dag(LANE, id).unwrap().unwrap();
    let lease = store
        .settle_dag(LANE, id, "dag-center", START + LIMIT)
        .unwrap();
    let receipt = Receipt::from_request_and_lease(
        &parent.payload.request,
        &lease.execution_lease(),
        Outcome::InfraFault,
        Some(FailureClass::Timeout),
        false,
        None,
    );
    let signed = make_signer(state).issue(&receipt).unwrap();
    store
        .complete(
            &lease.lease_ref(),
            &lease.worker_id,
            pmev_store::Verdict::Signed(signed),
            START + LIMIT,
        )
        .unwrap();
}
