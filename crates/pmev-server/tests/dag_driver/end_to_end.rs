#[tokio::test]
async fn multi_module_dag_end_to_end_passes_with_verified_receipt_and_hides_modules() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("store"), StoreOptions::default()).unwrap();
    let now = 1_700_000_000_000u64;
    register_worker(&store, "draft-0123456789ab", "member-worker", now);

    // Mount real HTTP `DagLane` router alongside `DagDriver`.
    let lane_cfg = lane_config(dir.path());
    let lane = DagLane::new(
        &lane_cfg,
        store.clone(),
        StoreGates::default(),
        Duration::from_secs(10),
        Default::default(),
    )
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop_tx, stop_rx) = watch::channel(false);
    tokio::spawn(serve(
        listener,
        router(lane),
        ConnectionLimits::default(),
        stop_rx,
    ));
    let host = Host::new(addr, TOKEN);

    let (manifest, sources) = chain_manifest();
    let raw_payload = payload_for("dag-pass-1", DAG_CAPABILITY, ENV, &manifest);
    let submit_body = json!({
        "request": raw_payload["request"],
        "manifest": manifest,
        "sources": sources,
        "submitter_member_id": "member-submitter",
    });
    let (code, ack) = host.post("/v1/enqueue-dag", &submit_body).await;
    assert_eq!((code, &ack["status"]), (200, &json!("enqueued")));

    let compiler = Arc::new(RecordingCompiler::default());
    let reviewer = Arc::new(ScriptedReviewer::pass_all());
    let wake = Arc::new(Notify::new());
    let metrics = Arc::new(Metrics::default());
    let clock = Arc::new(AtomicU64::new(now));
    let clock_ref = clock.clone();
    let driver = DagDriver::new(
        DagDriverConfig {
            dispatch_scope: Some("test-scope".into()),
            ..DagDriverConfig::new(LANE, ENV)
        },
        store.clone(),
        make_signer(dir.path()),
        dir.path().to_path_buf(),
        compiler.clone(),
        reviewer.clone(),
        metrics,
        wake.clone(),
    )
    .unwrap()
    .with_clock(Arc::new(move || clock_ref.load(Ordering::Relaxed)));

    // Pass 1: compiles Big.Defs and dispatches Big.A.
    assert_eq!(driver.pass().unwrap(), 1);
    assert_eq!(
        compiler.compiled_defs.lock().unwrap().as_slice(),
        ["Big.Defs"]
    );
    assert!(compiler.compiled_seals.lock().unwrap().is_empty());

    // Edge worker completes Big.A.
    let mod_a_id = edge_complete_module_with_kproof(
        &store,
        dir.path(),
        "draft-0123456789ab",
        None,
        b"KPRF\x01raw-module-a",
        now + 100,
    );
    // `/v1/status` MUST hide `lean4:dag-module` jobs (D30)!
    assert!(store.job_status(LANE, &mod_a_id).unwrap().is_none());
    assert_eq!(host.status(&mod_a_id).await.0, 404);
    // Persisted dispatch bundle for Big.A must include Big.Defs as a `SourceModule`.
    let bundle_a = driver
        .load_dispatch_bundle("dag-pass-1", &mod_a_id)
        .unwrap()
        .expect("dispatch bundle for Big.A");
    assert_eq!(bundle_a.module_name, "Big.A");
    assert_eq!(bundle_a.source_modules.len(), 1);
    assert_eq!(bundle_a.source_modules[0].module, "Big.Defs");

    // Before the D39 conclusion, only the exact live order is usable.
    let mut payload = store.load_payload(LANE, &mod_a_id).unwrap();
    assert!(payload.submitter_member_id.is_some());
    assert!(driver.checked_dispatch(&payload, "test-scope").is_err());
    // Match Store::leased_payload, preserving the submitter only in the center.
    payload.submitter_member_id = None;
    assert_eq!(
        driver.checked_dispatch(&payload, "test-scope").unwrap(),
        bundle_a
    );
    assert!(driver
        .checked_dispatch(&payload, "other-toolchain")
        .is_err());
    let mut swapped = payload.clone();
    swapped.request.request_id = "dag-different".into();
    assert!(driver.checked_dispatch(&swapped, "test-scope").is_err());
    swapped = payload.clone();
    swapped.source.push_str("\n-- stale");
    assert!(driver.checked_dispatch(&swapped, "test-scope").is_err());
    let dir_a = driver.dag_dir("dag-pass-1");
    let dispatch_path = dir_a
        .join("dispatch")
        .join(format!("{}.json", sha(mod_a_id.as_bytes())));
    let original = std::fs::read(&dispatch_path).unwrap();
    for variant in ["missing", "swap", "digest", "drop", "other-parent"] {
        let mut changed = bundle_a.clone();
        match variant {
            "swap" => changed.module_name = "Big.Root".into(),
            "digest" => changed.source_modules[0].expected_public_olean_blake3 = "0".repeat(64),
            "drop" => changed.source_modules.clear(),
            "other-parent" => changed.parent_request_id = "other".into(),
            _ => {}
        }
        if variant == "missing" {
            std::fs::remove_file(&dispatch_path).unwrap();
        } else {
            std::fs::write(&dispatch_path, serde_json::to_vec(&changed).unwrap()).unwrap();
        }
        assert!(
            driver.checked_dispatch(&payload, "test-scope").is_err(),
            "{variant}"
        );
    }
    std::fs::write(&dispatch_path, original).unwrap();
    let defs = dir_a
        .join("modules")
        .join(sha(b"Big.Defs"))
        .join("olean/Big");
    let hidden = defs.join("Defs.olean.private");
    std::fs::write(&hidden, b"unapproved").unwrap();
    assert!(driver.checked_dispatch(&payload, "test-scope").is_err());
    std::fs::remove_file(hidden).unwrap();
    assert!(driver.checked_dispatch(&payload, "test-scope").is_ok());

    // Pass 2: reviews Big.A closure, compiles Big.A seal, retires Big.A, dispatches Big.Root.
    clock.store(now + 200, Ordering::Relaxed);
    assert_eq!(driver.pass().unwrap(), 1);
    assert!(driver.checked_dispatch(&payload, "test-scope").is_err());
    assert_eq!(
        store.job(LANE, &mod_a_id).unwrap().unwrap().state,
        InternalJobState::Exhausted
    );
    assert!(store.job_status(LANE, &mod_a_id).unwrap().is_none());
    {
        let seals = compiler.compiled_seals.lock().unwrap();
        assert_eq!(seals.len(), 1);
        assert_eq!(seals[0].0, "Big.A");
        assert_eq!(seals[0].1.len(), 1, "Big.A seal gets Big.Defs olean dir");
    }

    // Edge worker completes Big.Root.
    let mod_root_id = edge_complete_module_with_kproof(
        &store,
        dir.path(),
        "draft-0123456789ab",
        None,
        b"KPRF\x01raw-module-root",
        now + 300,
    );
    assert!(store.job_status(LANE, &mod_root_id).unwrap().is_none());
    assert_eq!(host.status(&mod_root_id).await.0, 404);
    // Dispatch bundle for Big.Root must carry Big.Defs AND Big.A seal in topological order!
    let bundle_root = driver
        .load_dispatch_bundle("dag-pass-1", &mod_root_id)
        .unwrap()
        .expect("dispatch bundle for Big.Root");
    let bundle_names: Vec<&str> = bundle_root
        .source_modules
        .iter()
        .map(|s| s.module.as_str())
        .collect();
    assert_eq!(bundle_names, ["Big.Defs", "Big.A"]);

    // Pass 3: D39 full-closure review of Big.Root closes DAG directly without sealing root,
    // signs Passed receipt via lane ReceiptSigner, and retires Big.Root.
    clock.store(now + 400, Ordering::Relaxed);
    assert_eq!(driver.pass().unwrap(), 1);
    assert!(store.open_dags(LANE, 10).unwrap().is_empty());
    // Root module was NOT sealed (D39 direct closure).
    assert_eq!(compiler.compiled_seals.lock().unwrap().len(), 1);
    // Reviewer saw full transitive upstream defs + proofs when reviewing Big.Root.
    {
        let upstreams = reviewer.observed_upstreams.lock().unwrap();
        assert_eq!(
            upstreams.get("Big.Root"),
            Some(&(vec!["Big.Defs".into()], vec!["Big.A".into()]))
        );
    }
    // Both module jobs are retired and carry zero receipts / remain 404 on `/v1/status`.
    for mod_id in [&mod_a_id, &mod_root_id] {
        assert_eq!(
            store.job(LANE, mod_id).unwrap().unwrap().state,
            InternalJobState::Exhausted
        );
        assert!(store.job_status(LANE, mod_id).unwrap().is_none());
        assert_eq!(host.status(mod_id).await.0, 404);
    }

    // Verify outer DAG `/v1/status` receipt cryptographically!
    let (status_code, view) = host.status("dag-pass-1").await;
    assert_eq!((status_code, &view["state"]), (200, &json!("completed")));
    let receipt = parse_receipt_from_status(&store, &make_signer(dir.path()), "dag-pass-1");
    assert_eq!(receipt.capability, DAG_CAPABILITY);
    assert_eq!(receipt.outcome, Outcome::Passed);
    assert_eq!(receipt.failure_class, None);
    assert!(receipt.trusted);
    assert_eq!(receipt.worker_id, "dag-center");
    assert_eq!(receipt.content_sha256, sha(manifest.as_bytes()));

    let _ = stop_tx.send(true);
}
