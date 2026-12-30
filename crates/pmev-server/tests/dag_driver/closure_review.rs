#[test]
fn closure_review_rechecks_each_upstream_against_the_dispatched_order() {
    let worker = "draft-0123456789ab";
    let now = 1_700_000_000_000u64;
    let (manifest, sources) = chain_manifest();
    for (name, file, field, change_label) in [
        ("Big.Defs", "raw.kproof", "raw_kproof_sha256", true),
        ("Big.Defs", "raw.kproof", "raw_kproof_sha256", false),
        ("Big.A", "seal.kproof", "seal_kproof_sha256", true),
        ("Big.A", "seal.kproof", "seal_kproof_sha256", false),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("store"), StoreOptions::default()).unwrap();
        register_worker(&store, worker, "member-worker", now);
        enqueue_dag_direct(&store, "dag-version", &manifest, &sources, now);
        let reviewer = Arc::new(ScriptedReviewer::pass_all());
        let driver = DagDriver::new(
            DagDriverConfig::new(LANE, ENV),
            store.clone(),
            make_signer(dir.path()),
            dir.path().to_path_buf(),
            Arc::new(RecordingCompiler::default()),
            reviewer.clone(),
            Arc::new(Metrics::default()),
            Arc::new(Notify::new()),
        )
        .unwrap()
        .with_clock(Arc::new(move || now));
        assert_eq!(driver.pass().unwrap(), 1);
        edge_complete_module_with_kproof(&store, dir.path(), worker, None, b"KPRF\x01a", now);
        assert_eq!(driver.pass().unwrap(), 1);
        edge_complete_module_with_kproof(&store, dir.path(), worker, None, b"KPRF\x01root", now);

        // After root dispatch, replace a transitive definition or direct seal
        // with a different revision and a locally consistent file digest.
        let module = driver
            .dag_dir("dag-version")
            .join("modules")
            .join(sha(name.as_bytes()));
        let path = module.join("meta.json");
        let mut meta: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        let other = b"KPRF\x01different-revision";
        fs::write(module.join(file), other).unwrap();
        meta[field] = json!(sha(other));
        if change_label {
            meta["artifact_sha256"] = json!(sha(other));
        }
        fs::write(path, serde_json::to_vec(&meta).unwrap()).unwrap();

        assert_eq!(driver.pass().unwrap(), 1);
        assert_eq!(reviewer.calls.lock().unwrap().as_slice(), ["Big.A"]);
        let receipt = parse_receipt_from_status(&store, &make_signer(dir.path()), "dag-version");
        assert_eq!(receipt.outcome, Outcome::InfraFault);
        assert_eq!(receipt.failure_class, Some(FailureClass::Environment));
    }
}

#[test]
fn untrusted_forged_kproof_cannot_fail_dag_and_d41_center_handoff_works() {
    // Part A: Malicious untrusted worker submits a forged `.kproof` on Solo.Root;
    // DagDriver bars the attacker via `reject_evidence`, requeues Solo.Root, and
    // an honest second member completes the DAG cleanly!
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("store"), StoreOptions::default()).unwrap();
    let now = 1_700_000_000_000u64;
    register_worker(&store, "draft-111111111111", "member-attacker", now);
    register_worker(&store, "draft-222222222222", "member-honest", now);

    let (manifest, sources) = single_proof_manifest();
    enqueue_dag_direct(&store, "dag-forged-survives", &manifest, &sources, now);

    let reviewer = Arc::new(ScriptedReviewer::new(|req| {
        if req.worker_id == "draft-111111111111" {
            ClosureVerdict::Rejected {
                detail: "forged .kproof rejected by both kernels".into(),
            }
        } else {
            let name = "Solo.Root.main".to_owned();
            ClosureVerdict::Passed {
                closure_sha256: sha(b"honest-closure"),
                theorem_type_digests: BTreeMap::from([(name, sha(b"type:Solo.Root.main"))]),
                raw_module_kproof_sha256: req.submitted_kproof_sha256.clone(),
            }
        }
    }));
    let driver = DagDriver::new(
        DagDriverConfig::new(LANE, ENV),
        store.clone(),
        make_signer(dir.path()),
        dir.path().to_path_buf(),
        Arc::new(RecordingCompiler::default()),
        reviewer,
        Arc::new(Metrics::default()),
        Arc::new(Notify::new()),
    )
    .unwrap()
    .with_clock(Arc::new(move || now + 500));

    assert_eq!(driver.pass().unwrap(), 1);
    let mod_id = edge_complete_module_with_kproof(
        &store,
        dir.path(),
        "draft-111111111111",
        None,
        b"KPRF\x01forged-by-attacker",
        now + 100,
    );
    // Attacker's bad proof MUST NOT fail the DAG!
    assert_eq!(driver.pass().unwrap(), 1);
    assert_eq!(store.open_dags(LANE, 10).unwrap(), ["dag-forged-survives"]);
    assert_eq!(
        store.job(LANE, &mod_id).unwrap().unwrap().state,
        InternalJobState::Queued
    );
    assert_eq!(store.invalid_certificates("member-attacker", 0).unwrap(), 1);

    // Honest second member claims Solo.Root and proves it -> DAG passes!
    edge_complete_module_with_kproof(
        &store,
        dir.path(),
        "draft-222222222222",
        Some(&mod_id),
        b"KPRF\x01honest-proof",
        now + 200,
    );
    assert_eq!(driver.pass().unwrap(), 1);
    assert!(store.open_dags(LANE, 10).unwrap().is_empty());
    let receipt =
        parse_receipt_from_status(&store, &make_signer(dir.path()), "dag-forged-survives");
    assert_eq!(receipt.outcome, Outcome::Passed);
    assert!(receipt.trusted);

    // Part B (D41): Two colluding untrusted members both send rejected `.kproof`s while a
    // center worker can run the environment -> routed to `center_only` instead of failing;
    // then center worker decides!
    let dir2 = tempfile::tempdir().unwrap();
    let store2 = Store::open(&dir2.path().join("store"), StoreOptions::default()).unwrap();
    register_worker(&store2, "draft-aaaaaaaaaaaa", "member-colluder-1", now);
    register_worker(&store2, "draft-bbbbbbbbbbbb", "member-colluder-2", now);
    register_worker(&store2, "draft-cccccccccccc", "member-center", now);
    enqueue_dag_direct(&store2, "dag-d41-center", &manifest, &sources, now);

    let mut cfg = DagDriverConfig::new(LANE, ENV);
    cfg.central_members.insert("member-center".into());
    let reviewer2 = Arc::new(ScriptedReviewer::new(|_| ClosureVerdict::Rejected {
        detail: "both kernels rejected".into(),
    }));
    let driver2 = DagDriver::new(
        cfg,
        store2.clone(),
        make_signer(dir2.path()),
        dir2.path().to_path_buf(),
        Arc::new(RecordingCompiler::default()),
        reviewer2,
        Arc::new(Metrics::default()),
        Arc::new(Notify::new()),
    )
    .unwrap()
    .with_clock(Arc::new(move || now + 500))
    .with_center_can_run(Arc::new(|env, _| env == ENV));

    assert_eq!(driver2.pass().unwrap(), 1);
    let mod2 = edge_complete_module_with_kproof(
        &store2,
        dir2.path(),
        "draft-aaaaaaaaaaaa",
        None,
        b"KPRF\x01c1",
        now + 100,
    );
    assert_eq!(driver2.pass().unwrap(), 1);
    assert_eq!(store2.open_dags(LANE, 10).unwrap(), ["dag-d41-center"]);

    edge_complete_module_with_kproof(
        &store2,
        dir2.path(),
        "draft-bbbbbbbbbbbb",
        Some(&mod2),
        b"KPRF\x01c2",
        now + 200,
    );
    // Still open because center can run -> routed to `center_only`!
    assert_eq!(driver2.pass().unwrap(), 1);
    assert_eq!(store2.open_dags(LANE, 10).unwrap(), ["dag-d41-center"]);
    assert_eq!(
        store2.job(LANE, &mod2).unwrap().unwrap().state,
        InternalJobState::Queued
    );

    // Center worker claims with `trusted: true`, submits, and its rejection settles immediately!
    let claimed = store2
        .claim(
            ClaimFilter {
                lane_id: LANE.into(),
                worker_id: "draft-cccccccccccc".into(),
                capabilities: vec![MODULE_CAPABILITY.into()],
                ip_prefix_16: "198.51".into(),
                environment_ids: vec![ENV.into()],
                start_ttl_ms: 60_000,
                trusted: true,
                memory_cap_mb: 8_192,
                request_id: Some(mod2.clone()),
            },
            now + 300,
        )
        .unwrap()
        .expect("center worker must be able to claim center_only module");
    store2
        .start(
            &claimed.lease.lease_ref(),
            "draft-cccccccccccc",
            120_000,
            now + 300,
        )
        .unwrap();
    let kproof_bytes = b"KPRF\x01center-bad";
    let kproof_sha = sha(kproof_bytes);
    let cert_dir = dir2.path().join("edge").join("attachments");
    fs::create_dir_all(&cert_dir).unwrap();
    fs::write(cert_dir.join(&kproof_sha), kproof_bytes).unwrap();
    store2
        .submit(
            Submission {
                lease: claimed.lease.lease_ref(),
                worker_id: "draft-cccccccccccc".into(),
                digest: sha(b"submit-center"),
                report: WorkerReport::KproofUploaded {
                    sha256: kproof_sha,
                    size_bytes: kproof_bytes.len() as u64,
                },
            },
            now + 300,
        )
        .unwrap();
    assert_eq!(driver2.pass().unwrap(), 1);
    assert!(store2.open_dags(LANE, 10).unwrap().is_empty());
    let receipt2 = parse_receipt_from_status(&store2, &make_signer(dir2.path()), "dag-d41-center");
    assert_eq!(receipt2.outcome, Outcome::Failed);
    assert_eq!(receipt2.failure_class, Some(FailureClass::ProofRejected));
}
