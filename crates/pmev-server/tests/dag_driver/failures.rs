#[test]
fn proof_rejection_on_intermediate_module_stops_downstream_and_settles_failed() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("store"), StoreOptions::default()).unwrap();
    let now = pmev_server::now_ms();
    register_worker(&store, "draft-0123456789ab", "member-worker-1", now);
    register_worker(&store, "draft-fedcba987654", "member-worker-2", now);

    let (manifest, sources) = chain_manifest();
    enqueue_dag_direct(&store, "dag-rej-closure", &manifest, &sources, now);
    enqueue_dag_direct(&store, "dag-rej-edge", &manifest, &sources, now);

    // Case A: Closure reviewer rejects Big.A on `dag-rej-closure`.
    let compiler = Arc::new(RecordingCompiler::default());
    let reviewer = Arc::new(ScriptedReviewer::new(|req| {
        if req.module_name == "Big.A" {
            ClosureVerdict::Rejected {
                detail: "both kernels rejected Big.A".into(),
            }
        } else {
            panic!(
                "downstream module {} must never be reviewed",
                req.module_name
            );
        }
    }));
    let driver = DagDriver::new(
        DagDriverConfig::new(LANE, ENV),
        store.clone(),
        make_signer(dir.path()),
        dir.path().to_path_buf(),
        compiler.clone(),
        reviewer,
        Arc::new(Metrics::default()),
        Arc::new(Notify::new()),
    )
    .unwrap();

    assert_eq!(driver.pass().unwrap(), 2);

    // Submit Big.A for `dag-rej-closure` from member-worker-1 (first untrusted rejection).
    let rec_a = store.dag(LANE, "dag-rej-closure").unwrap().unwrap();
    let plan = Plan::parse(&manifest).unwrap();
    let prog_a = Progress::from_json(&plan, &rec_a.progress).unwrap();
    let order_a = prog_a.order(&plan, "Big.A").unwrap();
    let mod_a_closure = module_task_id(&rec_a.payload, &order_a);
    edge_complete_module_with_kproof(
        &store,
        dir.path(),
        "draft-0123456789ab",
        Some(&mod_a_closure),
        b"KPRF\x01bad-a-1",
        now + 100,
    );

    // Submit Big.A for `dag-rej-edge` with confirmed edge failure.
    let rec_b = store.dag(LANE, "dag-rej-edge").unwrap().unwrap();
    let prog_b = Progress::from_json(&plan, &rec_b.progress).unwrap();
    let order_b = prog_b.order(&plan, "Big.A").unwrap();
    let mod_a_edge = module_task_id(&rec_b.payload, &order_b);
    edge_fail_module(
        &store,
        "draft-0123456789ab",
        Some(&mod_a_edge),
        WorkerReport::Failed {
            detail: "elaboration failed".into(),
            confirmations: 1,
        },
        now + 100,
    );

    // Pass 2: `dag-rej-edge` settles immediately (confirmed in Store); `dag-rej-closure`
    // MUST NOT fail on member-worker-1 alone (D33 / Audit CRITICAL #1) — it requeues Big.A!
    assert_eq!(driver.pass().unwrap(), 2);
    assert_eq!(store.open_dags(LANE, 10).unwrap(), ["dag-rej-closure"]);
    assert_eq!(
        store.job(LANE, &mod_a_closure).unwrap().unwrap().state,
        InternalJobState::Queued
    );

    // Second distinct member (`member-worker-2`) also submits a rejected proof for Big.A.
    edge_complete_module_with_kproof(
        &store,
        dir.path(),
        "draft-fedcba987654",
        Some(&mod_a_closure),
        b"KPRF\x01bad-a-2",
        now + 200,
    );

    // Pass 3 settles `dag-rej-closure` as Failed/ProofRejected and never dispatches Big.Root!
    assert_eq!(driver.pass().unwrap(), 1);
    assert!(store.open_dags(LANE, 10).unwrap().is_empty());
    assert!(compiler.compiled_seals.lock().unwrap().is_empty());

    let signer = make_signer(dir.path());
    for (dag_id, mod_id) in [
        ("dag-rej-closure", mod_a_closure),
        ("dag-rej-edge", mod_a_edge),
    ] {
        let receipt = parse_receipt_from_status(&store, &signer, dag_id);
        assert_eq!(receipt.outcome, Outcome::Failed);
        assert_eq!(receipt.failure_class, Some(FailureClass::ProofRejected));
        assert!(receipt.trusted);
        assert_eq!(
            store.job(LANE, &mod_id).unwrap().unwrap().state,
            InternalJobState::Exhausted
        );
        // Verify Big.Root was NEVER dispatched.
        let rec = store.dag(LANE, dag_id).unwrap().unwrap();
        let prog = Progress::from_json(&plan, &rec.progress).unwrap();
        assert!(prog.order(&plan, "Big.Root").is_none());
    }
}

#[test]
fn closure_exceeding_256_mib_settles_resource_limit_and_never_passes() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("store"), StoreOptions::default()).unwrap();
    let now = 1_700_000_000_000u64;
    register_worker(&store, "draft-0123456789ab", "member-worker-1", now);
    register_worker(&store, "draft-fedcba987654", "member-worker-2", now);

    let (manifest, sources) = chain_manifest();
    enqueue_dag_direct(&store, "dag-huge", &manifest, &sources, now);

    let reviewer = Arc::new(ScriptedReviewer::new(|_| ClosureVerdict::ResourceLimit {
        detail: "closure exceeds 256 MiB center review limit".into(),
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
    let mod_a = edge_complete_module_with_kproof(
        &store,
        dir.path(),
        "draft-0123456789ab",
        None,
        b"KPRF\x01huge-a-1",
        now + 100,
    );
    // Single untrusted worker hitting ResourceLimit disputes & requeues (anti-DoS).
    assert_eq!(driver.pass().unwrap(), 1);
    assert_eq!(store.open_dags(LANE, 10).unwrap(), ["dag-huge"]);
    assert_eq!(
        store.job(LANE, &mod_a).unwrap().unwrap().state,
        InternalJobState::Queued
    );

    // Second distinct member confirms ResourceLimit -> settles InfraFault/ResourceLimit.
    let mod_a_2 = edge_complete_module_with_kproof(
        &store,
        dir.path(),
        "draft-fedcba987654",
        Some(&mod_a),
        b"KPRF\x01huge-a-2",
        now + 200,
    );
    assert_eq!(mod_a_2, mod_a);
    assert_eq!(driver.pass().unwrap(), 1);
    assert!(store.open_dags(LANE, 10).unwrap().is_empty());

    let receipt = parse_receipt_from_status(&store, &make_signer(dir.path()), "dag-huge");
    assert_eq!(receipt.outcome, Outcome::InfraFault);
    assert_eq!(receipt.failure_class, Some(FailureClass::ResourceLimit));
    assert!(!receipt.trusted);
    assert!(receipt
        .detail
        .as_deref()
        .is_some_and(|d| d.contains("256 MiB")));
    assert_eq!(
        store.job(LANE, &mod_a).unwrap().unwrap().state,
        InternalJobState::Exhausted
    );
}

#[test]
fn synthesis_failure_and_kernel_disagreement_settle_environment_fault() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("store"), StoreOptions::default()).unwrap();
    let now = 1_700_000_000_000u64;
    register_worker(&store, "draft-0123456789ab", "member-worker-1", now);
    register_worker(&store, "draft-fedcba987654", "member-worker-2", now);

    let (manifest, sources) = chain_manifest();
    enqueue_dag_direct(&store, "dag-synth", &manifest, &sources, now);
    enqueue_dag_direct(&store, "dag-disagree", &manifest, &sources, now);

    let reviewer = Arc::new(ScriptedReviewer::new(|req| {
        if req.parent_request_id == "dag-synth" {
            ClosureVerdict::InvalidCertificate {
                detail: "closure synthesis failed: inconsistent seal".into(),
            }
        } else {
            ClosureVerdict::Inconclusive {
                detail: "the kernels disagree on DAG closure; sieve: accepted; official: rejected"
                    .into(),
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

    assert_eq!(driver.pass().unwrap(), 2);
    let mod1 = edge_complete_module_with_kproof(
        &store,
        dir.path(),
        "draft-0123456789ab",
        None,
        b"KPRF\x01synth-1",
        now + 100,
    );
    let mod2 = edge_complete_module_with_kproof(
        &store,
        dir.path(),
        "draft-0123456789ab",
        None,
        b"KPRF\x01disagree-1",
        now + 100,
    );
    // First member: both requeue to another member per D40 / anti-forgery.
    assert_eq!(driver.pass().unwrap(), 2);
    assert_eq!(store.open_dags(LANE, 10).unwrap().len(), 2);

    // Second distinct member also hits InvalidCertificate / Inconclusive -> both settle!
    edge_complete_module_with_kproof(
        &store,
        dir.path(),
        "draft-fedcba987654",
        Some(&mod1),
        b"KPRF\x01synth-2",
        now + 200,
    );
    edge_complete_module_with_kproof(
        &store,
        dir.path(),
        "draft-fedcba987654",
        Some(&mod2),
        b"KPRF\x01disagree-2",
        now + 200,
    );
    assert_eq!(driver.pass().unwrap(), 2);
    assert!(store.open_dags(LANE, 10).unwrap().is_empty());

    let signer = make_signer(dir.path());
    for (dag_id, mod_id) in [("dag-synth", mod1), ("dag-disagree", mod2)] {
        let receipt = parse_receipt_from_status(&store, &signer, dag_id);
        assert_eq!(receipt.outcome, Outcome::InfraFault);
        assert_eq!(receipt.failure_class, Some(FailureClass::Environment));
        assert!(!receipt.trusted);
        assert_eq!(
            store.job(LANE, &mod_id).unwrap().unwrap().state,
            InternalJobState::Exhausted
        );
    }
}

#[test]
fn definition_compile_errors_map_to_exact_failure_classes() {
    struct FailingDefCompiler(CompileError);
    impl DagCompiler for FailingDefCompiler {
        fn compile_definition(
            &self,
            _: DefinitionCompileRequest,
        ) -> Result<CompiledModule, CompileError> {
            Err(self.0.clone())
        }
        fn compile_seal(&self, _: SealCompileRequest) -> Result<CompiledSeal, CompileError> {
            unreachable!()
        }
        fn compile_statement(&self, _: StatementCompileRequest) -> Result<Vec<u8>, CompileError> {
            unreachable!()
        }
    }

    let cases = [
        (
            "dag-def-rej",
            CompileError::SourceRejected("type mismatch in Big.Defs".into()),
            1usize,
            Outcome::Failed,
            FailureClass::ProofRejected,
            true,
        ),
        (
            "dag-def-oom",
            CompileError::ResourceLimit("definitions exceeded memory limit".into()),
            1usize,
            Outcome::InfraFault,
            FailureClass::ResourceLimit,
            false,
        ),
        (
            "dag-def-inc",
            CompileError::Inconclusive("sandbox unavailable".into()),
            // Audit HIGH #6: inconclusive definitions retry MAX_CENTRAL_ATTEMPTS (3) times
            // before exhausting on the 4th pass.
            4usize,
            Outcome::InfraFault,
            FailureClass::Environment,
            false,
        ),
    ];

    let (manifest, sources) = chain_manifest();
    for (req_id, err, passes_to_settle, expected_outcome, expected_class, expected_trusted) in cases
    {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("store"), StoreOptions::default()).unwrap();
        let now = 1_700_000_000_000u64;
        enqueue_dag_direct(&store, req_id, &manifest, &sources, now);

        let driver = DagDriver::new(
            DagDriverConfig::new(LANE, ENV),
            store.clone(),
            make_signer(dir.path()),
            dir.path().to_path_buf(),
            Arc::new(FailingDefCompiler(err)),
            Arc::new(ScriptedReviewer::pass_all()),
            Arc::new(Metrics::default()),
            Arc::new(Notify::new()),
        )
        .unwrap();
        for pass_idx in 1..passes_to_settle {
            assert_eq!(driver.pass().unwrap(), 1);
            assert_eq!(
                store.open_dags(LANE, 10).unwrap(),
                [req_id],
                "pass {pass_idx} should still retry inconclusive definition compile"
            );
        }
        assert_eq!(driver.pass().unwrap(), 1);
        assert!(store.open_dags(LANE, 10).unwrap().is_empty());

        let receipt = parse_receipt_from_status(&store, &make_signer(dir.path()), req_id);
        assert_eq!(receipt.outcome, expected_outcome);
        assert_eq!(receipt.failure_class, Some(expected_class));
        assert_eq!(receipt.trusted, expected_trusted);
    }
}
