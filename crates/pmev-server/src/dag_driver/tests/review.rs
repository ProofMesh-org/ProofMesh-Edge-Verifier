#[test]
fn seal_source_generation_and_digest_verification_work_on_real_kproofs() {
    let source = generate_seal_source(
        &BTreeSet::from(["Init".into()]),
        &["Big.Defs".into()],
        &["theorem Big.A.main (t : Big.Tree) : 0 < Big.size t".into()],
    )
    .unwrap();
    assert_eq!(
        source,
        "import Big.Defs\nimport Init\naxiom Big.A.main (t : Big.Tree) : 0 < Big.size t\n"
    );

    let a_digest = digest_of_constant(SAMPLE_A, "Big.A.main");
    let verified = verify_seal_kproof(
        SAMPLE_SEAL_A,
        &BTreeMap::from([("Big.A.main".into(), a_digest.clone())]),
    )
    .unwrap();
    assert_eq!(verified.get("Big.A.main"), Some(&a_digest));

    // Mismatched type digest (`a_other_type` vs `center_a`) MUST be refused!
    let wrong_digest = digest_of_constant(SAMPLE_A_OTHER, "Big.A.main");
    let err = verify_seal_kproof(
        SAMPLE_SEAL_A,
        &BTreeMap::from([("Big.A.main".into(), wrong_digest)]),
    )
    .unwrap_err();
    assert!(matches!(err, CompileError::Inconclusive(_)), "{err}");
}

#[test]
fn arbiter_closure_reviewer_enforces_size_limit_lock_and_dual_rejection() {
    let dir = tempfile::tempdir().unwrap();
    let staging = Staging::open(&dir.path().join("staging")).unwrap();
    let metrics = Arc::new(Metrics::default());
    let compiler = Arc::new(StubCompiler {
        statement_kproof: SAMPLE_STATEMENT.to_vec(),
    });

    // 0. Real 4-module synthesis + statement lock + both kernels accept -> Passed!
    let passing = ArbiterDagClosureReviewer::with_kernels(
        ArbiterDagClosureReviewerConfig::new("env-dag", dir.path().join("samples")),
        compiler.clone(),
        Box::new(FakeClosureKernels {
            sieve: Some(FakeKernelOutcome::Accept(vec![
                "propext",
                "Classical.choice",
            ])),
            official: FakeKernelOutcome::Accept(vec![]),
        }),
        staging.clone(),
        metrics.clone(),
    );
    let verdict = passing.review_closure(root_closure_request(dir.path(), SAMPLE_A, SAMPLE_ROOT));
    match verdict {
        ClosureVerdict::Passed {
            closure_sha256,
            theorem_type_digests,
            raw_module_kproof_sha256,
        } => {
            assert!(is_valid_sha256_hex(&closure_sha256));
            assert_eq!(raw_module_kproof_sha256, sha256_hex(SAMPLE_ROOT));
            assert_eq!(
                theorem_type_digests.get("Big.Main.goal"),
                Some(&digest_of_constant(SAMPLE_ROOT, "Big.Main.goal"))
            );
        }
        other => panic!("expected Passed, got {other:?}"),
    }

    // 0a. Official-only mode (D46, sieve = None): valid 4-module closure passes, refusal -> Rejected,
    //     and sorry still fails statement lock as InvalidCertificate!
    let official_only_pass = ArbiterDagClosureReviewer::with_kernels(
        ArbiterDagClosureReviewerConfig::new("env-dag", dir.path().join("samples")),
        compiler.clone(),
        Box::new(FakeClosureKernels {
            sieve: None,
            official: FakeKernelOutcome::Accept(vec![]),
        }),
        staging.clone(),
        metrics.clone(),
    );
    assert!(matches!(
        official_only_pass.review_closure(root_closure_request(dir.path(), SAMPLE_A, SAMPLE_ROOT)),
        ClosureVerdict::Passed { .. }
    ));
    assert!(matches!(
        official_only_pass.review_closure(root_closure_request(
            dir.path(),
            SAMPLE_A_SORRY,
            SAMPLE_ROOT
        )),
        ClosureVerdict::InvalidCertificate { .. }
    ));
    let official_only_refuse = ArbiterDagClosureReviewer::with_kernels(
        ArbiterDagClosureReviewerConfig::new("env-dag", dir.path().join("samples")),
        compiler.clone(),
        Box::new(FakeClosureKernels {
            sieve: None,
            official: FakeKernelOutcome::Refuse(KernelFailureKind::ProofRejected, "invalid"),
        }),
        staging.clone(),
        metrics.clone(),
    );
    assert!(matches!(
        official_only_refuse.review_closure(root_closure_request(
            dir.path(),
            SAMPLE_A,
            SAMPLE_ROOT
        )),
        ClosureVerdict::Rejected { .. }
    ));

    // 0b. Disallowed axiom in sieve verdict MUST NOT pass!
    let bad_axiom = ArbiterDagClosureReviewer::with_kernels(
        ArbiterDagClosureReviewerConfig::new("env-dag", dir.path().join("samples")),
        compiler.clone(),
        Box::new(FakeClosureKernels {
            sieve: Some(FakeKernelOutcome::Accept(vec!["Big.A.main"])),
            official: FakeKernelOutcome::Accept(vec![]),
        }),
        staging.clone(),
        metrics.clone(),
    );
    let verdict = bad_axiom.review_closure(root_closure_request(dir.path(), SAMPLE_A, SAMPLE_ROOT));
    assert!(
        matches!(verdict, ClosureVerdict::Inconclusive { .. }),
        "{verdict:?}"
    );

    // 0c. Kernel disagreement (sieve accepts, official refuses) -> Inconclusive + alert + sample!
    let samples_dir = dir.path().join("samples-disagree");
    let disagree = ArbiterDagClosureReviewer::with_kernels(
        ArbiterDagClosureReviewerConfig::new("env-dag", samples_dir.clone()),
        compiler.clone(),
        Box::new(FakeClosureKernels {
            sieve: Some(FakeKernelOutcome::Accept(vec!["propext"])),
            official: FakeKernelOutcome::Refuse(
                KernelFailureKind::ProofRejected,
                "nested index gap",
            ),
        }),
        staging.clone(),
        metrics.clone(),
    );
    let before = metrics.kernel_disagreements.get();
    let verdict = disagree.review_closure(root_closure_request(dir.path(), SAMPLE_A, SAMPLE_ROOT));
    assert!(
        matches!(verdict, ClosureVerdict::Inconclusive { .. }),
        "{verdict:?}"
    );
    assert_eq!(metrics.kernel_disagreements.get(), before + 1);
    let saved_kproofs = fs::read_dir(&samples_dir)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| Path::new(&e.file_name()).extension() == Some("kproof".as_ref()))
        .count();
    assert_eq!(saved_kproofs, 1);

    // 1. Real 4-module synthesis + statement lock reaches both kernels; matching
    //    ProofRejected from both kernels produces `ClosureVerdict::Rejected`.
    let reviewer = ArbiterDagClosureReviewer::with_kernels(
        ArbiterDagClosureReviewerConfig::new("env-dag", dir.path().join("samples")),
        compiler.clone(),
        Box::new(FakeClosureKernels {
            sieve: Some(FakeKernelOutcome::Refuse(
                KernelFailureKind::ProofRejected,
                "bad proof",
            )),
            official: FakeKernelOutcome::Refuse(KernelFailureKind::ProofRejected, "invalid"),
        }),
        staging.clone(),
        metrics.clone(),
    );
    let verdict = reviewer.review_closure(root_closure_request(dir.path(), SAMPLE_A, SAMPLE_ROOT));
    assert!(
        matches!(verdict, ClosureVerdict::Rejected { .. }),
        "{verdict:?}"
    );

    // 2. Mismatched rejection kinds (D22) MUST be Inconclusive, never Rejected!
    let mismatched = ArbiterDagClosureReviewer::with_kernels(
        ArbiterDagClosureReviewerConfig::new("env-dag", dir.path().join("samples")),
        compiler.clone(),
        Box::new(FakeClosureKernels {
            sieve: Some(FakeKernelOutcome::Refuse(
                KernelFailureKind::ProofRejected,
                "bad proof",
            )),
            official: FakeKernelOutcome::Refuse(KernelFailureKind::NotAllowed, "axiom"),
        }),
        staging.clone(),
        metrics.clone(),
    );
    let verdict =
        mismatched.review_closure(root_closure_request(dir.path(), SAMPLE_A, SAMPLE_ROOT));
    assert!(
        matches!(verdict, ClosureVerdict::Inconclusive { .. }),
        "{verdict:?}"
    );

    // 3. Closure exceeding max_closure_bytes ceiling MUST return ResourceLimit!
    let mut small_cfg = ArbiterDagClosureReviewerConfig::new("env-dag", dir.path().join("samples"));
    small_cfg.max_closure_bytes = 512;
    let tiny = ArbiterDagClosureReviewer::with_kernels(
        small_cfg,
        compiler.clone(),
        Box::new(FakeClosureKernels {
            sieve: Some(FakeKernelOutcome::Refuse(
                KernelFailureKind::ProofRejected,
                "unused",
            )),
            official: FakeKernelOutcome::Refuse(KernelFailureKind::ProofRejected, "unused"),
        }),
        staging.clone(),
        metrics.clone(),
    );
    let verdict = tiny.review_closure(root_closure_request(dir.path(), SAMPLE_A, SAMPLE_ROOT));
    assert_eq!(
        verdict,
        ClosureVerdict::ResourceLimit {
            detail: CLOSURE_LIMIT_DETAIL.into()
        }
    );

    // 4. Upstream type mismatch (`a_other_type`) is refused as Inconclusive (never Passed).
    let verdict = reviewer.review_closure(root_closure_request(
        dir.path(),
        SAMPLE_A_OTHER,
        SAMPLE_ROOT,
    ));
    assert!(
        matches!(verdict, ClosureVerdict::Inconclusive { .. }),
        "{verdict:?}"
    );

    // 5. Upstream sorry (`a_sorry`) is caught by the statement lock -> InvalidCertificate.
    let verdict = reviewer.review_closure(root_closure_request(
        dir.path(),
        SAMPLE_A_SORRY,
        SAMPLE_ROOT,
    ));
    assert!(
        matches!(verdict, ClosureVerdict::InvalidCertificate { .. }),
        "{verdict:?}"
    );

    // 6. Official kernel OOM (`NotChecked(Memory)`) -> ResourceLimit; timeout -> Inconclusive.
    let oom_official = ArbiterDagClosureReviewer::with_kernels(
        ArbiterDagClosureReviewerConfig::new("env-dag", dir.path().join("samples")),
        compiler.clone(),
        Box::new(FakeClosureKernels {
            sieve: Some(FakeKernelOutcome::Accept(vec![])),
            official: FakeKernelOutcome::NotChecked(KernelFailureKind::Memory, "oom"),
        }),
        staging.clone(),
        metrics.clone(),
    );
    assert!(matches!(
        oom_official.review_closure(root_closure_request(dir.path(), SAMPLE_A, SAMPLE_ROOT)),
        ClosureVerdict::ResourceLimit { .. }
    ));
    let timeout_official = ArbiterDagClosureReviewer::with_kernels(
        ArbiterDagClosureReviewerConfig::new("env-dag", dir.path().join("samples")),
        compiler,
        Box::new(FakeClosureKernels {
            sieve: Some(FakeKernelOutcome::Accept(vec![])),
            official: FakeKernelOutcome::NotChecked(KernelFailureKind::Timeout, "timeout"),
        }),
        staging,
        metrics,
    );
    assert!(matches!(
        timeout_official.review_closure(root_closure_request(dir.path(), SAMPLE_A, SAMPLE_ROOT)),
        ClosureVerdict::Inconclusive { .. }
    ));
}
