const STATEMENTS: &[u8] = include_bytes!("../../statement_lock/samples/center.kproof.bin");
const SUBMISSION: &[u8] = include_bytes!("../../statement_lock/samples/good.kproof.bin");
/// Declares `goal` with a weaker type than the statement asks for.
const WEAKER: &[u8] = include_bytes!("../../statement_lock/samples/other_type.kproof.bin");

/// Answers with the center's file, but only for what the guard has frozen.
struct Compiler(Result<&'static [u8], &'static str>);

impl StatementCompiler for Compiler {
    fn compile(
        &self,
        environment_id: &str,
        module: &str,
        frozen: &FrozenStatement,
    ) -> Result<KProof, String> {
        assert_eq!((environment_id, module), (ENVIRONMENT, "_stdin"));
        assert!(!frozen.source.contains("submitted"));
        Ok(KProof::from_bytes(self.0?.to_vec()).unwrap())
    }
}

/// Only the names have to fit the samples, because no Lean runs here.
fn node_payload() -> LeanPayload {
    let mut payload = payload("goal", "1 = 1");
    payload.source = "section
namespace ProofMesh.Node_a
theorem goal : 1 = 1 := by decide -- submitted
end ProofMesh.Node_a
end
"
    .into();
    payload.request.content_sha256 = hex::encode(Sha256::digest(payload.source.as_bytes()));
    payload
}

// Check reuse directly without giving the production caller a cache probe.
fn cached(reviewer: &FinalReviewer, job: &ReviewJob) -> bool {
    let proof = KProof::open(&job.kproof_path, &job.kproof_sha256).unwrap();
    let guarded = guard(&GuardInput::from_payload(&job.payload)).unwrap();
    let frozen = guarded.frozen_statement().unwrap();
    let prepare = || {
        reviewer
            .gate
            .lock(&job.payload, frozen, &proof, &reviewer.verified_locks)
            .unwrap()
            .input
    };
    Arc::ptr_eq(&prepare(), &prepare())
}

#[test]
fn a_verified_lock_is_reused_only_for_the_same_inputs_and_every_kernel_runs_again() {
    let center = Center::new();
    let first = center.job("edge-1", SUBMISSION, node_payload());
    let mut next = first.clone();
    next.worker_id = "edge-2".into();
    next.payload.request.request_id = "next-request".into();
    next.payload.request.delivery_id = "next-delivery".into();
    let paths = Arc::new(Mutex::new(Vec::new()));
    let seen = paths.clone();
    let replay: Replays = Box::new(move |proof, roots| {
        let mut paths = seen.lock().unwrap();
        paths.push(proof.path().to_owned());
        if paths.len() == 1 || paths.len() == 4 {
            return Err(ReplayFailure::NotChecked(KernelFailure::new(
                KernelFailureKind::Timeout,
                "unavailable",
            )));
        }
        Ok(ReplayAccepted::for_test(proof.sha256(), roots))
    });
    let sieve_paths = Arc::new(Mutex::new(Vec::new()));
    let seen = sieve_paths.clone();
    let check: Checks = Box::new(move |proof, roots| {
        seen.lock().unwrap().push(proof.path().to_owned());
        Ok(KernelAccepted::for_test(proof.sha256(), roots))
    });
    let gate = CompiledStatements(Arc::new(Compiler(Ok(STATEMENTS))));
    let reviewer = center.scripted(gate, check, replay);
    assert!(reviewer.review(&first).is_inconclusive());
    assert!(!cached(&reviewer, &first));
    assert!(reviewer.review(&first).passed());
    assert!(cached(&reviewer, &next));
    let review = reviewer.review(&next);
    assert!(review.passed());
    assert_eq!(review.request(), &next.payload.request);
    assert_eq!(review.worker_id(), "edge-2");
    assert_eq!(review.kproof_sha256(), next.kproof_sha256);
    assert!(reviewer.review(&next).is_inconclusive());
    let paths = paths.lock().unwrap();
    assert_eq!(*paths, *sieve_paths.lock().unwrap());
    assert_eq!(paths.iter().collect::<BTreeSet<_>>().len(), 4);
    assert!(is_staging_empty(&center));

    let mut changed = next.clone();
    changed.payload.request.work_version += 1;
    assert!(!cached(&reviewer, &changed));
    changed = next.clone();
    changed.payload.allowed_imports = Some(BTreeSet::new());
    assert!(!cached(&reviewer, &changed));
    changed = next.clone();
    changed.payload.submitter_member_id = Some("another".into());
    assert!(!cached(&reviewer, &changed));
    changed = next.clone();
    changed.payload.source.push('\n');
    changed.payload.request.content_sha256 =
        hex::encode(Sha256::digest(changed.payload.source.as_bytes()));
    assert!(!cached(&reviewer, &changed));
    let other = center.scripted_official_only(
        CompiledStatements(Arc::new(Compiler(Ok(STATEMENTS)))),
        official_accepts(),
    );
    assert!(!cached(&other, &next));
}

#[test]
fn a_cached_lock_never_masks_missing_changed_or_untrusted_inputs() {
    struct ChangingCompiler(Arc<AtomicBool>);
    impl StatementCompiler for ChangingCompiler {
        fn compile(&self, _: &str, _: &str, _: &FrozenStatement) -> Result<KProof, String> {
            let bytes = if self.0.load(Ordering::Relaxed) {
                CONTROL
            } else {
                STATEMENTS
            };
            Ok(KProof::from_bytes(bytes.to_vec()).unwrap())
        }
    }
    let center = Center::new();
    let changed = Arc::new(AtomicBool::new(false));
    let gate = CompiledStatements(Arc::new(ChangingCompiler(changed.clone())));
    let reviewer = center.scripted_official_only(gate, official_accepts());
    let job = center.job("edge", SUBMISSION, node_payload());
    assert!(reviewer.review(&job).passed());
    assert!(cached(&reviewer, &job));
    // A different trusted compilation under the very same environment name.
    changed.store(true, Ordering::Relaxed);
    assert_eq!(
        reviewer.review(&job).refusal().unwrap().basis,
        Basis::Infrastructure
    );
    changed.store(false, Ordering::Relaxed);
    let other = center.job("edge", STATEMENTS, node_payload());
    assert_eq!(
        reviewer.review(&other).refusal().unwrap().basis,
        Basis::Statement
    );
    // Even when the original digest and path still match a cached entry.
    fs::write(&job.kproof_path, WEAKER).unwrap();
    assert_eq!(
        reviewer.review(&job).refusal().unwrap().basis,
        Basis::Infrastructure
    );
    fs::remove_file(&job.kproof_path).unwrap();
    assert_eq!(
        reviewer.review(&job).refusal().unwrap().basis,
        Basis::Infrastructure
    );
    #[cfg(unix)]
    {
        let copy = job.kproof_path.with_extension("other");
        fs::write(&copy, SUBMISSION).unwrap();
        std::os::unix::fs::symlink(copy, &job.kproof_path).unwrap();
        assert_eq!(
            reviewer.review(&job).refusal().unwrap().basis,
            Basis::Infrastructure
        );
    }
}

#[test]
fn the_kernels_check_the_locked_bytes_with_a_witness_per_target() {
    let center = Center::new();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    let check: Checks = Box::new(move |proof, roots| {
        let bytes = fs::read(proof.path()).unwrap();
        log.lock().unwrap().push((bytes, roots.to_vec()));
        Ok(KernelAccepted::for_test(proof.sha256(), roots))
    });
    let gate = CompiledStatements(Arc::new(Compiler(Ok(STATEMENTS))));
    let reviewer = center.scripted(gate, check, official_accepts());

    let review = reviewer.review(&center.job("edge-1", SUBMISSION, node_payload()));
    assert!(review.passed(), "{:?}", review.refusal());
    assert_eq!(review.foreign_inductives().len(), 4);
    let calls = std::mem::take(&mut *seen.lock().unwrap());
    let [(bytes, roots)] = calls.as_slice() else {
        panic!("{calls:?}");
    };
    assert_ne!(bytes, SUBMISSION);
    assert_eq!(
        roots.as_slice(),
        ["ProofMesh.Node_a.goal", "proofMeshWitness.w0"]
    );

    // The center's own file proves nothing, so the lock refuses it before any kernel.
    let review = reviewer.review(&center.job("edge-1", STATEMENTS, node_payload()));
    assert_eq!(review.refusal().unwrap().basis, Basis::Statement);
    assert!(review.certificate_is_invalid());
    assert!(seen.lock().unwrap().is_empty());
}

#[test]
fn a_center_that_cannot_compile_the_statements_signs_nothing() {
    let center = Center::new();
    // The second is a proof, but not of these statements.
    for answer in [Err("no sandbox"), Ok(CONTROL)] {
        let gate = CompiledStatements(Arc::new(Compiler(answer)));
        let review = center
            .scripted(gate, sieve_accepts(), official_accepts())
            .review(&center.job("edge-1", SUBMISSION, node_payload()));
        let refusal = review.refusal().unwrap();
        assert_eq!(refusal.class, FailureClass::Environment);
        assert_eq!(refusal.basis, Basis::Infrastructure, "{refusal:?}");
        assert!(!review.certificate_is_invalid());
    }
}

#[test]
fn preflight_rejects_wrong_theorem_before_invoking_statement_compiler() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingCompiler {
        calls: Arc<AtomicUsize>,
    }

    impl StatementCompiler for CountingCompiler {
        fn compile(&self, _: &str, _: &str, _: &FrozenStatement) -> Result<KProof, String> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(KProof::from_bytes(STATEMENTS.to_vec()).unwrap())
        }
    }

    let center = Center::new();
    let calls = Arc::new(AtomicUsize::new(0));
    let gate = CompiledStatements(Arc::new(CountingCompiler {
        calls: calls.clone(),
    }));
    let reviewer = center.scripted(gate, sieve_accepts(), official_accepts());

    // 1. Center statement file (no goal theorem) and unrelated valid `.kproof` (CONTROL)
    //    must BOTH be rejected by preflight BEFORE CenterCompiler is ever called!
    for forged in [STATEMENTS, CONTROL] {
        let review = reviewer.review(&center.job("attacker", forged, node_payload()));
        let refusal = review.refusal().expect("forged proof must be refused");
        assert_eq!(refusal.basis, Basis::Statement);
        assert!(review.certificate_is_invalid());
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "preflight must reject wrong-theorem replays with 0 CenterCompiler invocations"
        );
    }

    // 2. A legitimate proof passes preflight and invokes StatementCompiler exactly once.
    let review = reviewer.review(&center.job("honest", SUBMISSION, node_payload()));
    assert!(review.passed(), "{:?}", review.refusal());
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}
