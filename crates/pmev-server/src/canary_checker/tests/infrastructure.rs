#[test]
fn infra_kills_oom_sandbox_errors_and_empty_diagnostics_are_inconclusive() {
    let toy = ToyInstall::new();
    let install = toy.verify_with(b"init-v1");
    let runner = FakeRunner::default();
    let error_json = b"{\"severity\":\"error\",\"data\":\"type mismatch\"}\n";

    let cases: Vec<Result<ExecReport, SandboxError>> = vec![
        // Timeout kill
        Ok(exec_report(
            Termination::Killed(KillReason::WallTimeout),
            error_json,
            b"",
        )),
        // Hard memory kill
        Ok(exec_report(
            Termination::Killed(KillReason::MemoryLimit),
            error_json,
            b"",
        )),
        // Cancelled
        Ok(exec_report(
            Termination::Killed(KillReason::Cancelled),
            error_json,
            b"",
        )),
        // Signal kill
        Ok(exec_report(Termination::Signaled(9), error_json, b"")),
        // Sandbox failure
        Err(SandboxError::InsufficientMemory {
            allowed_bytes: 100,
            required_bytes: 200,
        }),
        // Lean C++ OOM exception on stderr even with non-zero exit + JSON error
        Ok(exec_report(
            Termination::Exited(1),
            error_json,
            b"uncaught exception of type lean::memory_exception",
        )),
        // Non-zero exit with empty stdout
        Ok(exec_report(Termination::Exited(1), b"", b"segfault")),
        // Non-zero exit with unparseable stdout
        Ok(exec_report(
            Termination::Exited(1),
            b"not json at all\n",
            b"",
        )),
        // Non-zero exit with only warning/info diagnostics
        Ok(exec_report(
            Termination::Exited(1),
            b"{\"severity\":\"warning\",\"data\":\"unused\"}\n",
            b"",
        )),
        // Truncated stdout
        Ok(ExecReport {
            stdout: Captured {
                bytes: error_json.to_vec(),
                truncated: true,
            },
            ..exec_report(Termination::Exited(1), b"", b"")
        }),
        // Exit 0 contradicting error diagnostic
        Ok(exec_report(Termination::Exited(0), error_json, b"")),
        // Resource limit hit (scratch exhausted)
        Ok(ExecReport {
            scratch_exhausted: true,
            ..exec_report(Termination::Exited(1), error_json, b"")
        }),
        // Non-1 exit code (e.g. crash / Windows NTSTATUS)
        Ok(exec_report(Termination::Exited(2), error_json, b"")),
        // libstdc++ lean::memory_exception on stderr
        Ok(exec_report(
            Termination::Exited(1),
            error_json,
            b"terminate called after throwing an instance of 'lean::memory_exception'",
        )),
        // Import / header environment error at (line 1, col 0)
        Ok(exec_report(
            Termination::Exited(1),
            b"{\"severity\":\"error\",\"data\":\"unknown module prefix 'Mathlib'\",\"pos\":{\"line\":1,\"column\":0},\"endPos\":null}\n",
            b"",
        )),
        // Resource exhaustion reported as JSON error diagnostic
        Ok(exec_report(
            Termination::Exited(1),
            b"{\"severity\":\"error\",\"data\":\"excessive memory consumption detected at 'whnf'\",\"pos\":{\"line\":2,\"column\":2}}\n",
            b"",
        )),
        // Exit 0 without ProofMeshSelfcheckLean marker
        Ok(exec_report(Termination::Exited(0), b"", b"")),
        // Exit 0 with sorry warning on a non-draft task
        Ok(exec_report(
            Termination::Exited(0),
            b"{\"severity\":\"warning\",\"kind\":\"hasSorry\",\"data\":\"declaration uses 'sorry'\"}\nProofMeshSelfcheckLean:4.36.0\n",
            b"",
        )),
    ];
    let count = cases.len();
    for case in cases {
        runner.push(move |_, _| case);
    }

    let stop = Arc::new(AtomicBool::new(false));
    let mut checker = CenterCanaryChecker::with_runner(
        install,
        &toy.dir.path().join("work"),
        CanaryCheckerLimits::default(),
        stop.clone(),
        Box::new(runner.clone()),
    )
    .unwrap();

    let valid = task(GOOD_SOURCE, &[GOOD_SIG]);
    for idx in 0..count {
        assert_eq!(
            checker.check(&valid),
            CheckVerdict::Inconclusive,
            "case {idx} must be inconclusive"
        );
    }
    assert_eq!(runner.calls(), count);

    // Stop flag already set -> Inconclusive without running sandbox.
    stop.store(true, Ordering::Relaxed);
    assert_eq!(checker.check(&valid), CheckVerdict::Inconclusive);
    assert_eq!(runner.calls(), count);
}

#[test]
fn fingerprint_changes_when_lean_install_identity_changes() {
    let toy = ToyInstall::new();
    let first = toy.verify_with(b"init-v1");
    let second = toy.verify_with(b"init-v2");

    let make = |install: Arc<LeanInstall>| {
        CenterCanaryChecker::with_runner(
            install,
            &toy.dir.path().join("work"),
            CanaryCheckerLimits::default(),
            Arc::default(),
            Box::new(FakeRunner::default()),
        )
        .unwrap()
    };

    let c1 = make(first.clone());
    let c2 = make(second.clone());
    assert_eq!(c1.environment_fingerprint(), first.identity_hex());
    assert_eq!(c2.environment_fingerprint(), second.identity_hex());
    assert_ne!(c1.environment_fingerprint(), c2.environment_fingerprint());
}

#[test]
fn canary_checker_defers_non_blocking_when_compile_gate_is_busy() {
    let toy = ToyInstall::new();
    let install = toy.verify_with(b"init-v1");
    let runner = FakeRunner::default();
    runner.push(|_, _| {
        Ok(exec_report(
            Termination::Exited(0),
            b"ProofMeshSelfcheckLean:4.36.0\n",
            b"",
        ))
    });

    let gate = CompileGate::new(1);
    let mut checker = CenterCanaryChecker::with_runner(
        install,
        &toy.dir.path().join("work"),
        CanaryCheckerLimits::default(),
        Arc::default(),
        Box::new(runner.clone()),
    )
    .unwrap()
    .with_compile_gate(gate.clone());

    let held = gate
        .acquire(Duration::from_secs(1), &AtomicBool::new(false))
        .unwrap();
    // While CenterCompiler holds the gate, canary check yields immediately without spawning.
    assert_eq!(
        checker.check(&task(GOOD_SOURCE, &[GOOD_SIG])),
        CheckVerdict::Inconclusive
    );
    assert_eq!(runner.calls(), 0);

    drop(held);
    assert_eq!(
        checker.check(&task(GOOD_SOURCE, &[GOOD_SIG])),
        CheckVerdict::Accepted
    );
    assert_eq!(runner.calls(), 1);
}
