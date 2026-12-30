#[test]
fn accepted_run_invokes_lean_with_stdin_json_and_no_olean_output() {
    let toy = ToyInstall::new();
    let install = toy.verify_with(b"init-v1");
    let runner = FakeRunner::default();
    runner.push(|spec, limits| {
        let args: Vec<_> = spec.args.iter().map(|arg| arg.to_str().unwrap()).collect();
        let mut expected = LEAN_OPTIONS.to_vec();
        let rss = if cfg!(target_os = "linux") {
            "12288"
        } else {
            "4096"
        };
        expected.extend(["-M", rss, "-j", "1", "--stdin", "--json"]);
        assert_eq!(args, expected);
        assert_eq!(limits.memory_bytes, 4096 * MIB);
        assert_eq!(limits.swap_bytes, 0);
        assert!(spec.outputs.is_empty());
        assert!(spec.env.contains_key(&OsString::from("LEAN_PATH")));
        let stdin = String::from_utf8_lossy(&spec.stdin);
        assert!(stdin.contains("proofMeshExecutorExpectedType_0"));
        let stdout = concat!(
            "{\"severity\":\"information\",\"data\":\"'Demo.ok' does not depend on any axioms\"}\n",
            "ProofMeshSelfcheckLean:4.36.0\n"
        );
        Ok(exec_report(Termination::Exited(0), stdout.as_bytes(), b""))
    });

    let mut checker = CenterCanaryChecker::with_runner(
        install,
        &toy.dir.path().join("work"),
        CanaryCheckerLimits::default(),
        Arc::default(),
        Box::new(runner.clone()),
    )
    .unwrap();

    assert_eq!(
        checker.check(&task(GOOD_SOURCE, &[GOOD_SIG])),
        CheckVerdict::Accepted
    );
    assert_eq!(runner.calls(), 1);
}

#[test]
fn deterministic_json_error_diagnostics_map_to_rejected_and_forge_canary() {
    let toy = ToyInstall::new();
    let install = toy.verify_with(b"init-v1");
    let runner = FakeRunner::default();
    // Direct rejection check + baseline accepted + mutated candidate rejected during forge.
    let rejection_stdout = concat!(
        "{\"severity\":\"warning\",\"data\":\"unused variable\"}\n",
        "{\"severity\":\"error\",\"data\":\"tactic 'decide' proved that the proposition\\n  1 + 2 = 2\\nis false\",\"pos\":{\"line\":2,\"column\":10}}\n"
    );
    runner.push(move |_, _| {
        Ok(exec_report(
            Termination::Exited(1),
            rejection_stdout.as_bytes(),
            b"",
        ))
    });
    runner.push(|_, _| {
        Ok(exec_report(
            Termination::Exited(0),
            b"ProofMeshSelfcheckLean:4.36.0\n",
            b"",
        ))
    });
    runner.push(move |_, _| {
        Ok(exec_report(
            Termination::Exited(1),
            rejection_stdout.as_bytes(),
            b"",
        ))
    });

    let mut checker = CenterCanaryChecker::with_runner(
        install.clone(),
        &toy.dir.path().join("work"),
        CanaryCheckerLimits::default(),
        Arc::default(),
        Box::new(runner),
    )
    .unwrap();

    let direct = checker.check(&task(GOOD_SOURCE, &[GOOD_SIG]));
    assert_eq!(
        direct,
        CheckVerdict::Rejected {
            errors: vec![
                "tactic 'decide' proved that the proposition\n  1 + 2 = 2\nis false".into()
            ]
        }
    );

    struct FixedRng(u64);
    impl RandomSource for FixedRng {
        fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1);
            self.0
        }
    }

    let origin = TaskSnapshot {
        task: task(GOOD_SOURCE, &[GOOD_SIG]),
        submitter_member_id: Some("member-orig".into()),
    };
    let confirmed = forge(&origin, &mut checker, &mut FixedRng(42), 1_000, 4).unwrap();
    assert_eq!(
        confirmed.record().environment_fingerprint,
        install.identity_hex()
    );
}

#[test]
fn guard_rejection_and_required_modules_map_to_inconclusive_without_running_sandbox() {
    let toy = ToyInstall::new();
    let install = toy.verify_with(b"init-v1");
    let runner = FakeRunner::default();
    let mut checker = CenterCanaryChecker::with_runner(
        install,
        &toy.dir.path().join("work"),
        CanaryCheckerLimits::default(),
        Arc::default(),
        Box::new(runner.clone()),
    )
    .unwrap();

    let bad = task("theorem Demo.ok : 1 + 1 = 2 := by sorry\n", &[GOOD_SIG]);
    assert_eq!(checker.check(&bad), CheckVerdict::Inconclusive);

    let mut with_req = task(GOOD_SOURCE, &[GOOD_SIG]);
    with_req.required_modules.insert("Conjectures.A".into());
    assert_eq!(checker.check(&with_req), CheckVerdict::Inconclusive);
    assert_eq!(runner.calls(), 0);
}
