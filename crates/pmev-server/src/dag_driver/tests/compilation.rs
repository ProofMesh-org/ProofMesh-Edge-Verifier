#[test]
fn sandbox_dag_compiler_compiles_definitions_seals_and_classifies_errors() {
    let (_inst_dir, install) = toy_install();
    let work = tempfile::tempdir().unwrap();
    let fake_olean = b"compiled-olean-bytes".to_vec();
    let expected_blake3 = blake3::hash(&fake_olean).to_hex().to_string();

    // 1. Definition compile + export success, then Seal compile + export success.
    let olean_1 = fake_olean.clone();
    let olean_2 = fake_olean.clone();
    let runner = ScriptedRunner::new(vec![
        Box::new(move |spec, limits| {
            assert_dag_lean_limits(spec, limits, 4096, 12_288);
            // Audit MEDIUM #12: named definitions compile from `-R <src>` `<src>/Big/Defs.lean`.
            assert!(spec.args.iter().any(|a| a == "-R"));
            assert!(spec.args.iter().all(|a| a != "--stdin"));
            assert!(spec.stdin.is_empty());
            assert!(spec
                .args
                .last()
                .and_then(|a| a.to_str())
                .is_some_and(|p| p.ends_with("Big/Defs.lean") || p.ends_with("Big\\Defs.lean")));
            fs::write(spec.scratch.join(OLEAN_OUT), &olean_1).unwrap();
            Ok(report_ok(vec![OLEAN_OUT.into()]))
        }),
        Box::new(|spec, limits| {
            // Named definitions export under `Big.Defs`, never `_stdin`.
            assert_eq!(limits.memory_bytes, 4096 * MIB);
            assert_eq!(spec.args[0], "Big.Defs");
            fs::write(spec.scratch.join(KPROOF_OUT), SAMPLE_DEFS).unwrap();
            Ok(report_ok(vec![KPROOF_OUT.into()]))
        }),
        Box::new(move |spec, limits| {
            assert_dag_lean_limits(spec, limits, 4096, 12_288);
            // Verify upstream `.olean` was staged read-only and added to `LEAN_PATH`.
            let lean_path = spec.env.get(std::ffi::OsStr::new("LEAN_PATH")).unwrap();
            let first_dir = std::env::split_paths(lean_path).next().unwrap();
            assert!(first_dir.join("Big/Defs.olean").is_file());
            assert!(spec.args.iter().any(|a| a == "-R"));
            assert!(spec.args.iter().all(|a| a != "--stdin"));
            fs::write(spec.scratch.join(OLEAN_OUT), &olean_2).unwrap();
            Ok(report_ok(vec![OLEAN_OUT.into()]))
        }),
        Box::new(|spec, limits| {
            assert_eq!(limits.memory_bytes, 4096 * MIB);
            assert_eq!(spec.args[0], "Big.A");
            fs::write(spec.scratch.join(KPROOF_OUT), SAMPLE_SEAL_A).unwrap();
            Ok(report_ok(vec![KPROOF_OUT.into()]))
        }),
    ]);
    let compiler = SandboxDagCompiler::with_runner(
        BTreeMap::from([("env-dag".into(), install.clone())]),
        work.path(),
        CompilerLimits::default(),
        Arc::new(AtomicBool::new(false)),
        Box::new(runner),
    )
    .unwrap();

    let defs = compiler
        .compile_definition(DefinitionCompileRequest {
            environment_id: "env-dag".into(),
            module_name: "Big.Defs".into(),
            assembled_source: "import Init\ndef Big.two : Nat := 2\n".into(),
            upstream_olean_dirs: vec![],
        })
        .unwrap();
    assert_eq!(defs.public_olean_blake3, expected_blake3);
    assert_eq!(defs.raw_kproof_bytes, SAMPLE_DEFS);
    assert!(defs.olean_files.contains_key("Big/Defs.olean"));

    // Stage definitions `.olean` to pass as upstream read-only dir into `compile_seal`.
    let upstream_dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(upstream_dir.path().join("Big")).unwrap();
    fs::write(
        upstream_dir.path().join("Big/Defs.olean"),
        &defs.olean_files["Big/Defs.olean"],
    )
    .unwrap();

    let a_digest = digest_of_constant(SAMPLE_A, "Big.A.main");
    let seal = compiler
        .compile_seal(SealCompileRequest {
            environment_id: "env-dag".into(),
            module_name: "Big.A".into(),
            imports: BTreeSet::from(["Init".into()]),
            deps: vec!["Big.Defs".into()],
            signatures: vec!["theorem Big.A.main (t : Big.Tree) : 0 < Big.size t".into()],
            expected_theorem_type_digests: BTreeMap::from([(
                "Big.A.main".into(),
                a_digest.clone(),
            )]),
            upstream_olean_dirs: vec![upstream_dir.path().to_path_buf()],
        })
        .unwrap();
    assert_eq!(seal.public_olean_blake3, expected_blake3);
    assert_eq!(seal.seal_kproof_bytes, SAMPLE_SEAL_A);
    assert_eq!(seal.theorem_type_digests.get("Big.A.main"), Some(&a_digest));
    assert!(seal.to_source_module("Big.A").is_ok());

    // 2. Strict 3-way error classification: SourceRejected, ResourceLimit, Inconclusive.
    let err_runner = ScriptedRunner::new(vec![
        Box::new(|_, _| {
            Ok(ExecReport {
                termination: Termination::Exited(1),
                stdout: Captured {
                    bytes: br#"{"severity":"error","data":"type mismatch"}"#.to_vec(),
                    truncated: false,
                },
                stderr: Captured::default(),
                wall_time: Duration::from_millis(5),
                peak_memory_bytes: 1024,
                memory_limit_bytes: 64 * MIB,
                process_limit_hits: 0,
                scratch_exhausted: false,
                outputs: vec![],
            })
        }),
        Box::new(|_, _| {
            Ok(ExecReport {
                termination: Termination::Killed(KillReason::MemoryLimit),
                stdout: Captured::default(),
                stderr: Captured::default(),
                wall_time: Duration::from_millis(5),
                peak_memory_bytes: 1024,
                memory_limit_bytes: 64 * MIB,
                process_limit_hits: 0,
                scratch_exhausted: false,
                outputs: vec![],
            })
        }),
        Box::new(|_, _| {
            Ok(ExecReport {
                termination: Termination::Exited(1),
                stdout: Captured {
                    bytes: br#"{"severity":"error","data":"unknown module prefix 'Big'"}"#.to_vec(),
                    truncated: false,
                },
                stderr: Captured::default(),
                wall_time: Duration::from_millis(5),
                peak_memory_bytes: 1024,
                memory_limit_bytes: 64 * MIB,
                process_limit_hits: 0,
                scratch_exhausted: false,
                outputs: vec![],
            })
        }),
    ]);
    let err_work = tempfile::tempdir().unwrap();
    let err_compiler = SandboxDagCompiler::with_runner(
        BTreeMap::from([("env-dag".into(), install)]),
        err_work.path(),
        CompilerLimits::default(),
        Arc::new(AtomicBool::new(false)),
        Box::new(err_runner),
    )
    .unwrap();
    let req = DefinitionCompileRequest {
        environment_id: "env-dag".into(),
        module_name: "Big.Defs".into(),
        assembled_source: "import Init\ndef Big.bad : Nat := \"no\"\n".into(),
        upstream_olean_dirs: vec![],
    };
    assert!(matches!(
        err_compiler.compile_definition(req.clone()),
        Err(CompileError::SourceRejected(_))
    ));
    assert!(matches!(
        err_compiler.compile_definition(req.clone()),
        Err(CompileError::ResourceLimit(_))
    ));
    assert!(matches!(
        err_compiler.compile_definition(req),
        Err(CompileError::Inconclusive(_))
    ));
}

#[test]
fn sandbox_dag_compiler_binds_the_frozen_statement_to_the_named_proof_module() {
    const SOURCE: &str = "import Init\naxiom statement : True\n";
    let (_inst_dir, install) = toy_install();
    let work = tempfile::tempdir().unwrap();
    let runner = ScriptedRunner::new(vec![
        Box::new(|spec, limits| {
            assert_dag_lean_limits(spec, limits, 3072, 11_264);
            assert!(spec.args.iter().any(|arg| arg == "-R"));
            assert!(spec.args.iter().all(|arg| arg != "--stdin"));
            assert!(spec.stdin.is_empty());
            let file = Path::new(spec.args.last().unwrap());
            assert!(file.ends_with("Big/Root.lean"));
            assert_eq!(fs::read(file).unwrap(), SOURCE.as_bytes());
            fs::write(spec.scratch.join(OLEAN_OUT), b"statement-olean").unwrap();
            Ok(report_ok(vec![OLEAN_OUT.into()]))
        }),
        Box::new(|spec, limits| {
            assert_eq!(limits.memory_bytes, 3072 * MIB);
            assert_eq!(spec.args[0], "Big.Root");
            fs::write(spec.scratch.join(KPROOF_OUT), SAMPLE_STATEMENT).unwrap();
            Ok(report_ok(vec![KPROOF_OUT.into()]))
        }),
    ]);
    let compiler = SandboxDagCompiler::with_runner(
        BTreeMap::from([("env-dag".into(), install)]),
        work.path(),
        CompilerLimits {
            memory_bytes: 3072 * MIB,
            ..CompilerLimits::default()
        },
        Arc::new(AtomicBool::new(false)),
        Box::new(runner),
    )
    .unwrap();
    let statement = compiler
        .compile_statement(StatementCompileRequest {
            environment_id: "env-dag".into(),
            module_name: "Big.Root".into(),
            frozen_source: SOURCE.into(),
            upstream_olean_dirs: vec![],
        })
        .unwrap();
    assert_eq!(statement, SAMPLE_STATEMENT);
}
