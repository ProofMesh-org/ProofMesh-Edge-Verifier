const DAG_SEAL: &str = "import Init\naxiom Big.prev : 2 + 2 = 4\n";

fn dag_assignment(expected: Hash) -> ClaimAssignment {
    let target = format!(
        "import Big.Prev\ntheorem t : 2 + 2 = 4 := Big.prev\n#print axioms t\n{VERSION_CHECK}\n"
    );
    let mut job = formal(&target);
    job.execution_spec.capability = DAG_MODULE.into();
    job.execution_spec.max_heartbeats = 400_000;
    job.target_payload.target_module = Some("Big.Root".into());
    job.dependency_plan
        .compile_from_source_modules
        .push(SourceModule {
            module: "Big.Prev".into(),
            source_zst_b64: pack_source(DAG_SEAL.as_bytes()),
            expected_public_olean_blake3: expected.to_hex().to_string(),
        });
    job
}

fn dag_engine(bench: &Bench, axiom: &'static str, sidecar: bool) -> LeanEngine {
    let tool = bench.dir.path().join("tool");
    fs::write(&tool, b"test").unwrap();
    let exporter =
        ExportTool::locate(&tool, &hex::encode(Sha256::digest(b"test")), "4.36.0").unwrap();
    bench.engine(
        move |spec, _| {
            assert!(spec.stdin.is_empty());
            let mut done = report(Termination::Exited(0), "");
            let out = spec.outputs[0].clone();
            if out == Path::new("certificate.kproof") {
                assert_eq!(spec.args[0], "Big.Root");
                fs::write(spec.scratch.join(&out), b"KPRF\x01named").unwrap();
            } else {
                let src = Path::new(spec.args.last().unwrap());
                assert!(spec.args.iter().any(|arg| arg == "-R"));
                assert!(spec.read_only.iter().any(|root| src.starts_with(root)));
                if out == Path::new("module.olean") {
                    assert!(src.ends_with("Big/Prev.lean"));
                    assert_eq!(fs::read_to_string(src).unwrap(), DAG_SEAL);
                    fs::write(spec.scratch.join(&out), olean(1)).unwrap();
                    if sidecar {
                        fs::write(spec.scratch.join("module.olean.private"), b"unbound").unwrap();
                        done.outputs.push("module.olean.private".into());
                    }
                } else {
                    assert!(src.ends_with("Big/Root.lean"));
                    let lib = std::env::split_paths(&spec.env[std::ffi::OsStr::new("LEAN_PATH")])
                        .next()
                        .unwrap();
                    assert_eq!(fs::read(lib.join("Big/Prev.olean")).unwrap(), olean(1));
                    fs::write(spec.scratch.join(&out), olean(2)).unwrap();
                    let axioms =
                        message("information", &format!("'t' depends on axioms: [{axiom}]"));
                    done = report(
                        Termination::Exited(0),
                        &format!("{axioms}\n{}", version_line()),
                    );
                }
            }
            done.outputs.push(out);
            done
        },
        Some(Box::new(exporter)),
        None,
    )
}

#[test]
fn dag_target_uses_only_current_verified_seals_and_exports_by_name() {
    let bench = Bench::new();
    let engine = dag_engine(&bench, "Big.prev", false);
    let mut job = dag_assignment(blake3::hash(&olean(1)));
    assert!(matches!(run(&engine, &job), EdgeResult::KproofUploaded(_)));
    job.lease.lease_id = "lease-0000000000000002".into();
    assert!(matches!(run(&engine, &job), EdgeResult::KproofUploaded(_)));
    assert_eq!(bench.runs().len(), 6); // No cross-lease local sidecar reuse.
    let bench = Bench::new();
    let engine = dag_engine(&bench, "Big.unapproved", false);
    assert!(matches!(run(&engine, &job), EdgeResult::Failed(_)));
    let ordinary = export_with(|_| {
        let axioms = message("information", "'t' depends on axioms: [Big.prev]");
        ExportOutcome {
            compile: report(
                Termination::Exited(0),
                &format!("{axioms}\n{}", version_line()),
            ),
            certificate: None,
        }
    });
    assert!(matches!(*ordinary.result, EdgeResult::Failed(_)));
}

#[test]
fn dag_dependencies_fail_closed_before_the_target() {
    for (expected, sidecar) in [(olean(2), false), (olean(1), true)] {
        let bench = Bench::new();
        let engine = dag_engine(&bench, "Big.prev", sidecar);
        let result = run(&engine, &dag_assignment(blake3::hash(&expected)));
        assert_eq!(fault(&result).0, FailureClass::Environment);
        assert_eq!(bench.runs().len(), 1);
    }
}

#[test]
fn dag_requires_the_exact_external_import_before_start() {
    let bench = Bench::new();
    let exporter = FakeExporter(Box::new(|_| unreachable!()));
    let engine = bench.engine(
        |_, _| unreachable!(),
        Some(Box::new(exporter)),
        Some(test_trust()),
    );
    let mut job = dag_assignment(blake3::hash(&olean(1)));
    job.dependency_plan.compile_from_source_modules[0].source_zst_b64 =
        pack_source(b"import Shared.Base\naxiom Big.prev : 2 + 2 = 4\n");
    assert_eq!(
        engine.prepare(&job, &control()).err(),
        Some(DeclineReason::DependencyUnavailable)
    );
    for name in ["Shared.Other", "Shared.Base"] {
        job.dependency_plan.base_packs = vec![publish(make_pack(&[(name, &olean(2))], 1))];
        let expected = (name != "Shared.Base").then_some(DeclineReason::DependencyUnavailable);
        assert_eq!(engine.prepare(&job, &control()).err(), expected);
    }
    job.dependency_plan.base_packs = vec![publish(make_pack(
        &[("Shared.Base", &olean(2)), ("Big.Root", &olean(3))],
        1,
    ))];
    assert_eq!(
        engine.prepare(&job, &control()).err(),
        Some(DeclineReason::UnsupportedEnvironment)
    );
    assert!(bench.runs().is_empty());
}

#[test]
fn dag_rejects_noncanonical_imports_and_seals_before_start() {
    let bench = Bench::new();
    let engine = dag_engine(&bench, "Big.prev", false);
    let mut job = dag_assignment(blake3::hash(&olean(1)));
    for source in [
        "import Init\nimport Init\naxiom Big.prev : True\n",
        "import Std\nimport Init\naxiom Big.prev : True\n",
        "import Init\n\nimport Shared.A\naxiom Big.prev : True\n",
        "import Init\naxiom propext : True\n",
        "import Init\naxiom Big..prev : True\n",
        "import Init\naxiom Big.prev True\n",
    ] {
        job.dependency_plan.compile_from_source_modules[0].source_zst_b64 =
            pack_source(source.as_bytes());
        assert_eq!(
            engine.prepare(&job, &control()).err(),
            Some(DeclineReason::UnsupportedEnvironment)
        );
    }
    assert!(bench.runs().is_empty());
}

#[test]
fn dag_rejects_unbound_or_changed_inputs() {
    let bench = Bench::new();
    let engine = dag_engine(&bench, "Big.prev", false);
    let job = dag_assignment(blake3::hash(&olean(1)));
    for name in [
        None,
        Some("../../bad"),
        Some("Big.prev"),
        Some("Init.User"),
        Some("Big.Con"),
    ] {
        let mut bad = job.clone();
        bad.target_payload.target_module = name.map(str::to_owned);
        assert!(engine.prepare(&bad, &control()).is_err());
    }
    let mut bad = job.clone();
    bad.dependency_plan.compile_from_source_modules.clear();
    assert!(engine.prepare(&bad, &control()).is_err());
    let mut bad = job.clone();
    bad.dependency_plan.compile_from_source_modules[0].source_zst_b64 =
        pack_source(b"import Big.Root\naxiom Big.prev : True\n");
    assert!(engine.prepare(&bad, &control()).is_err());
    for switch_lease in [true, false] {
        let mut bad = job.clone();
        let prepared = engine.prepare(&job, &control()).unwrap();
        if switch_lease {
            bad.lease.lease_id = "lease-0000000000000002".into();
        } else {
            bad.dependency_plan.compile_from_source_modules[0].expected_public_olean_blake3 =
                blake3::hash(&olean(2)).to_hex().to_string();
        }
        assert_eq!(
            fault(&engine.execute(prepared, &bad, &control()).result).0,
            FailureClass::Environment
        );
    }
    assert!(bench.runs().is_empty());
}

#[test]
#[ignore = "set PMEV_TEST_LEAN and PMEV_TEST_EXPORT for a sandboxed Lean 4.36.0 DAG module"]
fn real_dag_seal_recompiled_and_named_certificate_uploaded() {
    let path = |name: &str| PathBuf::from(std::env::var_os(name).expect(name));
    let toolchain = Toolchain::locate(TOOLCHAIN, &path("PMEV_TEST_LEAN")).unwrap();
    let program = path("PMEV_TEST_EXPORT");
    let digest = hex::encode(Sha256::digest(fs::read(&program).unwrap()));
    let tool = ExportTool::locate(&program, &digest, "4.36.0").unwrap();
    let dir = tempfile::tempdir().unwrap();
    let base = simplified(fs::canonicalize(dir.path()).unwrap());
    let store = LocalStore::open(base.join("cas"), GIB).unwrap();
    crate::host::allow_cas(&base.join("cas")).unwrap();
    crate::host::allow_toolchain(&toolchain.root).unwrap();
    crate::host::allow_toolchain(tool.dir()).unwrap();
    let sandbox = crate::host::Sandbox::new().unwrap();
    toolchain.probe(&sandbox, &base.join("probe")).unwrap();
    let sealed = reference_olean(&toolchain, &base.join("reference"), "Big.Prev", DAG_SEAL);
    let mut engine = LeanEngine::new(
        EngineConfig {
            toolchains: BTreeMap::from([(TOOLCHAIN.to_owned(), toolchain)]),
            store,
            jobs_root: base.join("jobs"),
            fetcher: local_fetcher(),
            trust: None,
            trust_root_base_url: None,
            threads: 2,
            home: None,
        },
        Box::new(sandbox),
    )
    .unwrap();
    engine.enable_export(Box::new(tool)).unwrap();
    let center = Center::new();
    center.with(|inner| inner.jobs.push_back(dag_assignment(blake3::hash(&sealed))));
    drive(&center, &engine, &FakeHost::default(), quick(), |_| {
        wait_until("DAG submission", Duration::from_secs(120), || {
            center.with(|inner| !inner.submissions.is_empty() || !inner.declines.is_empty())
        });
    });
    center.with(|inner| {
        assert!(inner.declines.is_empty());
        let [(body, meta)] = inner.submissions.as_slice() else {
            panic!("expected one submission")
        };
        let EdgeResult::KproofUploaded(report) = &meta.result else {
            panic!("{:?}", meta.result)
        };
        let bytes = received_certificate(body, report);
        assert_eq!(hex::encode(Sha256::digest(&bytes)), report.kproof_sha256);
        let dag = KproofDag::parse(&bytes).unwrap();
        assert_eq!(dag.display(dag.module()), "Big.Root");
        assert!(dag
            .constants()
            .iter()
            .any(|constant| dag.display(constant.name) == "t"));
    });
}
