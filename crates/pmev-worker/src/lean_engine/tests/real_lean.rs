// ---------------------------------------------------------------- 真机

const VERSION_CHECK: &str = "#eval IO.println (\"ProofMeshSelfcheckLean:\" ++ Lean.versionString)";

/// 在工具链之外直接编译一次，得到期望的 olean。
fn reference_olean(toolchain: &Toolchain, dir: &Path, module: &str, source: &str) -> Vec<u8> {
    let relative = format!("{}.lean", module.replace('.', "/"));
    let path = dir.join(&relative);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, source).unwrap();
    let output = dir.join("reference.olean");
    let status = std::process::Command::new(&toolchain.lean)
        .current_dir(dir)
        .arg("-R")
        .arg(dir)
        .arg("-o")
        .arg(&output)
        .arg(&path)
        .status()
        .unwrap();
    assert!(status.success());
    fs::read(output).unwrap()
}

/// 从提交的 multipart 里取出凭证并解压。
fn received_certificate(body: &[u8], report: &KproofReport) -> Vec<u8> {
    let size = report.encoded_size_bytes as usize;
    let name = format!("name=\"{PART_KPROOF}\"");
    let at = body
        .windows(name.len())
        .position(|window| window == name.as_bytes())
        .unwrap();
    let start = at
        + body[at..]
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .unwrap()
        + 4;
    let encoded = &body[start..start + size];
    match report.encoding {
        BlobEncoding::Zstd => {
            zstd::bulk::decompress(encoded, report.kproof_size_bytes as usize).unwrap()
        }
        _ => encoded.to_vec(),
    }
}

/// 真实沙箱、真实 Lean、假中心。会给工具链目录加一条沙箱读权限（仅 Windows），
/// 所以请指向专用的副本。
#[test]
#[ignore = "set PMEV_TEST_LEAN and PMEV_TEST_EXPORT to private copies of Lean 4.36.0 and kproof-export"]
fn real_lean_jobs_run_through_the_whole_worker() {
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

    let sources = base.join("reference");
    let lib_a = "def Dep.a : Nat := 41\n";
    let lib_b = "theorem Dep.b : 1 + 1 = 2 := rfl\n";
    let olean_a = reference_olean(&toolchain, &sources, "Dep.A", lib_a);
    let olean_b = reference_olean(&toolchain, &sources, "Ext.B", lib_b);
    let window = pmev_cas::packfile::BASE_WINDOW.start;
    let (moved, _) = relocate_group(&[&olean_b], window).unwrap();
    let pack = publish(make_pack(&[("Ext.B", &moved[0])], 1));

    let config = EngineConfig {
        toolchains: BTreeMap::from([(TOOLCHAIN.to_owned(), toolchain)]),
        store,
        jobs_root: base.join("jobs"),
        fetcher: local_fetcher(),
        trust: Some(TrustRootLedger::open(test_trust(), base.join("trust-roots")).unwrap()),
        trust_root_base_url: None,
        threads: 2,
        home: None,
    };
    let mut engine = LeanEngine::new(config, Box::new(sandbox)).unwrap();
    engine.enable_export(Box::new(tool)).unwrap();

    let checked = |body: &str| format!("{body}\n#print axioms t\n{VERSION_CHECK}\n");
    let mut with_dependencies = draft(&checked(
        "import Dep.A\nimport Ext.B\ntheorem t : Dep.a + 1 = 42 ∧ 1 + 1 = 2 := ⟨rfl, Dep.b⟩",
    ));
    with_dependencies.dependency_plan.precompiled_modules = vec![PrecompiledModule {
        module: "Ext.B".into(),
        pack,
    }];
    with_dependencies
        .dependency_plan
        .compile_from_source_modules = vec![SourceModule {
        module: "Dep.A".into(),
        source_zst_b64: pack_source(lib_a.as_bytes()),
        expected_public_olean_blake3: blake3::hash(&olean_a).to_hex().to_string(),
    }];
    let endless = "partial def spin (n : Nat) : IO Unit := spin (n + 1)\n#eval spin 0";
    let mut timeout = draft(endless);
    timeout.execution_spec.timeout_secs = 5;
    let mut greedy =
        draft("partial def grow (a : Array Nat) : IO Unit := grow (a ++ a)\n#eval grow #[1, 2, 3]");
    greedy.execution_spec.memory_cap_mb = 1024;

    let as_formal = |job: &ClaimAssignment| {
        let mut job = job.clone();
        job.execution_spec.capability = "lean4:l1".into();
        job.execution_spec.delivery_mode = DeliveryMode::KproofUploadUnder16Mb;
        job
    };
    let formal_cases = [
        (
            "certificate",
            as_formal(&draft(&checked("theorem t : 2 + 2 = 4 := rfl"))),
        ),
        ("certificate", as_formal(&with_dependencies)),
        (
            "rejected",
            as_formal(&draft(&checked("theorem t : 2 + 2 = 5 := rfl"))),
        ),
        (
            "rejected",
            as_formal(&draft(&checked(
                "axiom cheat : False\ntheorem t : 1 = 2 := cheat.elim",
            ))),
        ),
        (
            "environment",
            as_formal(&draft("#eval (IO.Process.exit 0 : IO Unit)")),
        ),
        ("timeout", as_formal(&timeout)),
        ("oom", as_formal(&greedy)),
    ];
    let mut cases: Vec<(&str, ClaimAssignment)> = vec![
        ("passed", draft(&checked("theorem t : 2 + 2 = 4 := rfl"))),
        ("passed", with_dependencies),
        ("rejected", draft(&checked("theorem t : 2 + 2 = 5 := rfl"))),
        (
            "rejected",
            draft(&checked("theorem t : 2 + 2 = 5 := sorry")),
        ),
        (
            "rejected",
            draft(&checked(
                "axiom cheat : False\ntheorem t : 1 = 2 := cheat.elim",
            )),
        ),
        (
            "environment",
            draft(&checked("import Not.There\ntheorem t : True := trivial")),
        ),
        // 提前以 0 退出不能骗到通过。
        ("environment", draft("#eval (IO.Process.exit 0 : IO Unit)")),
        ("timeout", timeout),
        ("oom", greedy),
    ];
    cases.extend(formal_cases);
    let mut names = Vec::new();
    let center = Center::new();
    for (number, (name, mut job)) in cases.into_iter().enumerate() {
        job.lease.lease_id = format!("lease-{:016x}", number + 1);
        job.target_payload.target_constants = vec!["t".into()];
        names.push(name);
        center.with(|inner| inner.jobs.push_back(job));
    }
    let patience = Duration::from_secs(300);
    drive(&center, &engine, &FakeHost::default(), quick(), |_| {
        wait_until("every verdict", patience, || {
            center.with(|inner| inner.submissions.len() + inner.declines.len() == names.len())
        });
        // 最后取消一个正在运行的任务，沙箱应当很快停下。
        let mut job = draft(endless);
        job.lease.lease_id = "lease-00000000000000ff".into();
        center.with(|inner| inner.jobs.push_back(job));
        wait_until("start", patience, || {
            center.with(|inner| inner.starts.len() == names.len() + 1)
        });
        thread::sleep(Duration::from_secs(2));
        let cancelled = Instant::now();
        center.with(|inner| inner.cancel = true);
        wait_until("cleanup", patience, || {
            fs::read_dir(base.join("jobs")).unwrap().count() == 0
        });
        assert!(cancelled.elapsed() < Duration::from_secs(10));
    });
    center.with(|inner| {
        assert!(inner.declines.is_empty());
        let seen: Vec<&str> = inner
            .submissions
            .iter()
            .map(|(_, meta)| {
                println!("{} ms: {:?}", meta.elapsed_ms, meta.result);
                match &meta.result {
                    EdgeResult::DraftPassed(_) => "passed",
                    EdgeResult::KproofUploaded(_) => "certificate",
                    EdgeResult::OomExceededTier(_) => "oom",
                    EdgeResult::InfraFault(fault) => match fault.failure_class {
                        FailureClass::Timeout => "timeout",
                        FailureClass::ResourceLimit => "resource_limit",
                        _ => "environment",
                    },
                    _ => "rejected",
                }
            })
            .collect();
        assert_eq!(seen, names);
        // 中心收到的字节要能解析出目标定理，引用的依赖不在其中。
        for (body, meta) in &inner.submissions {
            let EdgeResult::KproofUploaded(report) = &meta.result else {
                continue;
            };
            let bytes = received_certificate(body, report);
            assert_eq!(hex::encode(Sha256::digest(&bytes)), report.kproof_sha256);
            let dag = KproofDag::parse(&bytes).unwrap();
            let constants: Vec<String> = dag
                .constants()
                .iter()
                .map(|constant| dag.display(constant.name))
                .collect();
            assert_eq!(constants, ["t"]);
        }
    });
}
