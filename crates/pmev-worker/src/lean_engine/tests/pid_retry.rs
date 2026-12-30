// ---------------------------------------------------------------- P0-1 pids 串行重试

type ExportRespond =
    dyn Fn(usize, &ExportRequest<'_>) -> Result<ExportOutcome, SandboxError> + Send + Sync;

struct RecordingExporter {
    calls: Arc<Mutex<Vec<Vec<OsString>>>>,
    respond: Box<ExportRespond>,
}

impl KproofExporter for RecordingExporter {
    fn export(
        &self,
        request: &ExportRequest<'_>,
        _: &dyn SandboxRunner,
        _: &JobControl,
    ) -> Result<ExportOutcome, SandboxError> {
        let mut calls = self.calls.lock().unwrap();
        let attempt = calls.len();
        calls.push(request.lean_args.to_vec());
        drop(calls);
        (self.respond)(attempt, request)
    }
}

fn has_flag(args: &[OsString], flag: &str) -> bool {
    args.iter().any(|arg| arg == flag)
}

fn flag_value<'a>(args: &'a [OsString], flag: &str) -> Option<&'a str> {
    args.windows(2)
        .find(|pair| pair[0] == flag)
        .and_then(|pair| pair[1].to_str())
}

#[test]
fn draft_retries_serially_after_pids_limit_and_preserves_stdin() {
    let bench = Bench::new();
    let attempt = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let attempt_in = Arc::clone(&attempt);
    let engine = bench.engine(
        move |_, _| {
            if attempt_in.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                let mut r = report(Termination::Exited(1), "");
                r.process_limit_hits = 3;
                r
            } else {
                proved()
            }
        },
        None,
        None,
    );
    let mut job = draft("theorem t : True := trivial");
    job.execution_spec.timeout_secs = 60;
    assert!(matches!(run(&engine, &job), EdgeResult::DraftPassed(_)));
    let runs = bench.runs();
    assert_eq!(runs.len(), 2);
    assert_eq!(flag_value(&runs[0].args, "-j"), Some("2"));
    assert!(!has_flag(&runs[0].args, "-DElab.async=false"));
    assert_eq!(flag_value(&runs[1].args, "-j"), Some("1"));
    assert!(has_flag(&runs[1].args, "-DElab.async=false"));
    assert_eq!(runs[0].stdin, runs[1].stdin);
    assert_eq!(runs[1].stdin, b"theorem t : True := trivial");
}

#[test]
fn draft_retries_serially_on_eagain_stderr_even_without_cgroup_counter() {
    let bench = Bench::new();
    let attempt = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let attempt_in = Arc::clone(&attempt);
    let engine = bench.engine(
        move |_, _| {
            if attempt_in.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                let mut r = report(Termination::Signaled(6), "");
                r.stderr.bytes =
                    b"terminate called after throwing 'std::system_error': Resource temporarily unavailable\n"
                        .to_vec();
                r
            } else {
                proved()
            }
        },
        None,
        None,
    );
    let mut job = draft("theorem t : True := trivial");
    job.execution_spec.timeout_secs = 60;
    assert!(matches!(run(&engine, &job), EdgeResult::DraftPassed(_)));
    let runs = bench.runs();
    assert_eq!(runs.len(), 2);
    assert_eq!(flag_value(&runs[1].args, "-j"), Some("1"));
    assert!(has_flag(&runs[1].args, "-DElab.async=false"));
}

#[test]
fn formal_retries_serially_after_pids_limit_and_uploads_certificate() {
    let bench = Bench::new();
    let calls: Arc<Mutex<Vec<Vec<OsString>>>> = Arc::default();
    let exporter = RecordingExporter {
        calls: Arc::clone(&calls),
        respond: Box::new(|attempt, request| {
            assert_eq!(
                fs::read_dir(request.workspace.scratch_dir())
                    .unwrap()
                    .count(),
                0
            );
            if attempt == 0 {
                let mut r = report(Termination::Exited(1), "");
                r.process_limit_hits = 2;
                Ok(ExportOutcome {
                    compile: r,
                    certificate: None,
                })
            } else {
                let cert = request.workspace.scratch_dir().join("certificate.kproof");
                let mut bytes = KPROOF_MAGIC.to_vec();
                bytes.extend_from_slice(b"valid-cert-body");
                fs::write(&cert, bytes).unwrap();
                Ok(ExportOutcome {
                    compile: proved(),
                    certificate: Some(Certificate::Written(cert)),
                })
            }
        }),
    };
    let engine = bench.engine(|_, _| unreachable!(), Some(Box::new(exporter)), None);
    let mut job = formal("theorem t : True := trivial");
    job.execution_spec.timeout_secs = 60;
    assert!(matches!(run(&engine, &job), EdgeResult::KproofUploaded(_)));
    let calls = calls.lock().unwrap();
    assert_eq!(calls.len(), 2);
    assert_eq!(flag_value(&calls[0], "-j"), Some("2"));
    assert!(!has_flag(&calls[0], "-DElab.async=false"));
    assert_eq!(flag_value(&calls[1], "-j"), Some("1"));
    assert!(has_flag(&calls[1], "-DElab.async=false"));
}

#[test]
fn pids_retry_stops_after_one_retry_and_skips_non_pids_or_short_budget() {
    // Persistent pids limit: exactly 2 attempts, then ResourceLimit.
    let bench = Bench::new();
    let engine = bench.engine(
        |_, _| {
            let mut r = report(Termination::Exited(1), "");
            r.process_limit_hits = 1;
            r
        },
        None,
        None,
    );
    let mut job = draft("theorem t : True := trivial");
    job.execution_spec.timeout_secs = 60;
    let (class, _) = fault(&run(&engine, &job));
    assert_eq!(class, FailureClass::ResourceLimit);
    assert_eq!(bench.runs().len(), 2);

    // Proof rejection without pids hits: never retried.
    let bench2 = Bench::new();
    let engine2 = bench2.engine(
        |_, _| report(Termination::Exited(1), &message("error", "type mismatch")),
        None,
        None,
    );
    assert!(matches!(run(&engine2, &job), EdgeResult::Failed(_)));
    assert_eq!(bench2.runs().len(), 1);

    // Remaining time below MIN_PID_RETRY_TIME: never retried, stays ResourceLimit.
    let bench3 = Bench::new();
    let engine3 = bench3.engine(
        |_, _| {
            let mut r = report(Termination::Exited(1), "");
            r.process_limit_hits = 1;
            r
        },
        None,
        None,
    );
    let mut short_job = draft("theorem t : True := trivial");
    short_job.execution_spec.timeout_secs = 2;
    let (class, _) = fault(&run(&engine3, &short_job));
    assert_eq!(class, FailureClass::ResourceLimit);
    assert_eq!(bench3.runs().len(), 1);
}

#[test]
fn dependency_build_retries_serially_after_pids_limit() {
    let bench = Bench::new();
    let olean_bytes = b"compiled-olean-payload";
    let expected_hash = blake3::hash(olean_bytes).to_hex().to_string();
    let dep_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let dep_calls_in = Arc::clone(&dep_calls);
    let engine = bench.engine(
        move |spec, _| {
            if spec.outputs.iter().any(|p| p == Path::new("module.olean")) {
                if dep_calls_in.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                    let mut r = report(Termination::Exited(1), "");
                    r.process_limit_hits = 1;
                    return r;
                }
                fs::write(spec.scratch.join("module.olean"), olean_bytes).unwrap();
                let mut r = report(Termination::Exited(0), "");
                r.outputs = vec![PathBuf::from("module.olean")];
                return r;
            }
            proved()
        },
        None,
        None,
    );
    let mut job = draft("import Local.Dep\ntheorem t : True := trivial");
    job.execution_spec.timeout_secs = 60;
    job.dependency_plan
        .compile_from_source_modules
        .push(SourceModule {
            module: "Local.Dep".into(),
            source_zst_b64: pack_source(b"def x := 1"),
            expected_public_olean_blake3: expected_hash,
        });
    assert!(matches!(run(&engine, &job), EdgeResult::DraftPassed(_)));
    let runs = bench.runs();
    assert_eq!(runs.len(), 3);
    assert_eq!(flag_value(&runs[0].args, "-j"), Some("2"));
    assert_eq!(flag_value(&runs[1].args, "-j"), Some("1"));
    // Dependency builds verify expected_public_olean_blake3, so serial retry must keep
    // Elab.async=true to preserve bit-exact .olean output (EXP W11).
    assert!(!has_flag(&runs[1].args, "-DElab.async=false"));
    assert_eq!(flag_value(&runs[2].args, "-j"), Some("2"));
}

#[test]
fn single_thread_target_disables_async_and_skips_redundant_serial_retry() {
    let bench = Bench::new();
    let toolchain = Toolchain::locate(TOOLCHAIN, &bench.dir.path().join("toolchain")).unwrap();
    let sandbox = FakeSandbox {
        respond: Box::new(|_, _| proved()),
        runs: Arc::clone(&bench.runs),
    };
    let config = EngineConfig {
        toolchains: BTreeMap::from([(TOOLCHAIN.to_owned(), toolchain)]),
        store: LocalStore::open(bench.dir.path().join("cas"), GIB).unwrap(),
        jobs_root: bench.jobs(),
        fetcher: local_fetcher(),
        trust: None,
        trust_root_base_url: None,
        threads: 1,
        home: None,
    };
    let engine = LeanEngine::new(config, Box::new(sandbox)).unwrap();
    let job = draft("theorem t : True := trivial");
    assert!(matches!(run(&engine, &job), EdgeResult::DraftPassed(_)));
    let runs = bench.runs();
    assert_eq!(runs.len(), 1);
    assert_eq!(flag_value(&runs[0].args, "-j"), Some("1"));
    assert!(has_flag(&runs[0].args, "-DElab.async=false"));

    // When threads == 1 already, a pids hit must NOT waste a duplicate identical retry.
    let bench2 = Bench::new();
    let tc2 = Toolchain::locate(TOOLCHAIN, &bench2.dir.path().join("toolchain")).unwrap();
    let sandbox2 = FakeSandbox {
        respond: Box::new(|_, _| {
            let mut r = report(Termination::Exited(1), "");
            r.process_limit_hits = 1;
            r
        }),
        runs: Arc::clone(&bench2.runs),
    };
    let cfg2 = EngineConfig {
        toolchains: BTreeMap::from([(TOOLCHAIN.to_owned(), tc2)]),
        store: LocalStore::open(bench2.dir.path().join("cas"), GIB).unwrap(),
        jobs_root: bench2.jobs(),
        fetcher: local_fetcher(),
        trust: None,
        trust_root_base_url: None,
        threads: 1,
        home: None,
    };
    let engine2 = LeanEngine::new(cfg2, Box::new(sandbox2)).unwrap();
    let mut pids_job = draft("theorem t : True := trivial");
    pids_job.execution_spec.timeout_secs = 60;
    let (class, _) = fault(&run(&engine2, &pids_job));
    assert_eq!(class, FailureClass::ResourceLimit);
    assert_eq!(
        bench2.runs().len(),
        1,
        "threads=1 must not repeat the exact same serial command"
    );
}
