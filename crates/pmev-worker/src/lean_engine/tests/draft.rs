// ---------------------------------------------------------------- 草稿

#[test]
fn a_draft_is_compiled_from_stdin_with_a_minimal_environment() {
    std::env::set_var("PMEV_ENGINE_TEST_SECRET", "pmt_do_not_leak");
    let bench = Bench::new();
    let engine = bench.engine(
        |_, limits| {
            assert_eq!(limits.memory_bytes, GIB);
            assert_eq!(limits.max_file_bytes, 16 * MIB);
            assert!(limits.wall_time <= Duration::from_secs(60));
            report(Termination::Exited(0), &version_line())
        },
        None,
        None,
    );
    let result = run(&engine, &draft("theorem t : True := trivial"));
    assert!(matches!(result, EdgeResult::DraftPassed(_)), "{result:?}");
    let runs = bench.runs();
    let [spec] = &runs[..] else {
        panic!("{} runs", runs.len())
    };
    assert_eq!(spec.stdin, b"theorem t : True := trivial");
    let args: Vec<_> = spec.args.iter().map(|arg| arg.to_str().unwrap()).collect();
    assert!(args.starts_with(&["-M", "1024", "-j", "2", "-DmaxHeartbeats=200000"]));
    assert_eq!(args.last(), Some(&"--stdin"));
    assert_eq!(spec.read_only.len(), 2);
    let shown = format!("{:?}", spec.env);
    assert!(spec.env.contains_key(std::ffi::OsStr::new("LEAN_PATH")));
    assert!(
        !shown.contains("SECRET") && !shown.contains("pmt_"),
        "{shown}"
    );
    // 工作区随任务一起消失。
    assert_eq!(fs::read_dir(bench.jobs()).unwrap().count(), 0);
}

#[test]
fn bad_assignments_are_declined_before_anything_runs() {
    let bench = Bench::new();
    let engine = bench.engine(|_, _| unreachable!(), None, None);
    let good = || draft("#eval 1");
    let refuse = |job: &ClaimAssignment| engine.prepare(job, &control()).err().unwrap();
    let mut other = good();
    other.execution_spec.toolchain = "leanprover/lean4:v4.35.0".into();
    assert_eq!(refuse(&other), DeclineReason::UnsupportedEnvironment);
    let mut quorum = formal("");
    quorum.execution_spec.delivery_mode = DeliveryMode::QuorumReceipt;
    assert_eq!(refuse(&quorum), DeclineReason::UnsupportedEnvironment);
    // 不是 base64、不是 zstd、不是 UTF-8，以及解压后超限的小文件。
    let bomb = pack_source(&vec![b' '; MAX_EDGE_SOURCE_BYTES + 1]);
    assert!(bomb.len() < 10_000);
    for source in ["***".to_owned(), "AAAA".into(), pack_source(&[0xff]), bomb] {
        let mut job = good();
        job.target_payload.assembled_lean_source_zst_b64 = source;
        assert_eq!(refuse(&job), DeclineReason::UnsupportedEnvironment);
    }
    assert_eq!(fs::read_dir(bench.jobs()).unwrap().count(), 0);
}

#[test]
fn compile_header_follows_the_same_result_on_retry() {
    use pmev_contract::metrics::CompileSample;
    let bench = Bench::new();
    let engine = bench.engine(
        |_, _| {
            let mut sample = report(Termination::Exited(0), &version_line());
            sample.wall_time = Duration::ZERO;
            sample
        },
        None,
        None,
    );
    let center = Center::new();
    center.with(|inner| {
        inner.jobs.push_back(draft("theorem t : True := trivial"));
        inner.lost_replies.insert(PATH_SUBMIT_RESULT, 1);
    });
    drive(&center, &engine, &FakeHost::default(), quick(), |_| {
        center.wait("compile header retry", |s| s.submissions.len() >= 2);
    });
    center.with(|inner| {
        let headers = &inner.compile_headers;
        assert_eq!(headers.len(), 2);
        assert_eq!(headers[0], headers[1]);
        let sample =
            CompileSample::from_header(headers[0].as_bytes(), inner.submissions[0].1.elapsed_ms)
                .unwrap();
        assert_eq!(sample.compile_ms, Some(0));
        assert_eq!(sample.peak_bytes, Some(100 * MIB));
        assert_eq!(sample.limit_bytes, Some(GIB));
    });
}

#[test]
fn interrupted_draft_reports_measured_target_time_and_memory() {
    use pmev_contract::metrics::{CompileSample, MemorySignal};
    let bench = Bench::new();
    let engine = bench.engine(
        |_, _| {
            let mut sample = report(Termination::Killed(KillReason::WallTimeout), "");
            sample.peak_memory_bytes = 980 * MIB;
            sample
        },
        None,
        None,
    );
    let job = draft("theorem t : True := trivial");
    let control = control();
    let prepared = engine.prepare(&job, &control).unwrap();
    let result = engine.execute(prepared, &job, &control);
    assert_eq!(fault(&result.result).0, FailureClass::Timeout);
    let header = serde_json::to_vec(control.compile.get().unwrap()).unwrap();
    let metrics = CompileSample::from_header(&header, 2500).unwrap();
    assert_eq!(metrics.compile_ms, Some(1000));
    assert_eq!(metrics.limit_bytes, Some(GIB));
    assert_eq!(metrics.peak_bytes, Some(980 * MIB));
    assert_eq!(metrics.memory_signal, Some(MemorySignal::OomNearLimit));
}

#[test]
fn sandbox_limits_are_reported_by_cause() {
    for (reason, class) in [
        (KillReason::WallTimeout, FailureClass::Timeout),
        (KillReason::FileSizeLimit, FailureClass::ResourceLimit),
    ] {
        let bench = Bench::new();
        let engine = bench.engine(
            move |_, _| report(Termination::Killed(reason), ""),
            None,
            None,
        );
        assert_eq!(fault(&run(&engine, &draft(""))).0, class);
    }
    let bench = Bench::new();
    let engine = bench.engine(
        |_, _| report(Termination::Killed(KillReason::MemoryLimit), ""),
        None,
        None,
    );
    let result = run(&engine, &draft(""));
    assert!(
        matches!(result, EdgeResult::OomExceededTier(_)),
        "{result:?}"
    );
}

#[test]
fn signaled_job_drops_its_workspace_before_the_next_lease() {
    let bench = Bench::new();
    let engine = bench.engine(
        |spec, _| {
            if spec.stdin == b"crash" {
                fs::write(spec.scratch.join("unfinished.olean"), "partial").unwrap();
                return report(Termination::Signaled(11), "");
            }
            proved()
        },
        None,
        None,
    );
    let (class, _) = fault(&run(&engine, &draft("crash")));
    assert_eq!(class, FailureClass::Environment);
    assert_eq!(fs::read_dir(bench.jobs()).unwrap().count(), 0);
    let next = run(&engine, &draft("theorem t : True := trivial"));
    assert!(matches!(next, EdgeResult::DraftPassed(_)));
}

#[test]
fn leftovers_of_a_crash_are_removed_at_startup() {
    let bench = Bench::new();
    let stale = bench.jobs().join("pmev-job-lease-1");
    fs::create_dir_all(stale.join("scratch")).unwrap();
    fs::write(stale.join("scratch/junk"), "x").unwrap();
    let foreign = bench.jobs().join("notes");
    fs::create_dir(&foreign).unwrap();
    let _engine = bench.engine(|_, _| unreachable!(), None, None);
    assert!(!stale.exists());
    assert!(foreign.exists());
}

// ---------------------------------------------------------------- 源码依赖

#[test]
fn source_dependencies_are_built_once_and_then_reused() {
    let bench = Bench::new();
    let engine = bench.engine(compile_dependency, None, None);
    let job = with_source_dependency(blake3::hash(&olean(1)));
    for _ in 0..2 {
        let result = run(&engine, &job);
        assert!(matches!(result, EdgeResult::DraftPassed(_)), "{result:?}");
    }
    // 依赖一次，目标两次。
    assert_eq!(bench.runs().len(), 3);
}

#[test]
fn a_dependency_that_differs_from_the_plan_is_never_used() {
    let bench = Bench::new();
    let engine = bench.engine(compile_dependency, None, None);
    let result = run(&engine, &with_source_dependency(blake3::hash(&olean(2))));
    let (class, detail) = fault(&result);
    assert_eq!(class, FailureClass::Environment);
    assert!(detail.contains("differs"), "{detail}");
    assert_eq!(bench.runs().len(), 1);
    // 编译失败同样不算提交者的错。
    let bench = Bench::new();
    let broken = |_: &ExecSpec, _: &Limits| {
        report(
            Termination::Exited(1),
            &message("error", "unknown identifier"),
        )
    };
    let engine = bench.engine(broken, None, None);
    let result = run(&engine, &with_source_dependency(blake3::hash(&olean(1))));
    assert_eq!(fault(&result).0, FailureClass::Environment);
}
