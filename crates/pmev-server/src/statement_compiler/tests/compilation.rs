use super::*;

#[test]
fn both_programs_get_exactly_what_they_need() {
    let bench = bench(|_| {});
    let proof = bench.compile("env-a", "source text").unwrap();
    assert_eq!(proof.bytes(), EXPORT);
    assert_eq!(bench.leftovers(), 0);

    let runs = bench.fake.runs.lock().unwrap();
    let [(lean, lean_limits), (export, export_limits)] = &runs[..] else {
        panic!("{} runs", runs.len());
    };
    let args: Vec<_> = lean.args.iter().map(|arg| arg.to_str().unwrap()).collect();
    let mut expected = LEAN_OPTIONS.to_vec();
    let rss = if cfg!(target_os = "linux") {
        "12288"
    } else {
        "4096"
    };
    expected.extend(["-M", rss, "-j", "1", "--stdin", "--json", "-o", OLEAN]);
    assert_eq!(args, expected);
    assert_eq!(lean.stdin, b"source text");
    let install = &bench.compiler.installs["env-a"];
    assert_eq!(lean.read_only, install.compile_reads);
    assert_eq!(lean.env[&OsString::from("LEAN_PATH")], install.lean_path);
    assert_eq!(lean_limits.memory_bytes, 4096 * MIB);
    assert_eq!(lean_limits.swap_bytes, 0);
    assert_eq!(lean_limits.wall_time, Duration::from_secs(120));

    assert_eq!(export.args[0], SUBMISSION_MODULE);
    assert_eq!(export.args[2], KPROOF);
    assert_eq!(export.env[&OsString::from("LEAN_ABORT_ON_PANIC")], "1");
    assert_eq!(export_limits.memory_bytes, 4096 * MIB);
    assert_eq!(export_limits.swap_bytes, 0);
    assert_eq!(export_limits.wall_time, Duration::from_secs(60));
    // The exporter sees neither the scratch of the compiler nor the library.
    assert_ne!(export.scratch, lean.scratch);
    assert_eq!(export.read_only.len(), 2);
    assert!(Path::new(&export.args[1]).starts_with(&export.read_only[1]));
    assert!(!lean.scratch.starts_with(&export.read_only[1]));
}

#[test]
fn results_are_reused_only_for_the_same_input() {
    let bench = bench(|_| {});
    bench.compile("env-a", "one").unwrap();
    bench.compile("env-a", "one").unwrap();
    assert_eq!(bench.fake.count(), 2);
    bench.compile("env-b", "one").unwrap();
    assert_eq!(bench.fake.count(), 4);
    bench.compile("env-a", "one ").unwrap();
    assert_eq!(bench.fake.count(), 6);
    // Targets do not change what is compiled.
    let mut other = frozen("one");
    other.targets.clear();
    bench
        .compiler
        .compile("env-a", SUBMISSION_MODULE, &other)
        .unwrap();
    assert_eq!(bench.fake.count(), 6);
}

#[test]
fn the_key_covers_the_installation_and_the_options() {
    let mut bench = bench(|_| {});
    let install = &bench.compiler.installs["env-a"];
    let key = bench.compiler.key(install, "env-a", "s");
    bench.toy.write("extra/Lib/A.olean", "changed");
    let changed = bench.toy.install();
    assert_ne!(key, bench.compiler.key(&changed, "env-a", "s"));
    assert_ne!(key, bench.compiler.key(install, "env-as", ""));
    bench.compiler.limits.threads = 2;
    let install = &bench.compiler.installs["env-a"];
    assert_ne!(key, bench.compiler.key(install, "env-a", "s"));
}

#[test]
fn a_smaller_sandbox_cannot_reuse_a_statement_at_the_same_lean_rss_limit() {
    let mut bench = bench(|limits| limits.memory_bytes = 12_288 * MIB);
    let install = Arc::clone(&bench.compiler.installs["env-a"]);
    let header_key = bench.compiler.header_key(&install, "env-a", "import Std\n");
    let source = "import Std\ndef a := 1\n";
    bench.compile("env-a", source).unwrap();
    bench.compiler.limits.memory_bytes = 8_192 * MIB;
    assert_ne!(
        header_key,
        bench.compiler.header_key(&install, "env-a", "import Std\n")
    );
    bench.compile("env-a", source).unwrap();
    bench.compile("env-a", source).unwrap();

    let runs = bench.fake.runs.lock().unwrap();
    let [(first, high), (_, high_export), (second, low), (_, low_export)] = &runs[..] else {
        panic!("expected four runs, got {}", runs.len());
    };
    assert_eq!(high.memory_bytes, 12_288 * MIB);
    assert_eq!(high_export.memory_bytes, high.memory_bytes);
    assert_eq!(low.memory_bytes, 8_192 * MIB);
    assert_eq!(low_export.memory_bytes, low.memory_bytes);
    let option = LEAN_OPTIONS.len();
    assert_eq!(first.args[option], "-M");
    assert_eq!(second.args[option], "-M");
    if cfg!(target_os = "linux") {
        // Both budgets reach the RSS ceiling. Only the sandbox budget distinguishes the keys.
        assert_eq!(first.args[option + 1], "16384");
        assert_eq!(first.args, second.args);
    } else {
        assert_eq!(first.args[option + 1], "12288");
        assert_eq!(second.args[option + 1], "8192");
    }
}

#[test]
fn unknown_modules_and_environments_run_nothing() {
    let bench = bench(|_| {});
    assert!(bench
        .compiler
        .compile("env-a", "Main", &frozen("s"))
        .is_err());
    assert!(bench.compile("env-c", "s").is_err());
    assert_eq!(bench.fake.count(), 0);
}

#[test]
fn failures_are_reported_without_details_and_not_kept() {
    let exits = |termination: Termination| {
        move |_: &ExecSpec, _: &AtomicBool| {
            Ok(report(termination, vec![OLEAN.into(), KPROOF.into()]))
        }
    };
    let killed = |reason| exits(Termination::Killed(reason));
    let steps: Vec<(&str, Step)> = vec![
        ("refused", Box::new(exits(Termination::Exited(1)))),
        ("refused", Box::new(exits(Termination::Signaled(6)))),
        ("time limit", Box::new(killed(KillReason::WallTimeout))),
        ("resource limit", Box::new(killed(KillReason::MemoryLimit))),
        (
            "resource limit",
            Box::new(killed(KillReason::FileSizeLimit)),
        ),
        ("shutting down", Box::new(killed(KillReason::Cancelled))),
        (
            "could not run",
            Box::new(|_, _| Err(SandboxError::invalid("C:/secret/path"))),
        ),
        (
            "wrote nothing",
            Box::new(|_, _| Ok(report(Termination::Exited(0), Vec::new()))),
        ),
        (
            "unreadable",
            Box::new(|spec, _| Ok(report(Termination::Exited(0), spec.outputs.clone()))),
        ),
        (
            "unreadable",
            Box::new(|spec, _| wrote(spec, &[0; EXPORT.len() + 1])),
        ),
        (
            "unreadable",
            Box::new(|spec, _| {
                fs::create_dir(spec.scratch.join(&spec.outputs[0])).unwrap();
                Ok(report(Termination::Exited(0), spec.outputs.clone()))
            }),
        ),
    ];
    let bench = bench(|limits| limits.max_output_bytes = EXPORT.len() as u64);
    let check = |needle: &str, runs: usize| {
        let before = bench.fake.count();
        let error = bench.compile("env-a", "s").unwrap_err();
        assert!(error.contains(needle), "{needle}: {error}");
        for leak in ["secret", "pmt_", "work", "/", "\\"] {
            assert!(!error.contains(leak), "{error}");
        }
        assert_eq!(bench.fake.count() - before, runs);
        assert_eq!(bench.leftovers(), 0);
    };
    for (needle, step) in steps {
        let step = Arc::new(Mutex::new(step));
        let again = step.clone();
        bench
            .fake
            .then(move |spec, stop| step.lock().unwrap()(spec, stop));
        check(needle, 1);
        // The same failure of the second program.
        bench.fake.then(|spec, _| wrote(spec, b"olean"));
        bench
            .fake
            .then(move |spec, stop| again.lock().unwrap()(spec, stop));
        check(needle, 2);
    }
    bench.fake.then(|spec, _| wrote(spec, b"olean"));
    bench.fake.then(|spec, _| wrote(spec, b"not a kproof"));
    check("unusable", 2);
    bench.compile("env-a", "s").unwrap();
}

#[test]
fn statements_wait_for_a_slot_and_give_up() {
    let bench = bench(|limits| limits.queue_timeout = Duration::from_millis(200));
    let (started, wait_started) = std::sync::mpsc::channel();
    let (release, released) = std::sync::mpsc::channel::<()>();
    bench.fake.then(move |spec, _| {
        started.send(()).unwrap();
        released.recv().unwrap();
        wrote(spec, b"olean")
    });
    std::thread::scope(|scope| {
        let first = scope.spawn(|| bench.compile("env-a", "slow"));
        wait_started.recv().unwrap();
        let error = bench.compile("env-a", "other").unwrap_err();
        assert!(error.contains("no free slot"), "{error}");
        bench.compiler.stop.store(true, Ordering::Relaxed);
        let error = bench.compile("env-a", "other").unwrap_err();
        assert!(error.contains("shutting down"), "{error}");
        bench.compiler.stop.store(false, Ordering::Relaxed);
        // Waiting for the same statement finds it in the cache.
        release.send(()).unwrap();
        first.join().unwrap().unwrap();
    });
    bench.compile("env-a", "slow").unwrap();
    assert_eq!(bench.fake.count(), 2);
    // The slot is free again.
    bench.compile("env-a", "other").unwrap();
}

#[test]
fn the_cache_drops_the_least_recently_used_entry() {
    let proof = KProof::from_bytes(EXPORT.to_vec()).unwrap();
    let cost = Cache::cost(&proof);
    let mut cache = Cache::new(2 * cost);
    cache.insert([1; 32], proof.clone());
    cache.insert([2; 32], proof.clone());
    assert!(cache.get(&[1; 32]).is_some());
    cache.insert([3; 32], proof.clone());
    assert!(cache.get(&[2; 32]).is_none());
    assert!(cache.get(&[1; 32]).is_some() && cache.get(&[3; 32]).is_some());
    // The same key twice is charged once.
    cache.insert([3; 32], proof.clone());
    assert_eq!(cache.bytes, 2 * cost);
    let mut small = Cache::new(cost - 1);
    small.insert([1; 32], proof);
    assert!(small.entries.is_empty() && small.bytes == 0);
}

#[test]
fn leftovers_of_a_killed_server_are_removed() {
    let dir = tempfile::tempdir().unwrap();
    let old = dir.path().join(format!("{WORK_PREFIX}abc"));
    fs::create_dir_all(old.join("compile")).unwrap();
    fs::write(dir.path().join("other"), "").unwrap();
    prepare_work(dir.path()).unwrap();
    assert!(!old.exists() && dir.path().join("other").exists());
}

#[cfg(unix)]
#[test]
fn outputs_are_not_read_through_links_or_pipes() {
    let dir = tempfile::tempdir().unwrap();
    let (file, link) = (dir.path().join("file"), dir.path().join("link"));
    fs::write(&file, "secret").unwrap();
    std::os::unix::fs::symlink(&file, &link).unwrap();
    assert!(read_regular(&link, 100).is_err());
    let pipe = dir.path().join("pipe");
    let made = std::process::Command::new("mkfifo").arg(&pipe).status();
    assert!(made.unwrap().success());
    assert!(read_regular(&pipe, 100).is_err());
    assert_eq!(read_regular(&file, 6).unwrap(), b"secret");
}
