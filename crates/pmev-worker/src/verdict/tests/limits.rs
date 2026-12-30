#[test]
fn limits_are_kept_apart_from_wrong_proofs() {
    use KillReason::*;
    let killed = |reason| report(Termination::Killed(reason), &good());
    for (reason, trigger) in [
        (MemoryLimit, OomTrigger::MemoryMax),
        (MemoryPressure, OomTrigger::PsiThrash),
    ] {
        let mut run = killed(reason);
        let oom = oom(judge(&run));
        assert_eq!((oom.trigger, oom.peak_rss_mb), (trigger, 900));
        // 缺失的峰值不能补成 1 MiB 上报。
        run.peak_memory_bytes = 0;
        assert_eq!(fault(judge(&run)), FailureClass::ResourceLimit);
    }
    for (reason, class) in [
        (MemoryGrowth, FailureClass::ResourceLimit),
        (FileSizeLimit, FailureClass::ResourceLimit),
        (WallTimeout, FailureClass::Timeout),
        (Cancelled, FailureClass::Environment),
    ] {
        assert_eq!(fault(judge(&killed(reason))), class);
    }
    // 主机没给够内存时触顶，不能要求升档。
    let mut squeezed = killed(MemoryLimit);
    squeezed.memory_limit_bytes = WANT - 1;
    assert_eq!(fault(judge(&squeezed)), FailureClass::ResourceLimit);
    // 输出被截断时，即使看起来通过也不采信。
    let mut cut = report(Termination::Exited(0), &good());
    cut.stdout.truncated = true;
    assert_eq!(fault(judge(&cut)), FailureClass::ResourceLimit);
    let mut full = report(Termination::Exited(1), &[]);
    full.scratch_exhausted = true;
    assert_eq!(fault(judge(&full)), FailureClass::ResourceLimit);
}

// 取自 Lean 4.36.0 `-M 300` 的真实 stderr。
const LIBCXX_ABORT: &str = "libc++abi: terminating due to uncaught exception of type lean::memory_exception: excessive memory consumption detected at 'interpreter' (potential solution: increase memory consumption threshold)";
const LIBSTDCXX_ABORT: &str =
    "terminate called after throwing an instance of 'lean::memory_exception'";
const LEAN_MEMORY_ERROR: &str = "excessive memory consumption detected at 'whnf'";
const HEARTBEAT_LIMIT: &str =
    "(deterministic) timeout at `whnf`, maximum number of heartbeats (200000) has been reached";

#[test]
fn memory_aborts_do_not_prove_a_sandbox_oom_or_a_wrong_proof() {
    for (termination, stderr) in [
        (Termination::Exited(-1_073_740_791), LIBCXX_ABORT),
        (Termination::Exited(1), LIBSTDCXX_ABORT),
        (Termination::Signaled(6), LIBSTDCXX_ABORT),
        (
            Termination::Exited(1),
            "terminate called after throwing an instance of 'std::bad_alloc'",
        ),
        (Termination::Exited(1), LEAN_MEMORY_ERROR),
    ] {
        let mut run = report(termination, &[message("error", "type mismatch")]);
        run.stderr.bytes = stderr.into();
        for peak in [0, WANT] {
            run.peak_memory_bytes = peak;
            assert_eq!(fault(judge(&run)), FailureClass::ResourceLimit);
        }
    }
}

#[test]
fn allocation_failure_at_9791_of_12288_mib_is_not_memory_max() {
    let mut run = report(Termination::Signaled(6), &[]);
    run.memory_limit_bytes = 12_288 * MIB;
    run.peak_memory_bytes = 9_791 * MIB;
    for stderr in ["std::bad_alloc", "lean::memory_exception", LIBCXX_ABORT] {
        run.stderr.bytes = stderr.into();
        let verdict = stopped_by_limits(&run, run.memory_limit_bytes).unwrap();
        assert_eq!(fault(verdict), FailureClass::ResourceLimit);
    }
    run.termination = Termination::Killed(KillReason::MemoryLimit);
    let actual = oom(stopped_by_limits(&run, run.memory_limit_bytes).unwrap());
    assert_eq!(
        (actual.trigger, actual.peak_rss_mb),
        (OomTrigger::MemoryMax, 9791)
    );
}

#[test]
fn lean_limits_take_precedence_over_other_json_errors() {
    for data in [
        LEAN_MEMORY_ERROR,
        "(kernel) excessive memory consumption detected",
        "excessive memory consumption detected at 'interpreter' (potential solution: increase memory consumption threshold)",
        HEARTBEAT_LIMIT,
    ] {
        let lines = [message("error", "type mismatch"), message("error", data)];
        let run = report(Termination::Exited(1), &lines);
        assert_eq!(fault(judge(&run)), FailureClass::ResourceLimit);
        assert_eq!(fault(judge_with(&run, true)), FailureClass::ResourceLimit);
    }
}

#[test]
fn heartbeat_budget_is_separate_from_the_sandbox_timeout() {
    let mut run = report(Termination::Exited(1), &[message("error", "type mismatch")]);
    run.stderr.bytes = HEARTBEAT_LIMIT.into();
    assert_eq!(fault(judge(&run)), FailureClass::ResourceLimit);
    run.termination = Termination::Killed(KillReason::WallTimeout);
    assert_eq!(fault(judge(&run)), FailureClass::Timeout);
}

#[test]
fn quoted_limits_do_not_hide_syntax_errors() {
    for data in [
        LIBCXX_ABORT,
        LIBSTDCXX_ABORT,
        "unexpected token 'end'",
        "unexpected token \"excessive memory consumption detected at 'whnf'\"",
        "type mismatch\nexcessive memory consumption detected at 'whnf'",
        "unexpected token '(deterministic) timeout at `whnf`, maximum number of heartbeats'",
        "(deterministic) timeout\nexpected 'maximum number of heartbeats'",
        "unknown identifier 'timeout'",
    ] {
        let lines = [
            message("information", LEAN_MEMORY_ERROR),
            message("warning", LEAN_MEMORY_ERROR),
            message("warning", HEARTBEAT_LIMIT),
            message("error", data),
        ];
        let mut run = report(Termination::Exited(1), &lines);
        run.stderr.bytes = format!("quoted: {LIBSTDCXX_ABORT}").into_bytes();
        assert!(matches!(judge(&run), Verdict::Rejected(_)), "{data}");
    }
}
