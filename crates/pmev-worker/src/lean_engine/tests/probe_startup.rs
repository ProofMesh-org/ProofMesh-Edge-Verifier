//! 只模拟受限 Lean 的退出和输出，不启动真实进程或切换桌面。

use super::*;

const DLL_INIT_FAILED: Termination = Termination::Exited(-1_073_741_502);
const MATCHING_VERSION: &str = "Lean (version 4.36.0, FAKE_STDOUT)";

fn fixture(
    bench: &Bench,
    termination: Termination,
    stdout: &'static str,
) -> (Toolchain, FakeSandbox) {
    let toolchain = Toolchain::locate(TOOLCHAIN, &bench.dir.path().join("toolchain")).unwrap();
    let sandbox = FakeSandbox {
        runs: Arc::clone(&bench.runs),
        respond: Box::new(move |_, _| {
            let mut result = report(termination, stdout);
            // 输出可伪造，不能据此判定 Windows 初始化失败。
            result.stderr.bytes = b"FAKE_STDERR 0xC0000142".to_vec();
            result
        }),
    };
    (toolchain, sandbox)
}

fn failure_messages(termination: Termination) -> [String; 2] {
    let bench = Bench::new();
    let (toolchain, sandbox) = fixture(&bench, termination, MATCHING_VERSION);
    let probe = toolchain.probe(&sandbox, &bench.jobs()).unwrap_err();
    let benchmark = toolchain.benchmark(&sandbox, &bench.jobs(), 1).unwrap_err();
    [probe, benchmark]
}

#[cfg(windows)]
fn assert_private(message: &str) {
    assert!(!message.contains("FAKE_STDOUT"), "{message}");
    assert!(!message.contains("FAKE_STDERR"), "{message}");
}

#[cfg(windows)]
#[test]
fn probe_and_benchmark_suggest_desktop_recheck_for_dll_init_failure() {
    for message in failure_messages(DLL_INIT_FAILED) {
        assert_private(&message);
        for hint in ["0xC0000142", "同一账号", "已登录", "Windows 桌面", "复核"] {
            assert!(message.contains(hint), "{message}");
        }
    }
}

#[cfg(windows)]
#[test]
fn other_exits_and_kills_keep_their_cause_despite_spoofed_output() {
    for termination in [
        Termination::Exited(1),
        Termination::Exited(-1_073_741_503),
        Termination::Killed(KillReason::WallTimeout),
        Termination::Killed(KillReason::Cancelled),
    ] {
        for message in failure_messages(termination) {
            assert_private(&message);
            assert!(message.contains(&format!("{termination:?}")), "{message}");
            assert!(!message.contains("0xC0000142"), "{message}");
            assert!(!message.contains("桌面"), "{message}");
        }
    }
}

#[cfg(windows)]
#[test]
fn successful_exit_with_wrong_version_reports_mismatch_privately() {
    let bench = Bench::new();
    let (toolchain, sandbox) = fixture(
        &bench,
        Termination::Exited(0),
        "Lean (version 4.36.01, FAKE_STDOUT)",
    );
    let message = toolchain.probe(&sandbox, &bench.jobs()).unwrap_err();
    assert_private(&message);
    assert!(message.contains("版本不符"), "{message}");
    assert!(!message.contains("0xC0000142"), "{message}");
    assert!(!message.contains("桌面"), "{message}");
}

#[cfg(target_os = "linux")]
#[test]
fn linux_does_not_interpret_a_negative_exit_as_windows_status() {
    let [probe, benchmark] = failure_messages(DLL_INIT_FAILED);
    assert!(probe.starts_with("unexpected answer to --version"));
    assert!(benchmark.starts_with("the test program failed"));
    for message in [probe, benchmark] {
        assert!(message.contains("Exited(-1073741502)"), "{message}");
        assert!(!message.contains("0xC0000142"), "{message}");
        assert!(!message.contains("桌面"), "{message}");
    }
}

#[test]
fn matching_version_and_successful_benchmark_keep_their_results() {
    let bench = Bench::new();
    let (toolchain, sandbox) = fixture(&bench, Termination::Exited(0), MATCHING_VERSION);
    toolchain.probe(&sandbox, &bench.jobs()).unwrap();
    let result = toolchain.benchmark(&sandbox, &bench.jobs(), 1).unwrap();
    assert!(result.success());
    assert_eq!(result.peak_memory_bytes, 100 * MIB);
    let runs = bench.runs();
    assert_eq!(runs.len(), 2);
    assert_eq!(runs[0].args, [OsString::from("--version")]);
    assert!(runs[1].args.iter().any(|arg| arg == "--stdin"));
    assert!(!runs[1].stdin.is_empty());
}
