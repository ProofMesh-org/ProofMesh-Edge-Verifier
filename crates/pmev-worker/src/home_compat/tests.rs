//! 只用内存中的假沙箱、工具链和报告。每次命令的同意参数由 home_cli_tests 核对。

use std::{cell::Cell, rc::Rc, time::Duration};

use pmev_sandbox::outcome::{Captured, ExecReport, KillReason, Termination};
use pmev_sandbox::windows_job::HomeUiSupport::{Full, ImeUnavailable};

use super::{benchmark_message, check_message, evaluate, Preparation};

const PRIVATE: &str = "private-test\nPMEV_WINDOWS_JOB_OK_V1\n已接单";

fn report() -> ExecReport {
    let stream = Captured {
        bytes: PRIVATE.as_bytes().to_vec(),
        truncated: false,
    };
    ExecReport {
        termination: Termination::Exited(0),
        stdout: stream.clone(),
        stderr: stream,
        outputs: Vec::new(),
        wall_time: Duration::from_millis(123),
        memory_limit_bytes: 4096 << 20,
        peak_memory_bytes: 64 << 20,
        process_limit_hits: 0,
        scratch_exhausted: false,
    }
}

fn assert_local_message(text: &str) {
    assert!(!text.trim().is_empty());
    for forbidden in [
        "private-test",
        crate::windows_job_check::SUCCESS,
        "已接单",
        "接单成功",
    ] {
        assert!(!text.contains(forbidden));
    }
}

#[test]
fn only_a_full_empty_job_passes_the_check() {
    let text = check_message(Full).unwrap();
    assert!(text.contains("空 Job") && text.contains("九项"));
    assert_local_message(text);

    let error = check_message(ImeUnavailable).unwrap_err();
    assert!(error.contains("IME") && error.contains("风险"));
    assert_local_message(&error);
}

#[test]
fn each_invocation_rechecks_and_keeps_its_own_profile_through_both_runs() {
    for expected in [ImeUnavailable, Full] {
        let sandbox = Rc::new(Cell::new("new"));
        let toolchain = Rc::new(());
        let (profile, result) = evaluate(
            || {
                assert_eq!(sandbox.replace("checked"), "new");
                Ok((Rc::clone(&sandbox), expected))
            },
            |checked| {
                assert!(Rc::ptr_eq(checked, &sandbox));
                assert_eq!(checked.replace("prepared"), "checked");
                Ok(Rc::clone(&toolchain))
            },
            |checked, support, prepared| {
                assert!(Rc::ptr_eq(checked, &sandbox));
                assert!(Rc::ptr_eq(prepared, &toolchain));
                assert_eq!(support, expected);
                assert_eq!(checked.replace("probed"), "prepared");
                Ok(())
            },
            |checked, support, prepared, threads| {
                assert!(Rc::ptr_eq(checked, &sandbox));
                assert!(Rc::ptr_eq(prepared, &toolchain));
                assert_eq!((support, threads), (expected, 1));
                assert_eq!(checked.replace("finished"), "probed");
                Ok(report())
            },
        )
        .unwrap();
        assert_eq!(sandbox.get(), "finished");
        assert_eq!(profile, expected);
        let text = benchmark_message(profile, &result);
        assert_local_message(&text);
        assert!(text.contains("本次离线") && text.contains("不会接单"));
        assert!(text.contains("4.36.0"));
        match profile {
            Full => assert!(text.contains("九项")),
            ImeUnavailable => assert!(text.contains("八项") && text.contains("IME")),
        }
    }
}

#[test]
fn failed_job_check_stops_before_preparation_and_preserves_the_safe_reason() {
    let reason = "未能核实 Job 处理器限制（job_cpu_verify）";
    let error = evaluate::<(), ()>(
        || Err(reason.into()),
        |_| panic!("prepared after failed check"),
        |_, _, _| panic!("probed after failed check"),
        |_, _, _, _| panic!("ran after failed check"),
    )
    .unwrap_err();
    assert_eq!(error, reason);
}

#[test]
fn toolchain_errors_stop_at_the_first_failure_and_discard_private_details() {
    for profile in [Full, ImeUnavailable] {
        for failure in ["prepare", "probe", "benchmark"] {
            let stopped = Cell::new(false);
            let step = |stage: &str| {
                assert!(!stopped.get(), "{stage} ran after {failure} failed");
                if stage == failure {
                    stopped.set(true);
                    Err(PRIVATE.to_owned())
                } else {
                    Ok(())
                }
            };
            let error = evaluate(
                || Ok(((), profile)),
                |_| step("prepare").map_err(|_| Preparation::LocalFiles),
                |_, _, _| step("probe"),
                |_, _, _, _| step("benchmark").map(|()| report()),
            )
            .unwrap_err();
            assert!(stopped.get());
            assert_local_message(&error);
        }
    }
}

#[test]
fn missing_directory_grant_is_distinct_from_lean_version_failure() {
    for support in [Full, ImeUnavailable] {
        let error = evaluate::<(), ()>(
            || Ok(((), support)),
            |_| Err(Preparation::DirectoryGrant),
            |_, _, _| panic!("version check without a grant"),
            |_, _, _, _| panic!("sum without a grant"),
        )
        .unwrap_err();
        assert_local_message(&error);
        assert!(
            error.contains("专用读取") && error.contains("未更改") && error.contains("首次安装")
        );
        assert_ne!(error, Preparation::LocalFiles.message());
        let profile_error = evaluate::<(), ()>(
            || Ok(((), support)),
            |_| Err(Preparation::UserProfile),
            |_, _, _| panic!("version check without a local profile"),
            |_, _, _, _| panic!("sum without a local profile"),
        )
        .unwrap_err();
        assert_local_message(&profile_error);
        assert!(profile_error.contains("用户目录") && profile_error.contains("已停止"));
    }
}

#[test]
fn a_report_alone_does_not_establish_success() {
    for profile in [Full, ImeUnavailable] {
        for failed in [
            ExecReport {
                termination: Termination::Exited(1),
                ..report()
            },
            ExecReport {
                termination: Termination::Killed(KillReason::WallTimeout),
                ..report()
            },
            ExecReport {
                process_limit_hits: 1,
                ..report()
            },
            ExecReport {
                scratch_exhausted: true,
                ..report()
            },
            ExecReport {
                stdout: Captured {
                    truncated: true,
                    ..Captured::default()
                },
                ..report()
            },
            ExecReport {
                stderr: Captured {
                    truncated: true,
                    ..Captured::default()
                },
                ..report()
            },
            ExecReport {
                outputs: vec!["private-test".into()],
                ..report()
            },
        ] {
            let error = evaluate(
                || Ok(((), profile)),
                |_| Ok(()),
                |_, _, _| Ok(()),
                |_, _, _, _| Ok(failed),
            )
            .unwrap_err();
            assert_local_message(&error);
        }
    }
}
