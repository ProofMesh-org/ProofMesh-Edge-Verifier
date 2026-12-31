//! 仅推进临时 /proc/uptime。探测和后续服务操作都只到达本地替身。
use super::{fixture, installer, local_install, sandbox, user_controllers, WORKER};
use std::fs;
use std::os::unix::fs::symlink;
use std::os::unix::net::UnixListener;
use std::path::Path;

const PROGRAM: &str = ".local/share/pmev-worker/bin/pmev-worker";
const UNIT: &str = ".config/systemd/user/pmev-worker.service";
const CONFIG: &str = ".config/pmev-worker/config.json";
const PROBE: &str = "--user show-environment\n";

// 首轮在 100 秒。103 秒时只有服务，106 秒时 late 两项俱全，
// alternate 则始终在仅有服务与仅有委派之间切换。
const SLEEP: &str = r#"#!/bin/sh
set -eu
read now rest <proc/uptime
next=$((${now%.*} + 3))
echo "$next.00 0.00" >proc/uptime
case "$CASE:$next" in
    late:103) mv -- "$MOCK_BUS.pending" "$MOCK_BUS" ;;
    stale:103) mv -- "$MOCK_BUS" "$MOCK_BUS.gone" ;;
esac
case "$CASE:$next" in
    late:103|alternate:103|alternate:109) echo memory >"$CONTROLLERS" ;;
    late:*|alternate:*) echo 'memory pids' >"$CONTROLLERS" ;;
esac
"#;

const SYSTEMCTL: &str = r#"#!/bin/sh
set -eu
echo "$*" >>service.log
[ "$*" = "--user show-environment" ] || exit 0
echo 'SECRET=no-leak'
echo no-leak >&2
echo "${XDG_RUNTIME_DIR-}|${DBUS_SESSION_BUS_ADDRESS-}" >>bus.log
read now rest <proc/uptime
case "$CASE:${now%.*}" in
    late:100|stale:100|alternate:100|alternate:106|missing:*|linux:*|explicit:*) exit 1 ;;
    during-probe:100) mv -- "$MOCK_BUS" "$MOCK_BUS.gone" ;;
    timeout:*) exit 124 ;;
    overrun:*) echo '110.01 0.00' >proc/uptime ;;
esac
"#;

fn as_user(test: impl FnOnce(&Path)) {
    if rustix::process::geteuid().as_raw() == 0 {
        // 安装器在预检之前拒绝 root，原安装报告用例覆盖该分支。
        eprintln!("WSL 预检测试需要普通用户，已跳过");
        return;
    }
    let temp = sandbox();
    let home = temp.path();
    fixture(home, "proc/version", "Linux version 6.1 MiCrOsOfT");
    fixture(home, "proc/uptime", "100.00 0.00\n");
    fixture(home, "bin/sleep", SLEEP);
    fixture(home, "bin/systemctl", SYSTEMCTL);
    fixture(
        home,
        "mock/timeout",
        r#"#!/bin/sh
case "$*" in *systemctl*) echo "$*" >>limits.log ;; esac
exec "$HOME/bin/timeout" "$@"
"#,
    );
    fs::create_dir_all(home.join("run/user")).unwrap();
    test(home);
}

fn runtime_dir() -> String {
    format!("./run/user/{}", rustix::process::geteuid().as_raw())
}

fn mock_bus(home: &Path, case: &str) -> Option<UnixListener> {
    if matches!(case, "missing" | "linux" | "explicit-ok") {
        return None;
    }
    let dir = home.join(runtime_dir());
    if case == "linked-dir" {
        let target = home.join("runtime");
        fs::create_dir(&target).unwrap();
        symlink(target, &dir).unwrap();
    } else {
        fs::create_dir(&dir).unwrap();
    }
    let bus = dir.join("bus");
    let path = match case {
        "absent" | "slash-absent" | "mixed-bus" | "mixed-dir" => return None,
        "file" => {
            fs::write(bus, "").unwrap();
            return None;
        }
        "linked-bus" => {
            symlink("other", &bus).unwrap();
            dir.join("other")
        }
        "late" => dir.join("bus.pending"),
        _ => bus,
    };
    Some(UnixListener::bind(path).unwrap())
}

fn run(home: &Path, case: &str, args: &[&str], success: bool) -> String {
    let _listener = mock_bus(home, case);
    let mut cmd = if args.contains(&"--uninstall") {
        installer(home)
    } else {
        local_install(home)
    };
    if matches!(case, "explicit" | "explicit-ok") {
        cmd.env("XDG_RUNTIME_DIR", "/custom")
            .env("DBUS_SESSION_BUS_ADDRESS", "unix:path=/custom/no-leak");
    } else if case == "mixed-bus" {
        cmd.env("XDG_RUNTIME_DIR", runtime_dir())
            .env("DBUS_SESSION_BUS_ADDRESS", "unix:path=/custom/no-leak");
    } else if case == "mixed-dir" {
        cmd.env("XDG_RUNTIME_DIR", "/custom").env(
            "DBUS_SESSION_BUS_ADDRESS",
            format!("unix:path={}/bus", runtime_dir()),
        );
    } else if matches!(case, "slash" | "slash-absent") {
        cmd.env("XDG_RUNTIME_DIR", format!("{}/", runtime_dir()));
    }
    let out = cmd
        .env("CASE", case)
        .env("MOCK_BUS", format!("{}/bus", runtime_dir()))
        .env("CONTROLLERS", user_controllers())
        .env(
            "PATH",
            std::env::join_paths([home.join("mock"), home.join("bin")]).unwrap(),
        )
        .args(args)
        .output()
        .unwrap();
    let report = String::from_utf8([out.stdout, out.stderr].concat()).unwrap();
    assert!(!report.contains("no-leak"), "{case}");
    assert_eq!(
        out.status.code(),
        Some(if success { 0 } else { 1 }),
        "{case}: {report}"
    );
    report
}

fn read(home: &Path, file: &str) -> String {
    fs::read_to_string(home.join(file)).unwrap()
}

fn no_instructions(report: &str) {
    for instruction in [
        "\" login",
        "Ctrl+D",
        "systemctl --user start",
        "systemd-run --user",
    ] {
        assert!(!report.contains(instruction), "{report}");
    }
}

fn rejected(home: &Path, report: &str) {
    assert_eq!(report.matches("PMEV 安装未完成").count(), 1, "{report}");
    assert!(report.contains("中断步骤：系统能力预检"), "{report}");
    assert!(!report.contains("PMEV 安装结果"));
    no_instructions(report);
    for path in [".local", ".config", "worker.log"] {
        assert!(!home.join(path).exists(), "预检失败却写入 {path}");
    }
    assert!(read(home, "service.log").replace(PROBE, "").is_empty());
}

#[test]
fn waits_for_both_capabilities_in_one_round_in_either_install_mode() {
    for service in [false, true] {
        as_user(|home| {
            // 两种 WSL 识别依据分别覆盖，避免只认 /proc/version。
            if service {
                fixture(home, "proc/version", "Linux");
                fixture(
                    home,
                    "bin/uname",
                    "#!/bin/sh\n[ \"$1\" = -s ] && echo Linux || echo 6.1-WSL2\n",
                );
            }
            fixture(home, CONFIG, "{}");
            let args: &[&str] = if service { &[] } else { &["--no-service"] };
            let report = run(home, "late", args, true);
            assert!(!report.contains("预检未通过"), "{report}");
            assert_eq!(report.contains("WSL2 需要保持发行版运行"), service);
            assert_eq!(read(home, "proc/uptime"), "106.00 0.00\n");
            assert_eq!(read(home, PROGRAM), WORKER);
            assert_eq!(read(home, "worker.log"), "self-check\n");
            assert_eq!(home.join(UNIT).is_file(), service);
            let actions = read(home, "service.log").replace(PROBE, "");
            if service {
                assert_eq!(
                    actions,
                    "--user daemon-reload\n--user enable pmev-worker.service\n\
                    --user try-restart pmev-worker.service\n"
                );
            } else {
                assert!(actions.is_empty());
            }
        });
    }
}

#[test]
fn wsl_failure_is_bounded_diagnosed_and_stops_before_writes() {
    for (case, reason) in [
        ("missing", "WSL 用户会话尚未就绪"),
        ("memory", "缺少 memory 或 pids 控制器的委派"),
        ("pids", "缺少 memory 或 pids 控制器的委派"),
        (
            "unreadable",
            "无法确认当前用户已获 memory 和 pids 控制器的委派",
        ),
        ("timeout", "无法确认 WSL 用户服务"),
        ("alternate", "预检未通过"),
    ] {
        as_user(|home| {
            if matches!(case, "memory" | "pids") {
                fixture(home, &user_controllers(), case);
            } else if case == "unreadable" {
                fs::remove_file(home.join(user_controllers())).unwrap();
            }
            let args: &[&str] = if case == "missing" {
                &[]
            } else {
                &["--no-service"]
            };
            let report = run(home, case, args, false);
            rejected(home, &report);
            assert!(report.contains(reason), "{case}: {report}");
            assert_eq!(
                report.contains("-StartUserManager"),
                case == "missing",
                "{case}: {report}"
            );
            assert_eq!(read(home, "service.log"), PROBE.repeat(4), "{case}");
            assert_eq!(
                read(home, "limits.log"),
                format!("-s KILL 1s systemctl {PROBE}").repeat(4),
                "{case}"
            );
        });
    }
}

#[test]
fn success_returned_after_the_overall_deadline_cannot_authorize_install() {
    as_user(|home| {
        let report = run(home, "overrun", &["--no-service"], false);
        rejected(home, &report);
        assert!(report.contains("无法确认 WSL 用户服务"), "{report}");
        assert_eq!(read(home, "service.log"), PROBE);
    });
}

#[test]
fn wsl_only_fills_missing_bus_paths_for_a_real_user_socket() {
    let dir = runtime_dir();
    let custom = "/custom|unix:path=/custom/no-leak\n";
    for (case, expected) in [
        ("socket", format!("{dir}|unix:path={dir}/bus\n")),
        ("slash", format!("{dir}/|unix:path={dir}/bus\n")),
        ("explicit-ok", custom.to_string()),
    ] {
        as_user(|home| {
            run(home, case, &["--no-service"], true);
            assert_eq!(read(home, "bus.log"), expected, "{case}");
        });
    }
    as_user(|home| {
        let report = run(home, "explicit", &["--no-service"], false);
        rejected(home, &report);
        assert!(report.contains("无法确认 WSL 用户服务"), "{report}");
        assert!(!report.contains("-StartUserManager"), "{report}");
        assert_eq!(read(home, "bus.log"), custom.repeat(4));
    });
}

#[test]
fn systemctl_success_requires_a_current_valid_standard_bus() {
    for case in [
        "absent",
        "slash-absent",
        "file",
        "linked-bus",
        "linked-dir",
        "stale",
        "during-probe",
    ] {
        as_user(|home| {
            let report = run(home, case, &["--no-service"], false);
            rejected(home, &report);
            assert!(report.contains("无法确认 WSL 用户服务"), "{case}: {report}");
            assert!(!report.contains("-StartUserManager"), "{case}: {report}");
            assert_eq!(read(home, "service.log"), PROBE.repeat(4), "{case}");
            match case {
                "stale" | "during-probe" => {
                    assert!(home.join(runtime_dir()).join("bus.gone").exists())
                }
                "slash-absent" => assert_eq!(
                    read(home, "bus.log"),
                    format!("{}/|\n", runtime_dir()).repeat(4)
                ),
                _ => assert_eq!(read(home, "bus.log"), "|\n".repeat(4), "{case}"),
            }
        });
    }
}

#[test]
fn a_mixed_session_must_not_bypass_the_missing_standard_socket() {
    let dir = runtime_dir();
    for (case, expected) in [
        ("mixed-bus", format!("{dir}|unix:path=/custom/no-leak\n")),
        ("mixed-dir", format!("/custom|unix:path={dir}/bus\n")),
    ] {
        as_user(|home| {
            let report = run(home, case, &["--no-service"], false);
            rejected(home, &report);
            assert!(report.contains("无法确认 WSL 用户服务"), "{report}");
            assert!(!report.contains("-StartUserManager"), "{report}");
            assert_eq!(read(home, "bus.log"), expected.repeat(4));
        });
    }
}

#[test]
fn explicit_skip_still_checks_and_suppresses_start_instructions() {
    as_user(|home| {
        fixture(home, CONFIG, "{}");
        let report = run(
            home,
            "missing",
            &["--no-service", "--skip-capability-check"],
            true,
        );
        assert!(report.contains("按本次选项继续安装"), "{report}");
        no_instructions(&report);
        assert_eq!(read(home, PROGRAM), WORKER);
        assert_eq!(read(home, "service.log"), PROBE.repeat(4));
        assert!(!home.join(UNIT).exists());
    });
}

#[test]
fn non_wsl_and_uninstall_keep_their_original_service_checks() {
    as_user(|home| {
        fixture(
            home,
            "proc/version",
            "Linux version 6.1 (builder@wsl-builder) (gcc 13)",
        );
        let report = run(home, "native", &[], true);
        assert!(!report.contains("WSL2 需要保持发行版运行"), "{report}");
        assert!(!home.join("limits.log").exists());
    });
    as_user(|home| {
        fixture(
            home,
            "proc/version",
            "Linux version 6.1 (builder@wsl-builder) (gcc 13)",
        );
        let report = run(home, "linux", &[], false);
        rejected(home, &report);
        assert!(report.contains("用户服务不可用"), "{report}");
        assert_eq!(read(home, "service.log"), PROBE);
        assert!(!home.join("limits.log").exists());
        assert_eq!(read(home, "proc/uptime"), "100.00 0.00\n");
    });
    as_user(|home| {
        fixture(home, PROGRAM, WORKER);
        fixture(home, CONFIG, "keep");
        let report = run(home, "missing", &["--uninstall"], true);
        assert!(report.contains("PMEV 卸载结果"), "{report}");
        assert_eq!(read(home, "service.log"), PROBE.repeat(2));
        assert!(!home.join("limits.log").exists());
        assert_eq!(read(home, "proc/uptime"), "100.00 0.00\n");
        assert!(!home.join(PROGRAM).exists());
        assert_eq!(read(home, CONFIG), "keep");
    });
}
