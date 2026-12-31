//! 只在临时 HOME 中检查安装报告。系统能力、用户服务和候选程序均为模拟。
#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]

use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::Path;
use std::process::Command;

use sha2::{Digest, Sha256};

#[path = "install_report/wsl.rs"]
mod wsl;

const WORKER: &str = r#"#!/bin/sh
echo "$*" >>"$HOME/worker.log"
echo "pmev-worker 1.0.0-no-leak self-check ok"
"#;
const SYSTEMCTL: &str = r#"#!/bin/sh
echo "$*" >>"$HOME/service.log"
if [ "$2" = try-restart ]; then echo no-leak >&2; exit "$RESTART"; fi
"#;

fn fixture(home: &Path, relative: &str, contents: &str) {
    let path = home.join(relative);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, contents).unwrap();
    if contents.starts_with("#!") {
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }
}

enum Scenario {
    MissingConfig,
    MissingConfigWithIdentity(&'static str),
    RestartFailure,
    Reinstall,
    LinkedUnit,
    ReadOnlyUnit,
}

fn user_controllers() -> String {
    let uid = rustix::process::geteuid().as_raw();
    format!("sys/fs/cgroup/user.slice/user-{uid}.slice/user@{uid}.service/cgroup.controllers")
}

fn sandbox() -> tempfile::TempDir {
    let temp = tempfile::Builder::new()
        .prefix("no-leak $")
        .tempdir()
        .unwrap();
    let home = temp.path();
    fixture(home, "sys/fs/cgroup/cgroup.controllers", "memory pids");
    fixture(home, &user_controllers(), "memory pids");
    fixture(home, "sys/kernel/security/lsm", "landlock");
    fixture(home, "proc/pressure/memory", "some avg10=0.00");
    fixture(home, "proc/version", "Linux");
    fixture(home, "bin/systemctl", SYSTEMCTL);
    fixture(home, "bin/unshare", "#!/bin/sh\n: >\"$HOME/probed\"\n");
    fixture(
        home,
        "bin/uname",
        "#!/bin/sh\n[ \"$1\" = -s ] && echo Linux || echo 6.1\n",
    );
    fixture(home, "bin/sync", "#!/bin/sh\nexit 0\n");
    fixture(home, "tool/bin/lean", "#!/bin/sh\n: >\"$HOME/lean-ran\"\n");
    fixture(home, "candidate", WORKER);
    // 只放行本地文件工具，找不到替身时也不能回退到系统的服务或下载命令。
    let bin = home.join("bin");
    let tools = "cat chmod cp grep ln mkdir mktemp mv rm sha256sum stat timeout";
    for name in tools.split_whitespace() {
        let tool = Path::new("/usr/bin").join(name);
        let fallback = Path::new("/bin").join(name);
        symlink(if tool.exists() { tool } else { fallback }, bin.join(name)).unwrap();
    }
    let script = include_str!("../../../deploy/scripts/install_home_worker.sh")
        .replace("\r\n", "\n")
        .replace("/proc/", "./proc/")
        .replace("/sys/", "./sys/")
        .replace("/run/user/", "./run/user/");
    fixture(home, "install.sh", &script);
    temp
}

fn installer(home: &Path) -> Command {
    // 避免重试逻辑回归时，测试自身也无限等待。
    let mut cmd = Command::new(home.join("bin/timeout"));
    cmd.args(["20", "/bin/bash"])
        .current_dir(home)
        .env_clear()
        .env("HOME", home)
        .env("PATH", std::env::join_paths([home.join("bin")]).unwrap())
        .arg("install.sh");
    cmd
}

fn local_install(home: &Path) -> Command {
    let mut cmd = installer(home);
    cmd.args(["--file", "candidate", "--sha256"])
        .arg(hex::encode(Sha256::digest(WORKER.as_bytes())));
    cmd
}

fn install(case: Scenario) {
    let no_service = matches!(case, Scenario::MissingConfig);
    let preserve = matches!(case, Scenario::Reinstall);
    let restart = if matches!(case, Scenario::RestartFailure) {
        42
    } else {
        0
    };
    let temp = sandbox();
    let home = temp.path();
    let uid = rustix::process::geteuid().as_raw();
    let unit = home.join(".config/systemd/user/pmev-worker.service");
    let protected = home.join("keep-original");
    if matches!(case, Scenario::LinkedUnit) {
        fs::create_dir_all(unit.parent().unwrap()).unwrap();
        fs::write(&protected, "original").unwrap();
        symlink(&protected, &unit).unwrap();
    } else if matches!(case, Scenario::ReadOnlyUnit) {
        fs::create_dir_all(unit.parent().unwrap()).unwrap();
        fs::write(&unit, "original").unwrap();
        fs::set_permissions(&unit, fs::Permissions::from_mode(0o444)).unwrap();
    }
    let config = ".config/pmev-worker/config.json";
    if preserve {
        fixture(home, config, "no-leak-invalid-config");
    }
    if let Scenario::MissingConfigWithIdentity(name) = case {
        if name != "env" {
            fixture(
                home,
                &format!(".config/pmev-worker/{name}"),
                "no-leak-identity",
            );
        }
    }
    let mut cmd = local_install(home);
    cmd.env("RESTART", restart.to_string());
    if no_service {
        cmd.arg("--no-service");
    } else {
        cmd.args(["--server-url", "https://no-leak.invalid", "--toolchain"])
            .arg(format!("leanprover/lean4:v4.36.0={}/tool", home.display()));
    }
    if matches!(case, Scenario::MissingConfigWithIdentity("env")) {
        cmd.env("PMEV_WORKER_TOKEN", "no-leak-identity");
    }
    let out = cmd.output().unwrap();
    let report = String::from_utf8([out.stdout, out.stderr].concat()).unwrap();
    assert!(!report.contains("no-leak"));
    let program = home.join(".local/share/pmev-worker/bin/pmev-worker");
    if uid == 0 {
        assert_eq!(out.status.code(), Some(1));
        assert!(!program.exists());
        return;
    }
    let calls = fs::read_to_string(home.join("service.log")).unwrap();
    let actions = calls.replace("--user show-environment\n", "");
    if let Scenario::MissingConfigWithIdentity(name) = case {
        assert_eq!(out.status.code(), Some(1));
        assert!(report.contains("已有身份") && actions.is_empty());
        assert!(!home.join(config).exists() && !program.exists());
        if name != "env" {
            let file = home.join(".config/pmev-worker").join(name);
            assert_eq!(fs::read_to_string(file).unwrap(), "no-leak-identity");
        }
        return;
    }
    if matches!(case, Scenario::ReadOnlyUnit) {
        assert_eq!(out.status.code(), Some(1));
        assert!(report.contains("安装未完成") && report.contains("已有用户服务文件不可写"));
        assert!(!report.contains("已写入用户服务文件") && actions.is_empty());
        assert_eq!(fs::read_to_string(&unit).unwrap(), "original");
        assert_eq!(
            fs::metadata(&unit).unwrap().permissions().mode() & 0o777,
            0o444
        );
        return;
    }
    if matches!(case, Scenario::LinkedUnit) {
        assert_eq!(out.status.code(), Some(1));
        assert!(report.contains("安装未完成") && report.contains("用户服务文件是链接"));
        assert!(!report.contains("已写入用户服务文件") && !report.contains("启用用户服务，"));
        assert!(actions.is_empty());
        assert_eq!(fs::read_link(&unit).unwrap(), protected);
        assert_eq!(fs::read_to_string(protected).unwrap(), "original");
        return;
    }
    assert_eq!(out.status.code(), Some(restart));
    assert!(home.join("probed").is_file() && !home.join("lean-ran").exists());
    assert_eq!(
        fs::read_to_string(home.join("worker.log")).unwrap(),
        "self-check\n"
    );
    assert_eq!(fs::read_to_string(&program).unwrap(), WORKER);
    assert_eq!(
        fs::read_link(home.join(".local/bin/pmev-worker")).unwrap(),
        program
    );
    for word in ["程序已写入", "自检通过", "未随包安装证明导出工具"] {
        assert!(report.contains(word), "缺少 {word}");
    }
    assert_eq!(report.contains("PMEV 安装结果"), restart == 0);
    assert_eq!(report.contains("PMEV 安装未完成"), restart != 0);
    assert!(report.contains("中心授权") && report.contains("待确认"));
    assert!(restart != 0 || report.contains("接单"));
    if !home.join(config).is_file() || restart != 0 {
        for instruction in ["systemctl --user start", "systemd-run --user", "Ctrl+D"] {
            assert!(!report.contains(instruction), "不应提示 {instruction}");
        }
    } else {
        assert!(report.contains("私密终端") && report.contains("Ctrl+D"));
    }
    if no_service {
        assert!(report.contains("缺少配置") && report.contains("本次未安装服务"));
        assert!(!home.join(config).exists() && !unit.exists());
        assert!(actions.is_empty());
    } else {
        assert!(unit.is_file());
        let expected = "--user daemon-reload\n--user enable pmev-worker.service\n\
                        --user try-restart pmev-worker.service\n";
        assert_eq!(actions, expected);
        let saved = fs::read_to_string(home.join(config)).unwrap();
        if preserve {
            assert!(report.contains("已保留原配置") && report.contains("未核查"));
            assert!(report.contains("已启用用户服务"));
            assert_eq!(saved, "no-leak-invalid-config");
        } else {
            assert!(report.contains("已新建配置") && report.contains("重启"));
            assert!(saved.contains("https://no-leak.invalid"));
        }
    }
}

#[test]
fn missing_config() {
    install(Scenario::MissingConfig);
}

#[test]
fn orphaned_identity_cannot_be_retargeted_by_installing_a_fresh_config() {
    for name in ["token", "token.site", "env"] {
        install(Scenario::MissingConfigWithIdentity(name));
    }
}

#[test]
fn restart_failure_preserves_exit_code_and_files() {
    install(Scenario::RestartFailure);
}

#[test]
fn reinstall_keeps_unchecked_config() {
    install(Scenario::Reinstall);
}

#[test]
fn linked_service_and_its_target_are_preserved() {
    install(Scenario::LinkedUnit);
}

#[test]
fn read_only_service_is_not_replaced_in_a_writable_directory() {
    install(Scenario::ReadOnlyUnit);
}
