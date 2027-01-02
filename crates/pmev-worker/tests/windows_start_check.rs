//! 只测拒绝路径。子进程没有令牌、可用工具链或真实用户目录，不要求交互桌面。
#![cfg(windows)]
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::io::ErrorKind;
use std::net::{Ipv4Addr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime};

use serde_json::json;

const MODES: [&str; 2] = ["windows-start-check", "windows-start"];
const CONFIG: &str = "private-配置 文件.json";

type Snapshot = BTreeMap<PathBuf, Option<(Vec<u8>, SystemTime)>>;

fn snapshot(home: &Path) -> Snapshot {
    let mut tree = Snapshot::new();
    for entry in fs::read_dir(home).unwrap() {
        let path = entry.unwrap().path();
        let meta = fs::symlink_metadata(&path).unwrap();
        if meta.is_dir() {
            tree.extend(snapshot(&path));
            tree.insert(path, None);
        } else {
            assert!(meta.is_file());
            let contents = fs::read(&path).unwrap();
            tree.insert(path, Some((contents, meta.modified().unwrap())));
        }
    }
    tree
}

#[track_caller]
fn rejected(home: &Path, mode: &str, args: &[&str], trap: &TcpListener) -> String {
    let before = snapshot(home);
    let vars = [
        "HOME",
        "USERPROFILE",
        "APPDATA",
        "LOCALAPPDATA",
        "TEMP",
        "TMP",
        "TMPDIR",
    ];
    let mut child = Command::new(env!("CARGO_BIN_EXE_pmev-worker"))
        .arg(mode)
        .args(args)
        .current_dir(home)
        .env_clear()
        .envs(vars.map(|name| (name, home)))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    // 先看退出状态，再检查已排队的连接，覆盖连上后立即退出的情况。
    let started = Instant::now();
    loop {
        let status = child.try_wait();
        let failure = match trap.accept() {
            Ok(_) => Some("预检拒绝前连接了中心或更新源"),
            Err(e) if e.kind() != ErrorKind::WouldBlock => Some("回环监听检查失败"),
            Err(_) if status.is_err() => Some("无法核实子进程状态"),
            Err(_) if matches!(status, Ok(Some(_))) => break,
            Err(_) if started.elapsed() >= Duration::from_secs(15) => Some("拒绝路径未及时退出"),
            Err(_) => None,
        };
        if let Some(reason) = failure {
            let _ = child.kill();
            child.wait().unwrap();
            panic!("{mode} {reason}");
        }
        std::thread::sleep(Duration::from_millis(10));
    }

    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(1), "{mode}");
    assert!(output.stdout.is_empty(), "{mode} 拒绝时不应报告就绪");
    let err = String::from_utf8(output.stderr).unwrap();
    assert!(err.starts_with("pmev-worker: "));
    assert!(!err.contains("unknown command"), "{mode} 未注册");
    assert!(!err.contains("PMEV_WINDOWS_READY_V1"));
    assert!(!err.contains("本地预检通过") && !err.contains("前台启动失败"));
    assert!(!err.contains("no access token") && !err.contains("将尝试连接中心进行维护"));
    assert!(!err.contains("private-") && !err.contains("127.0.0.1"));
    assert!(!err.contains(home.to_str().unwrap()));
    assert!(snapshot(home) == before, "{mode} 改变了配置或持久状态");
    err
}

fn loopback_trap() -> TcpListener {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    listener
}

#[test]
fn require_explicit_absolute_config_without_extra_arguments_or_ime_consent() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    let trap = loopback_trap();
    let path = home.join(CONFIG);
    let absolute = path.to_str().unwrap();
    for mode in MODES {
        assert!(rejected(home, mode, &["--config", absolute], &trap).contains("JSON"));
    }
    let state = home.join("pmev-worker/state");
    fs::create_dir_all(&state).unwrap();
    fs::write(state.join("status.json"), br#"{"worker_id":"private-old"}"#).unwrap();
    fs::write(&path, br#"{"server_url":"private-incomplete"#).unwrap();
    for mode in MODES {
        assert!(rejected(home, mode, &["--config", absolute], &trap).contains("JSON"));
    }
    fs::write(&path, br#"{"private-field":"private-value"}"#).unwrap();
    for mode in MODES {
        assert!(rejected(home, mode, &["--config", absolute], &trap).contains("JSON"));
        for args in [
            &[][..],
            &["--config"],
            &["--config", CONFIG],
            &["--private-extra"],
            &["--config", absolute, "--private-extra"],
            &["--config", absolute, "--config", absolute],
            &["--accept-ime-risk", "--config", absolute],
        ] {
            // 必须在解析参数时拒绝，不能靠后面的无效配置碰巧退出。
            assert!(rejected(home, mode, args, &trap).contains("windows-start-check --config"));
        }
    }
}

#[test]
fn missing_or_unsupported_lean_never_starts_maintenance() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    let trap = loopback_trap();
    let url = format!("http://{}", trap.local_addr().unwrap());
    let path = home.join(CONFIG);
    let missing = home.join("private-lean");
    for mode in MODES {
        let check = |config: &serde_json::Value| {
            fs::write(&path, config.to_string()).unwrap();
            let err = rejected(home, mode, &["--config", path.to_str().unwrap()], &trap);
            assert!(!err.contains("--config"));
            err
        };
        let mut config = json!({"server_url": url});
        let no_target = check(&config);
        assert!(no_target.contains("4.36.0"));
        for toolchains in [
            json!({"leanprover/lean4:v4.35.0": missing}),
            json!({
                "leanprover/lean4:v4.35.0": missing,
                "leanprover/lean4:v4.36.0": missing,
            }),
        ] {
            config["toolchains"] = toolchains;
            assert!(check(&config) == no_target);
        }
        config["toolchains"] = json!({"leanprover/lean4:v4.36.0": "private-relative"});
        assert!(check(&config).contains("JSON"));

        // 不配置更新地址，才会走到九项保护或缺失 Lean 的实际预检。
        config["toolchains"] = json!({"leanprover/lean4:v4.36.0": missing});
        let preflight = check(&config);
        assert!(preflight != no_target && !preflight.contains("JSON"));

        config["update_feed_url"] = json!(format!("{url}/private-feed"));
        assert!(check(&config).contains("自动更新"));
    }
}
