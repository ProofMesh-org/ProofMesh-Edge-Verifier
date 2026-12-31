//! 只用临时用户目录、回环 HTTP 和合成设备响应。运行真实 CLI，不接触 GitHub。
#![cfg(any(windows, target_os = "linux"))]
#![forbid(unsafe_code)]

use pmev_contract::edge_v2::edge_worker_id;
use serde_json::{json, Value};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const START: &str = "/auth/github/device/start";
const POLL: &str = "/auth/github/device/poll";
const ME: &str = "/edge/v2/me";

fn secret() -> String {
    format!("pmt_{}", "T".repeat(43))
}
fn handle() -> String {
    "H".repeat(43)
}
fn start() -> Value {
    json!({"device_code":handle(),"user_code":"ABCD-1234","interval":1,"expires_in":30})
}
fn approved() -> Value {
    json!({"status":"approved","member_id":"one","issued":{"draft_verifier":{
        "member_id":"one","role":"draft_verifier","token":secret(),"token_id":"pat_0123456789ab"
    }}})
}

struct Home {
    root: tempfile::TempDir,
    config: PathBuf,
    listener: TcpListener,
}

impl Home {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let config = root.path().join(if cfg!(windows) {
            "pmev-worker/config"
        } else {
            ".config/pmev-worker"
        });
        fs::create_dir_all(&config).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let server = format!("http://{}/test/", listener.local_addr().unwrap());
        fs::write(
            config.join("config.json"),
            json!({"server_url":server}).to_string(),
        )
        .unwrap();
        Self {
            root,
            config,
            listener,
        }
    }

    fn command(&self, cmd: &str) -> Command {
        let home = self.root.path();
        let mut worker = Command::new(env!("CARGO_BIN_EXE_pmev-worker"));
        worker
            .arg(cmd)
            .env_clear()
            .env("HOME", home)
            .env("LOCALAPPDATA", home)
            .env("USERPROFILE", home)
            .current_dir(home)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(windows)]
        worker.env("SystemRoot", std::env::var_os("SystemRoot").unwrap());
        worker
    }

    // status == 0 模拟主站已消费句柄却在回复前断开连接。
    fn run(&self, cmd: &str, ok: bool, steps: &[(&str, u16, Value)]) -> String {
        let mut child = self.command(cmd).spawn().unwrap();
        let since = Instant::now();
        let mut seen = 0;
        loop {
            assert!(since.elapsed() < Duration::from_secs(20));
            if child.try_wait().unwrap().is_some() {
                break;
            }
            let Ok((mut stream, _)) = self.listener.accept() else {
                std::thread::sleep(Duration::from_millis(10));
                continue;
            };
            stream.set_nonblocking(false).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let (path, status, response) = &steps[seen];
            seen += 1;
            let mut reader = BufReader::new(&stream);
            let mut lines = reader.by_ref().lines();
            let first = lines.next().unwrap().unwrap();
            assert!(first.starts_with(&format!("POST /test{path} ")));
            let mut length = 0;
            let mut auth = false;
            for line in lines {
                let line = line.unwrap();
                if line.is_empty() {
                    break;
                }
                let (key, value) = line.split_once(':').unwrap();
                if key.eq_ignore_ascii_case("content-length") {
                    length = value.trim().parse().unwrap();
                }
                if key.eq_ignore_ascii_case("authorization") {
                    assert!(!auth && value.trim() == format!("Bearer {}", secret()));
                    auth = true;
                }
            }
            assert_eq!(auth, *path == ME);
            let mut bytes = vec![0; length];
            reader.read_exact(&mut bytes).unwrap();
            let input: Value = serde_json::from_slice(&bytes).unwrap();
            match *path {
                START => {
                    assert_eq!(input, json!({"roles":["draft_verifier"]}));
                    let competing = self.command("enroll").output().unwrap();
                    assert!(!competing.status.success());
                    assert!(String::from_utf8(competing.stderr)
                        .unwrap()
                        .contains("登记锁"));
                }
                POLL => assert!(input == json!({"device_code":handle()})),
                ME => assert_eq!(input, json!({})),
                _ => unreachable!(),
            }
            if *status == 0 {
                continue;
            }
            let body = response.to_string();
            let redirect = if *status == 307 {
                "Location: /private\r\n"
            } else {
                ""
            };
            write!(stream, "HTTP/1.1 {status} Test\r\nContent-Length: {}\r\n{redirect}Connection: close\r\n\r\n{body}", body.len()).unwrap();
        }
        let result = child.wait_with_output().unwrap();
        match (cmd, ok) {
            ("progress", true) => assert!(result.stderr.is_empty()),
            ("progress", false) => assert!(result.stdout.is_empty()),
            _ => {}
        }
        let output = String::from_utf8([result.stdout, result.stderr].concat()).unwrap();
        assert!(
            !output.contains("pmt_")
                && !output.contains(&handle())
                && !output.contains("private-response")
        );
        assert_eq!(result.status.success(), ok, "{output}");
        assert_eq!(seen, steps.len());
        output
    }
}

#[test]
fn single_draft_login_then_read_only_progress_and_no_overwrite() {
    let home = Home::new();
    let since = Instant::now();
    let log = home.run(
        "login",
        true,
        &[
            (START, 200, start()),
            (POLL, 200, json!({"status":"authorization_pending"})),
            (POLL, 200, approved()),
        ],
    );
    assert!(since.elapsed() >= Duration::from_secs(2));
    assert!(log.contains("https://github.com/login/device") && log.contains("ABCD-1234"));
    let token = home.config.join("token");
    assert!(fs::read_to_string(&token).unwrap() == secret());
    for cmd in ["login", "enroll"] {
        assert!(home.run(cmd, false, &[]).contains("已有本地身份"));
    }
    let mut data = json!({"worker_id":edge_worker_id(&secret()),"member_id":"private-response",
         "trusted":false,"draft_state":"ready","formal_state":"testing"});
    let shown = home.run("progress", true, &[(ME, 200, data.clone())]);
    assert!(shown.contains("草稿验证具备资格") && shown.contains("受限正式计算考核中"));
    assert!(shown.contains("中心考核记录") && shown.contains("实时复核"));
    data["worker_id"] = json!("other");
    for (code, reply) in [
        (200, data),
        (404, json!({})),
        (503, json!("private-response")),
        (401, json!({})),
    ] {
        assert!(home
            .run("progress", false, &[(ME, code, reply)])
            .contains("资格未知"));
    }
    assert!(fs::read_to_string(token).unwrap() == secret());
    let another = format!("http://{}/other", home.listener.local_addr().unwrap());
    fs::write(
        home.config.join("config.json"),
        json!({"server_url":another}).to_string(),
    )
    .unwrap();
    for command in ["progress", "start"] {
        assert!(home.run(command, false, &[]).contains("站点不匹配"));
    }
    let site = home.config.join("token.site");
    assert!(!fs::read_to_string(&site).unwrap().contains("pmt_"));
    fs::write(&site, "").unwrap();
    assert!(home.run("progress", false, &[]).contains("站点不匹配"));
}

#[test]
fn progress_memory_wait_cli() {
    let home = Home::new();
    home.run(
        "login",
        true,
        &[(START, 200, start()), (POLL, 200, approved())],
    );
    let mut reply = json!({
        "worker_id": edge_worker_id(&secret()), "member_id": "private-response", "trusted": false,
        "draft_state": "waiting", "draft_exam_passed": true, "formal_state": "disabled",
        "draft_memory_wait": {"reason": "insufficient_memory", "budget_mb": 1822, "required_mb": 2048}
    });
    let shown = home.run("progress", true, &[(ME, 200, reply.clone())]);
    let (status, hint) = shown
        .split_once("按矿机上次报到的数据估算，")
        .expect("missing draft memory estimate");
    assert!(status.contains("草稿验证考核已通过，接单条件待确认，受限正式计算未启用"));
    assert!(
        hint.contains("草稿验证每题可用内存 1822 MiB，本次检查需要 2048 MiB，额度还差 226 MiB。")
    );

    let mut broken = reply.clone();
    broken["draft_memory_wait"]["budget_mb"] = json!("1822");
    let fallback = home.run("progress", true, &[(ME, 200, broken)]);
    assert_eq!(fallback.trim_end(), status.trim_end());

    reply["worker_id"] = json!("other");
    let error = home.run("progress", false, &[(ME, 200, reply)]);
    assert_eq!(error.trim_end(), "pmev-worker: 中心身份不匹配，资格未知");
}

#[test]
fn loss_or_denial_does_not_retry_or_enroll() {
    for code in [0, 403, 409, 503] {
        let home = Home::new();
        let log = home.run(
            "login",
            false,
            &[
                (START, 200, start()),
                (POLL, code, json!("private-response")),
            ],
        );
        assert!(log.contains(if code == 403 {
            "未批准"
        } else {
            "无法确认签发结果"
        }));
        assert!(!home.config.join("token").exists());
    }
}

#[test]
fn orphaned_site_marker_blocks_issuance_but_an_old_unbound_identity_still_works() {
    let home = Home::new();
    let marker = home.config.join("token.site");
    fs::write(&marker, "private-response").unwrap();
    for command in ["login", "enroll"] {
        assert!(home.run(command, false, &[]).contains("撤销遗留令牌"));
    }
    fs::remove_file(marker).unwrap();
    let mut enroll = home
        .command("enroll")
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    enroll
        .stdin
        .take()
        .unwrap()
        .write_all(secret().as_bytes())
        .unwrap();
    assert!(enroll.wait_with_output().unwrap().status.success());
    let state = json!({"worker_id":edge_worker_id(&secret()),"member_id":"private-response",
         "trusted":true,"draft_state":"disabled","formal_state":"disabled"});
    let text = home.run("progress", true, &[(ME, 200, state)]);
    assert!(text.contains("可信验证身份") && !text.contains("可信验证未启用"));
}

#[test]
fn slow_down_can_exhaust_the_remaining_window() {
    let home = Home::new();
    let mut input = start();
    input["expires_in"] = json!(6);
    let log = home.run(
        "login",
        false,
        &[
            (START, 200, input),
            (POLL, 200, json!({"status":"slow_down"})),
        ],
    );
    assert!(log.contains("过期"));
    assert!(!home.config.join("token").exists());
}

#[test]
fn bad_account_role_and_extra_grants_are_rejected() {
    for field in ["member_id", "role", "token_id", "token", "extra"] {
        let mut data = approved();
        if field == "extra" {
            data["issued"]["trusted_verifier"] = json!({});
        } else {
            data["issued"]["draft_verifier"][field] = json!("private-response");
        }
        let home = Home::new();
        home.run("login", false, &[(START, 200, start()), (POLL, 200, data)]);
        assert!(!home.config.join("token").exists());
    }
}

#[test]
fn existing_env_bad_code_oversized_response_and_redirect_never_poll() {
    let home = Home::new();
    for cmd in ["login", "enroll"] {
        let out = home
            .command(cmd)
            .env("PMEV_WORKER_TOKEN", secret())
            .output()
            .unwrap();
        assert!(!out.status.success());
        let message = String::from_utf8(out.stderr).unwrap();
        assert!(message.contains("环境变量") && !message.contains("pmt_"));
    }
    let mut bad = start();
    bad["user_code"] = json!("private-response\n");
    for (code, reply) in [
        (200, bad),
        (307, start()),
        (200, json!("x".repeat(5000))),
        (404, json!({})),
    ] {
        home.run("login", false, &[(START, code, reply)]);
    }
    assert!(!home.config.join("token").exists());
}

#[test]
fn heartbeat_snapshot_is_never_live_authorization_or_a_token_dump() {
    let home = Home::new();
    let state = home.root.path().join(if cfg!(windows) {
        "pmev-worker/state"
    } else {
        ".local/state/pmev-worker"
    });
    fs::create_dir_all(&state).unwrap();
    let file = state.join("status.json");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    for timestamp in [1, now, u64::MAX] {
        fs::write(
            &file,
            json!({"updated_at_ms":timestamp,"sandbox_slots_free":1}).to_string(),
        )
        .unwrap();
        let result = home.run("status", true, &[]);
        assert!(result.contains("当前连接和资格待确认") && !result.contains("在线"));
    }
    fs::write(&file, json!({"unknown":secret()}).to_string()).unwrap();
    home.run("status", false, &[]);
}

#[test]
fn trust_root_filter_uses_real_validation_and_rejects_config_fields() {
    let home = Home::new();
    let key = ed25519_dalek::SigningKey::from_bytes(&[1; 32]).verifying_key();
    let root = json!({"version":1,"base_keys":[hex::encode(key.to_bytes())],"base_threshold":1,"extension_threshold":1});
    for bad in ["", "p2p", "base_threshold"] {
        let mut input = root.clone();
        if !bad.is_empty() {
            input[bad] = json!(2);
        }
        let mut child = home
            .command("check-trust-root")
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.to_string().as_bytes())
            .unwrap();
        let result = child.wait_with_output().unwrap();
        assert_eq!(result.status.success(), bad.is_empty());
        if bad.is_empty() {
            let data: Value = serde_json::from_slice(&result.stdout).unwrap();
            assert_eq!(data["base_keys"], root["base_keys"]);
        } else {
            assert!(result.stdout.is_empty());
        }
    }
}
