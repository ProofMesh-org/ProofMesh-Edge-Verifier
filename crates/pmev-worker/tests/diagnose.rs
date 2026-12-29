//! 仅使用临时用户目录和虚构数据，直接验证用户看到的命令输出。
#![cfg(any(windows, target_os = "linux"))]
#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::json;

fn run(home: &Path, args: &[&str]) -> String {
    let result = Command::new(env!("CARGO_BIN_EXE_pmev-worker"))
        .args(args)
        .current_dir(home)
        .env("HOME", home)
        .env("LOCALAPPDATA", home)
        .env("USERPROFILE", home)
        .env("PMEV_WORKER_TOKEN", "pmt_do-not-print-token")
        .env_remove("PMEV_R2_UPLOAD_ENDPOINT")
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(0));
    assert!(result.stderr.is_empty());
    let text = String::from_utf8(result.stdout).unwrap();
    assert!(!text.contains("do-not-print"));
    assert!(!text.contains(home.to_str().unwrap()));
    text
}

fn history(home: &Path, capabilities: &[&str]) -> PathBuf {
    let dir = home.join(if cfg!(windows) {
        "pmev-worker/state"
    } else {
        ".local/state/pmev-worker"
    });
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("status.json");
    let available = !capabilities.is_empty();
    let status = json!({
        "worker_id": "do-not-print-worker",
        "updated_at_ms": SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis(),
        "draining": false, "trust_root_outdated": false,
        "trust_root_version": 1, "min_trust_root_version": 1,
        "slots": 2, "effective_slots": 2,
        "running_jobs": u8::from(available), "sandbox_slots_free": u8::from(available),
        "capacity_reason": if available { "ok" } else { "no_capability" },
        "capabilities": capabilities,
    });
    fs::write(&path, status.to_string()).unwrap();
    path
}

#[test]
fn empty_home_stays_empty_and_self_check_keeps_its_protocol() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path();
    assert_eq!(
        run(home, &["self-check"]),
        concat!(
            "pmev-worker ",
            env!("CARGO_PKG_VERSION"),
            " self-check ok\n"
        )
    );
    let report = run(home, &["diagnose"]);
    assert!(report.contains("PMEV 矿机体检"));
    assert!(report.contains("未找到"));
    assert!(report.contains("无法确认"));
    assert!(fs::read_dir(home).unwrap().next().is_none());
}

#[test]
fn historical_capabilities_remain_distinct_and_read_only() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path();
    let draft = "lean4:l1-draft";
    let full = [draft, "lean4:l1", "lean4:l1-glue", "lean4:dag-module"];
    for (caps, expected) in [
        (&full[..], "草稿和正式"),
        (&full[..1], "仅草稿"),
        (&full[..0], "未报告可用验证环境"),
    ] {
        let path = history(home, caps);
        let before = fs::read(&path).unwrap();
        let report = run(home, &["diagnose"]);
        for phrase in ["历史记录", "归属未核实", "近期记录", "个人贡献", expected]
        {
            assert!(report.contains(phrase), "缺少 {phrase}");
        }
        assert_eq!(report.contains("草稿和正式"), caps.len() == full.len());
        assert_eq!(report.contains("仅草稿"), caps.len() == 1);
        assert_eq!(report.contains("当时有接单余量"), !caps.is_empty());
        if caps.is_empty() {
            assert!(report.contains("无法接单"));
        } else {
            assert!(report.contains("占用 1 项") && report.contains("可接 1 项"));
        }
        assert_eq!(fs::read(&path).unwrap(), before);
    }
}

#[test]
fn explicit_config_never_inherits_default_history_or_echoes_input() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path();
    history(home, &["lean4:l1-draft"]);
    assert!(run(home, &["diagnose"]).contains("仅草稿"));
    let path = home.join("do-not-print-path.json");
    let args = ["diagnose", "--config", path.to_str().unwrap()];
    let missing = run(home, &args);
    assert!(missing.contains("已指定配置") && missing.contains("未找到"));
    assert!(!missing.contains("仅草稿"));
    assert!(!path.try_exists().unwrap());
    let valid = r#"{"server_url":"https://do-not-print.invalid","display_name":"do-not-print"}"#;
    let invalid = r#"{"do-not-print-field":"do-not-print-value"}"#;
    for (input, expected) in [(valid, "配置可解析"), (invalid, "配置无效")] {
        fs::write(&path, input).unwrap();
        let report = run(home, &args);
        assert!(report.contains("已指定配置") && report.contains(expected));
        for phrase in ["仅草稿", "占用 1 项", "可接 1 项", "当时有接单余量"] {
            assert!(!report.contains(phrase), "混入默认记录 {phrase}");
        }
        assert_eq!(fs::read_to_string(&path).unwrap(), input);
    }
}

#[test]
fn bound_file_size_and_reject_aliases_without_echoing_private_data() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path();
    let path = home.join("do-not-print.json");
    let args = ["diagnose", "--config", path.to_str().unwrap()];
    let mut data = br#"{"server_url":"https://example.invalid"}"#.to_vec();
    data.resize(256 * 1024, b' ');
    fs::write(&path, &data).unwrap();
    assert!(run(home, &args).contains("配置可解析"));
    data.push(b' ');
    fs::write(&path, &data).unwrap();
    assert!(run(home, &args).contains("超过大小限制"));
    let fake_token = home.join("token");
    fs::hard_link(&path, &fake_token).unwrap();
    assert!(run(home, &args).contains("无法读取"));
    assert!(run(
        home,
        &["diagnose", "--config", fake_token.to_str().unwrap()]
    )
    .contains("无法读取"));
    assert_eq!(fs::read(path).unwrap(), data);
}

#[test]
fn old_status_retains_its_json_while_diagnose_does_not_reprint_it() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path();
    let path = history(home, &["lean4:l1-draft"]);
    let input = serde_json::json!({"running_jobs":0,"future_field":"private-field"});
    fs::write(&path, input.to_string()).unwrap();
    let old = run(home, &["status"]);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&old).unwrap(),
        input
    );
    let report = run(home, &["diagnose"]);
    assert!(!report.contains("private-field"));
    assert!(!report.contains("当时有接单余量"));
}

#[test]
fn invalid_arguments_fail_without_repeating_them() {
    use std::ffi::OsString;
    #[cfg(target_os = "linux")]
    let bad = {
        use std::os::unix::ffi::OsStringExt;
        OsString::from_vec(b"private-\xff".to_vec())
    };
    #[cfg(windows)]
    let bad = {
        use std::os::windows::ffi::OsStringExt;
        let mut units: Vec<u16> = "private-".encode_utf16().collect();
        units.push(0xd800);
        OsString::from_wide(&units)
    };
    let temp = tempfile::tempdir().unwrap();
    for args in [
        vec![OsString::from("private-extra")],
        vec![OsString::from("--config"), bad],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_pmev-worker"))
            .arg("diagnose")
            .args(args)
            .env("HOME", temp.path())
            .env("LOCALAPPDATA", temp.path())
            .env_remove("PMEV_WORKER_TOKEN")
            .current_dir(temp.path())
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        let errors = String::from_utf8(output.stderr).unwrap();
        assert!(!errors.is_empty() && !errors.contains("private-"));
    }
}
