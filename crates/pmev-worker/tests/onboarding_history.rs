//! 用临时目录中的合成快照检查 diagnose 的历史解释，不启动工作循环或模拟网络。
#![cfg(any(windows, target_os = "linux"))]
#![forbid(unsafe_code)]

use serde_json::{json, Value};
use std::time::{SystemTime, UNIX_EPOCH};
use std::{fs, path::PathBuf, process::Command};

fn now_ms() -> u64 {
    let elapsed = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    elapsed.as_millis().try_into().unwrap()
}

fn snapshot(reason: &str, used: u8, free: u8) -> Value {
    json!({
        "worker_id": "private-history", "updated_at_ms": now_ms(),
        "draining": false, "trust_root_outdated": false,
        "trust_root_version": 1, "min_trust_root_version": 1,
        "slots": 2, "effective_slots": 2, "running_jobs": used,
        "sandbox_slots_free": free, "capacity_reason": reason,
        "capabilities": ["lean4:l1-draft", "lean4:l1", "lean4:l1-glue", "lean4:dag-module"]
    })
}

struct Home {
    root: tempfile::TempDir,
    status: PathBuf,
    config: PathBuf,
}

impl Home {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let (state, cfg) = if cfg!(windows) {
            ("pmev-worker/state", "pmev-worker/config")
        } else {
            (".local/state/pmev-worker", ".config/pmev-worker")
        };
        let status = root.path().join(state).join("status.json");
        let config = root.path().join(cfg).join("config.json");
        fs::create_dir_all(status.parent().unwrap()).unwrap();
        fs::create_dir_all(config.parent().unwrap()).unwrap();
        Self {
            root,
            status,
            config,
        }
    }

    fn show(&self, record: &Value) -> String {
        self.raw(&record.to_string())
    }

    fn raw(&self, record: &str) -> String {
        fs::write(&self.status, record).unwrap();
        self.read()
    }

    fn read(&self) -> String {
        let home = self.root.path();
        let files = || (fs::read(&self.status).unwrap(), fs::read(&self.config).ok());
        let before = files();
        let out = Command::new(env!("CARGO_BIN_EXE_pmev-worker"))
            .arg("diagnose")
            .current_dir(home)
            .env_clear()
            .env("HOME", home)
            .env("LOCALAPPDATA", home)
            .env("USERPROFILE", home)
            .output()
            .unwrap();
        assert!(out.status.success() && out.stderr.is_empty());
        assert!(files() == before);
        let report = std::str::from_utf8(&out.stdout).unwrap();
        assert!(report.contains("历史记录（归属未核实）"));
        assert!(report.contains("本机无法确认当前连接、账号授权和个人贡献"));
        assert!(!report.contains("在线") && !report.contains("断网"));
        assert!(!report.contains("private-history"));
        report.to_owned()
    }
}

#[test]
fn local_advice_does_not_trust_a_saved_qualification_message() {
    let h = Home::new();
    let mut record = snapshot("ok", 0, 2);
    record["onboarding_hint"] = json!("private: 已通过考核");
    let report = h.show(&record);
    assert!(report.contains("无法确认考核进度、草稿或正式接单资格"));
    assert!(!report.contains("private") && !report.contains("已通过考核"));
}

#[test]
fn memory_and_exclusivity_can_each_block_the_other_slot() {
    let h = Home::new();
    for (reason, free, hint) in [
        ("insufficient_memory", 0, "无法确认有足够的内存"),
        ("slots_busy", 0, "名额已满或已有任务需要独占"),
        ("ok", 1, "当时有接单余量"),
    ] {
        let report = h.show(&snapshot(reason, 1, free));
        assert!(report.contains(hint));
        assert!(report.contains(&format!("占用 1 项，可接 {free} 项")));
        assert_eq!(report.contains("当时有接单余量"), free > 0);
    }
}

#[test]
fn refreshing_a_snapshot_only_updates_historical_capacity() {
    let h = Home::new();
    let mut s = snapshot("ok", 0, 2);
    for (age_ms, recent) in [(300_000_u64, false), (2_000, true)] {
        s["updated_at_ms"] = json!(now_ms() - age_ms);
        let report = h.show(&s);
        assert!(report.contains(if recent {
            "近期记录"
        } else {
            "较早记录"
        }));
        assert_eq!(report.contains("记录空位 2 项"), !recent);
        assert_eq!(report.contains("可接 2 项"), recent);
        assert_eq!(report.contains("接单情况待确认"), !recent);
        assert_eq!(report.contains("当时有接单余量"), recent);
        assert!(report.contains("曾收到中心回复") && !report.contains("等候"));
    }
}

#[test]
fn invalid_record_times_do_not_establish_a_center_reply() {
    let h = Home::new();
    let mut s = snapshot("ok", 0, 2);
    for at in [now_ms() + 3_600_000, 0] {
        s["updated_at_ms"] = json!(at);
        let report = h.show(&s);
        assert!(report.contains("记录时间未知") && report.contains("接单情况待确认"));
        assert_eq!(report.contains("时间戳晚于本机时钟"), at != 0);
        assert!(!report.contains("曾收到中心回复") && !report.contains("等候"));
    }
    s["updated_at_ms"] = json!(now_ms());
    let fixed = h.show(&s);
    assert!(fixed.contains("近期记录") && fixed.contains("曾收到中心回复"));
}

#[test]
fn only_a_published_synthetic_failure_indicates_past_contact_trouble() {
    let h = Home::new();
    let mut s = snapshot("ok", 0, 2);
    s["updated_at_ms"] = json!(now_ms() - 300_000);
    let old = h.show(&s);
    let failure = snapshot("heartbeat_failed", 0, 0).to_string();
    let staged = h.status.with_extension("tmp");
    fs::write(&staged, &failure).unwrap();
    for report in [old, h.read()] {
        assert!(report.contains("较早记录") && report.contains("曾收到中心回复"));
        assert!(!report.contains("联系异常") && !report.contains("等候派单"));
    }
    assert!(fs::read_to_string(&staged).unwrap() == failure);
    fs::rename(staged, &h.status).unwrap();
    let published = h.read();
    assert!(published.contains("当时联系异常") && !published.contains("曾收到中心回复"));
}

#[test]
fn center_drain_and_release_keep_one_slot_occupied() {
    let h = Home::new();
    for (drain, reason, free) in [(true, "draining", 0), (false, "ok", 1)] {
        let mut s = snapshot(reason, 1, free);
        s["draining"] = json!(drain);
        let report = h.show(&s);
        assert!(report.contains(&format!("占用 1 项，可接 {free} 项。")));
        assert!(report.contains("这份记录表明程序曾收到中心回复。"));
        assert_eq!(report.contains("当时中心要求暂停接新任务"), drain);
        assert_eq!(report.contains("当时有接单余量"), !drain);
        assert!(!report.contains("等候派单"));
    }
}

#[test]
fn partial_formal_capabilities_leave_admission_unconfirmed() {
    let h = Home::new();
    let mut s = snapshot("no_capability", 0, 0);
    s["capabilities"] = json!([]);
    assert!(h.show(&s).contains("占用 0 项，可接 0 项"));
    s = snapshot("ok", 0, 2);
    s["capabilities"] = json!(["lean4:l1-draft", "lean4:l1", "lean4:l1-glue"]);
    let partial = h.show(&s);
    assert!(partial.contains("当时的验证能力待确认") && partial.contains("接单情况待确认"));
    assert!(partial.contains("记录写有“可接 2 项”，信息不完整"));
    assert!(!partial.contains("当时有接单余量") && !partial.contains("当时无法接单"));
    assert!(!partial.contains("曾收到中心回复") && !partial.contains("草稿和正式"));
    assert!(h
        .show(&snapshot("ok", 0, 2))
        .contains("占用 0 项，可接 2 项"));
}

#[test]
fn truncated_history_drops_previous_advice_until_replaced() {
    let h = Home::new();
    let s = snapshot("ok", 0, 2);
    let first = h.show(&s);
    assert!(first.contains("当时有接单余量") && first.contains("可接 2 项"));
    let broken = h.raw(s.to_string().strip_suffix('}').unwrap());
    assert!(broken.contains("记录无效，无法确认当时的接单情况"));
    assert!(!broken.contains("当时有接单余量") && !broken.contains("可接 2 项"));
    assert!(!broken.contains("曾收到中心回复") && !broken.contains("草稿和正式"));
    let restored = h.show(&snapshot("host_busy", 0, 0));
    assert!(restored.contains("让出电脑资源") && restored.contains("可接 0 项"));
    assert!(!restored.contains("记录无效") && !restored.contains("当时有接单余量"));
}

#[test]
fn replacing_default_config_does_not_reassign_old_work() {
    let h = Home::new();
    let s = snapshot("ok", 1, 1);
    for slots in [2, 1, 4] {
        let name = format!("private-config-{slots}");
        let cfg = json!({"server_url":"http://127.0.0.1", "display_name":name, "slots":slots});
        fs::write(&h.config, cfg.to_string()).unwrap();
        let report = if slots == 2 { h.show(&s) } else { h.read() };
        let (past, current) = report.split_once("本次检查的配置").unwrap();
        assert!(current.contains(&format!("并发上限 {slots} 项")));
        assert!(past.contains("占用 1 项，可接 1 项") && past.contains("程序曾收到中心回复"));
        assert!(past.contains("旧记录不能说明本次环境正常"));
        assert!(!report.contains("你的任务") && !report.contains("private-config-"));
    }
}
