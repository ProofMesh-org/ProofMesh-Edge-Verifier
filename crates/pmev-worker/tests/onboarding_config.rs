//! 默认安装目录的离线体检。工具文件仅为占位字节，不能证明工具能运行。
#![cfg(any(windows, target_os = "linux"))]
#![forbid(unsafe_code)]

use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::SystemTime;

const SERVER: &str = "http://127.0.0.1:1/private-center";

fn put(path: &Path) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, b"private-placeholder").unwrap();
}

// 仅比较本次临时目录中的文件和目录。断言失败时不打印路径或原始字节。
type Snapshot = BTreeMap<PathBuf, (Option<Vec<u8>>, SystemTime, bool)>;

fn snapshot(dir: &Path) -> Snapshot {
    let mut tree = Snapshot::new();
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let meta = fs::symlink_metadata(&path).unwrap();
        let bytes = if meta.is_dir() {
            tree.extend(snapshot(&path));
            None
        } else {
            assert!(meta.is_file());
            Some(fs::read(&path).unwrap())
        };
        let state = (
            bytes,
            meta.modified().unwrap(),
            meta.permissions().readonly(),
        );
        tree.insert(path, state);
    }
    tree
}

struct Setup(tempfile::TempDir);

impl Setup {
    fn new() -> Self {
        Self(tempfile::tempdir().unwrap())
    }

    fn root(&self) -> PathBuf {
        self.0.path().join("private-Lean 副本")
    }

    fn lean(&self) -> PathBuf {
        let name = if cfg!(windows) { "lean.exe" } else { "lean" };
        self.root().join("bin").join(name)
    }

    fn export(&self) -> PathBuf {
        self.0.path().join("private-export")
    }

    fn config(&self) -> Value {
        json!({"server_url": SERVER, "toolchains": {"leanprover/lean4:v4.36.0": self.root()}})
    }

    fn full(&self, version: &str) -> Value {
        let mut cfg = self.config();
        cfg["kproof_export"] = json!({
            "program": self.export(), "sha256": "a".repeat(64), "lean_version": version
        });
        cfg
    }

    fn report(&self, cfg: &Value) -> String {
        let dir = self.0.path().join(if cfg!(windows) {
            "pmev-worker/config"
        } else {
            ".config/pmev-worker"
        });
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("config.json"), cfg.to_string()).unwrap();
        self.reread()
    }

    fn reread(&self) -> String {
        let home = self.0.path();
        let before = snapshot(home);
        let vars = [
            "HOME",
            "USERPROFILE",
            "LOCALAPPDATA",
            "TEMP",
            "TMP",
            "TMPDIR",
        ];
        let out = Command::new(env!("CARGO_BIN_EXE_pmev-worker"))
            .arg("diagnose")
            .env_clear()
            .envs(vars.map(|name| (name, home)))
            .current_dir(home)
            .output()
            .unwrap();
        assert!(out.status.success() && out.stderr.is_empty());
        assert!(before == snapshot(home), "体检改变了临时目录");
        let text = std::str::from_utf8(&out.stdout).unwrap();
        assert!(
            !text.contains("private-") && !text.contains("127.0.0.1"),
            "配置标记外泄"
        );
        assert!(!text.contains(home.to_str().unwrap()));
        assert!(text.contains("本机无法确认当前连接、账号授权和个人贡献。"));
        let (_, rest) = text.split_once("\n本次检查的配置\n").unwrap();
        rest.split_once("\n\n本机资源\n").unwrap().0.to_owned()
    }
}

#[test]
fn unspecified_exporter_is_distinct_from_an_explicit_missing_file() {
    let f = Setup::new();
    put(&f.lean());
    let bundled = f.report(&f.config());
    assert!(bundled.contains("未单独指定证明导出工具，安装包可能自带，本次未核查"));
    let missing = f.report(&f.full("4.36.0"));
    assert!(missing
        .lines()
        .any(|s| s == "配置期望 Lean 4.36.0，已找到文件。"));
    assert!(missing.contains("证明导出工具的配置期望 Lean 4.36.0，未找到文件"));
    assert!(!missing.contains("安装包可能自带"));
}

#[test]
fn default_config_distinguishes_missing_server_from_unconfigured_lean() {
    let f = Setup::new();
    let invalid = f.report(&json!({}));
    assert!(invalid.contains("配置无效，请对照安装说明") && !invalid.contains("未配置 Lean"));
    let valid = f.report(&json!({"server_url": SERVER}));
    assert!(valid.contains("配置可解析。Lean 工具链 0 套，并发上限 1 项"));
    assert!(valid.contains("忙碌时暂缓接单的设置已开启"));
    assert!(valid.contains("未配置 Lean，请按安装说明填写 Lean 安装目录"));
    assert!(!valid.contains("未找到文件") && !valid.contains("无法核查文件"));
}

#[test]
fn only_the_configured_bin_tracks_lean_repair_and_removal() {
    let f = Setup::new();
    let lean = f.lean();
    put(&f.root().join(lean.file_name().unwrap()));
    fs::create_dir_all(lean.parent().unwrap()).unwrap();
    let missing = f.report(&f.config());
    assert!(missing.contains("配置期望 Lean 4.36.0，未找到文件，请核对安装位置和配置。"));
    assert!(!missing.contains("已找到文件"));
    put(&lean);
    let fixed = f.reread();
    assert!(fixed.contains("配置期望 Lean 4.36.0，已找到文件。"));
    assert!(!fixed.contains("核对安装位置和配置"));
    fs::remove_file(&lean).unwrap();
    assert!(f.reread() == missing);
}

#[test]
fn exporter_mismatch_only_compares_configured_versions() {
    let f = Setup::new();
    put(&f.lean());
    put(&f.export());
    for (version, mismatch) in [("4.35.0", true), ("4.36.0", false)] {
        let report = f.report(&f.full(version));
        let export = format!("证明导出工具的配置期望 Lean {version}，已找到文件。");
        assert!(report
            .lines()
            .any(|s| s == "配置期望 Lean 4.36.0，已找到文件。"));
        assert!(report.lines().any(|s| s == export.as_str()));
        assert_eq!(report.contains("配置版本不同"), mismatch);
        assert!(report.contains("未运行工具，实际版本和沙箱内能否运行均待确认。"));
        assert_eq!(report.matches("实际版本").count(), 1);
    }
}

#[test]
fn directory_at_lean_binary_path_is_unverifiable() {
    let f = Setup::new();
    fs::create_dir_all(f.lean()).unwrap();
    let report = f.report(&f.config());
    assert!(report.contains("配置期望 Lean 4.36.0，无法核查文件"));
    assert!(!report.contains("未找到文件") && !report.contains("已找到文件"));
}

#[test]
fn missing_rc_does_not_hide_the_next_lean_binary() {
    let f = Setup::new();
    put(&f.lean());
    let mut cfg = f.config();
    cfg["toolchains"]["leanprover/lean4:v4.35.0-rc1"] = json!(f.root().join("private-rc"));
    let report = f.report(&cfg);
    assert!(report.contains("Lean 工具链 2 套"));
    assert_eq!(report.matches("配置期望 Lean ").count(), 2);
    assert!(report.contains("配置期望 Lean 4.35.0-rc1，未找到文件"));
    assert!(report.contains("配置期望 Lean 4.36.0，已找到文件。"));
}

#[test]
fn nondefault_resource_preferences_survive_rereading() {
    let f = Setup::new();
    let mut cfg = f.config();
    cfg["slots"] = json!(3);
    cfg["max_memory_mb"] = json!(5248);
    cfg["yield"] = json!({"when_active": false});
    let report = f.report(&cfg);
    assert!(report.contains("并发上限 3 项。检测到电脑忙碌时暂缓接单的设置已关闭。"));
    assert!(report.contains("所有任务合计最多使用 5248 MiB 内存，实际额度还受可用内存限制。"));
    assert!(f.reread() == report, "复读时配置摘要发生变化");
}

#[test]
fn private_config_markers_do_not_change_diagnostic_summaries() {
    let f = Setup::new();
    let [a, b] = ["a", "longer-乙"].map(|tag| {
        let mut cfg = f.config();
        cfg["display_name"] = json!(format!("private-name-{tag}"));
        let valid = f.report(&cfg);
        cfg[format!("private-field-{tag}")] = json!(format!("private-value-{tag}"));
        let invalid = f.report(&cfg);
        assert!(valid.contains("配置可解析") && invalid.contains("配置无效"));
        (valid, invalid)
    });
    assert!(a == b, "更换隐私标记后配置摘要发生变化");
}
