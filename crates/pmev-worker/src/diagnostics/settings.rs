//! 只核对配置和工具文件，不调用会运行沙箱或读取安装清单的启动流程。

use std::io;
use std::path::Path;

use crate::config::Config;

pub(super) struct Summary {
    pub text: String,
    pub files_found: bool,
}

pub(super) fn describe(bytes: &[u8]) -> Summary {
    describe_with(bytes, super::check_file)
}

fn file_note(result: io::Result<()>) -> &'static str {
    match result {
        Ok(()) => "已找到文件",
        Err(error) if error.kind() == io::ErrorKind::NotFound => "未找到文件，请核对安装位置和配置",
        Err(_) => "无法核查文件，请确认配置指向可安全读取的本地文件",
    }
}

fn describe_with(bytes: &[u8], check: impl Fn(&Path) -> io::Result<()>) -> Summary {
    let Ok(config) = Config::parse(bytes) else {
        return Summary {
            text: "配置无效，请对照安装说明核对文件格式、工具名称和路径。".into(),
            files_found: false,
        };
    };
    let preference = if config.yield_policy.when_active {
        "已开启"
    } else {
        "已关闭"
    };
    let mut lines = vec![format!(
        "配置可解析。Lean 工具链 {} 套，并发上限 {} 项。检测到电脑忙碌时暂缓接单的设置{preference}。",
        config.toolchains.len(),
        config.slots
    )];
    let mut files_found = !config.toolchains.is_empty();
    if let Some(mb) = config.max_memory_mb {
        lines.push(format!(
            "配置中所有任务合计最多使用 {mb} MiB 内存，实际额度还受可用内存限制。"
        ));
    }
    if config.toolchains.is_empty() {
        lines.push("未配置 Lean，请按安装说明填写 Lean 安装目录。".into());
    }
    // Config::parse 已限制两处版本为数字三段及可选的 -rc 数字后缀。
    for (name, root) in &config.toolchains {
        let version = name.strip_prefix("leanprover/lean4:v").unwrap_or("未知");
        let binary = root
            .join("bin")
            .join(if cfg!(windows) { "lean.exe" } else { "lean" });
        let result = check(&binary);
        files_found &= result.is_ok();
        let note = file_note(result);
        lines.push(format!("配置期望 Lean {version}，{note}。"));
    }
    if let Some(export) = &config.kproof_export {
        let result = check(&export.program);
        files_found &= result.is_ok();
        lines.push(format!(
            "证明导出工具的配置期望 Lean {}，{}。",
            export.lean_version,
            file_note(result)
        ));
        if !crate::fits_toolchains(export, &config) {
            files_found = false;
            lines.push("至少一套 Lean 与导出工具的配置版本不同，请核对两处设置。".into());
        }
    } else {
        lines.push("未单独指定证明导出工具，安装包可能自带，本次未核查。".into());
    }
    lines.push("未运行工具，实际版本和沙箱内能否运行均待确认。".into());
    Summary {
        text: lines.join("\n"),
        files_found,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn separates_configured_versions_without_exposing_paths_or_errors() {
        let root = Path::new(if cfg!(windows) {
            r"C:\private"
        } else {
            "/private"
        });
        let input = serde_json::json!({
            "server_url": "private",
            "toolchains": {
                "leanprover/lean4:v4.36.0": root,
                "leanprover/lean4:v4.37.0-rc1": root.join("missing")
            },
            "kproof_export": {
                "program": root.join("export"),
                "sha256": "a".repeat(64),
                "lean_version": "4.36.0"
            }
        });
        let report = describe_with(input.to_string().as_bytes(), |path| {
            if path == root.join("export") {
                Err(io::Error::other("private"))
            } else if path.starts_with(root.join("missing")) {
                Err(io::ErrorKind::NotFound.into())
            } else {
                let lean = if cfg!(windows) { "lean.exe" } else { "lean" };
                assert_eq!(path, root.join("bin").join(lean));
                Ok(())
            }
        });
        assert!(!report.files_found);
        let report = report.text;
        assert!(report.contains("4.36.0，已找到"));
        assert!(report.contains("4.37.0-rc1，未找到"));
        assert!(report.contains("无法核查"));
        assert!(report.contains("配置版本不同"));
        assert!(!report.contains("private"));
    }
}
