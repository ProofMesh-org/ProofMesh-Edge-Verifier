//! 只读的本机体检，不使用运行时缓存、升级器或凭据。
mod advice;
mod history;
#[cfg(target_os = "linux")]
mod linux;
mod machine;
mod settings;

use crate::config::Dirs;
#[cfg(target_os = "linux")]
use linux::{available_bytes, open_local};
#[cfg(windows)]
use pmev_sandbox::windows_diagnostic::{available_bytes, open_local};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

#[cfg(not(any(windows, target_os = "linux")))]
fn open_local(_: &Path) -> io::Result<std::fs::File> {
    Err(io::ErrorKind::Unsupported.into())
}

#[cfg(not(any(windows, target_os = "linux")))]
fn available_bytes(_: &Path) -> io::Result<u64> {
    Err(io::ErrorKind::Unsupported.into())
}

fn check_file(path: &Path) -> io::Result<()> {
    if path
        .file_name()
        .is_none_or(|s| s.eq_ignore_ascii_case("token") || s.eq_ignore_ascii_case("token.new"))
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    open_local(path).map(drop)
}

fn read_json(path: &Path) -> Result<Vec<u8>, &'static str> {
    const LIMIT: u64 = 256 * 1024;
    if !path.is_absolute()
        || !path
            .extension()
            .is_some_and(|s| s.eq_ignore_ascii_case("json"))
    {
        return Err("无法读取。请指定本地 .json 文件的绝对路径。");
    }
    let file = open_local(path).map_err(|err| match err.kind() {
        io::ErrorKind::NotFound => "未找到文件。请核对当前运行账号和目录。",
        _ => "无法读取。请核对文件权限，或确认文件位于可安全检查的本地目录。",
    })?;
    let mut bytes = Vec::new();
    file.take(LIMIT + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "无法读取。请稍后重试。")?;
    if bytes.len() as u64 > LIMIT {
        return Err("超过大小限制（256 KiB），已跳过。");
    }
    Ok(bytes)
}

pub(super) fn run(explicit: Option<&Path>) -> crate::Outcome {
    let dirs = Dirs::from_env(|name| std::env::var_os(name).map(PathBuf::from));
    let default = dirs.as_ref().map(|d| d.config.join("config.json"));
    let no_home = "无法确定用户目录，请确认使用了运行矿机的账号。";
    let settings::Summary {
        text: config,
        files_found,
    } = explicit
        .or(default.as_deref())
        .ok_or(no_home)
        .and_then(read_json)
        .map_or_else(
            |reason| settings::Summary {
                text: reason.into(),
                files_found: false,
            },
            |bytes| settings::describe(&bytes),
        );
    #[cfg(windows)]
    let (job_report, allow_wait) = match crate::windows_job_check::checked_sandbox() {
        Ok(_) => (
            "空 Job 的九项界面保护和资源限制检查通过。还需确认后台能否在隔离环境中运行 Lean。"
                .to_owned(),
            true,
        ),
        Err(failure) => (
            format!("{}。请用运行矿机的普通账号核对这一步。", failure.message()),
            false,
        ),
    };
    #[cfg(not(windows))]
    let allow_wait = true;
    let history = if explicit.is_some() {
        "已指定配置，不沿用默认目录的历史记录。".to_owned()
    } else {
        dirs.as_ref()
            .ok_or(no_home)
            .and_then(|d| read_json(&d.state.join("status.json")))
            .map_or_else(str::to_owned, |bytes| {
                history::describe(
                    &bytes,
                    crate::client::system_now_ms(),
                    files_found,
                    allow_wait,
                )
            })
    };
    let machine = machine::describe(dirs.as_ref());
    #[cfg(windows)]
    let isolation = format!(
        "\n\nWindows 任务隔离（本次检查）\n本次体检按默认启动要求检查，无法判断其他进程的接单状态。\n{job_report}"
    );
    #[cfg(not(windows))]
    let isolation = "";
    writeln!(io::stdout().lock(),
        "PMEV 矿机体检  v{}（离线，只读）{isolation}\n\n历史记录（归属未核实）\n{history}\n本机无法确认当前连接、账号授权和个人贡献。\n\n本次检查的配置\n{config}\n\n本机资源\n{machine}",
        env!("CARGO_PKG_VERSION"))
        .map_err(|_| "无法输出体检报告".to_owned())
}
