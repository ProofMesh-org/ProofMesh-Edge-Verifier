//! Windows 换版的第二步。与安装器仅接受相同的一行成功标记。

use std::fs::File;
use std::io::{Read, Seek};
use std::path::Path;

use super::{io_err, Result, UpdateError, Updater};
use crate::windows_job_check::SUCCESS;

const LIMIT: u64 = 4096;
const IME_REJECTED: &str = "pmev-worker: PMEV_WINDOWS_JOB_ERROR_V1 job_ime_unavailable 87";

#[cfg(test)]
pub(super) type TestProcess = fn(
    &Path,
    &[std::ffi::OsString],
    &File,
    Option<&File>,
) -> Option<Result<std::process::ExitStatus>>;

struct Reply {
    code: Option<i32>,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

pub(super) fn check(updater: &Updater, candidate: &Path) -> Result<()> {
    let reply = read(updater, candidate).map_err(|_| {
        UpdateError::SelfCheckFailed("Windows 隔离检查超时或结果无法读取，已保留原程序".into())
    })?;
    verify(reply)
}

fn read(updater: &Updater, candidate: &Path) -> Result<Reply> {
    // 两路输出分别用临时句柄接收。读取不等管道关闭，不把程序输出带入错误信息。
    let file =
        || tempfile::tempfile_in(&updater.config.state_dir).map_err(io_err("create check file"));
    let (out, err) = (file()?, file()?);
    let status = updater.run_check(candidate, &["windows-job-check".into()], &out, Some(&err))?;
    Ok(Reply {
        code: status.code(),
        stdout: bounded(out)?,
        stderr: bounded(err)?,
    })
}

fn bounded(mut file: File) -> Result<Vec<u8>> {
    file.rewind().map_err(io_err("rewind check file"))?;
    let mut bytes = Vec::new();
    file.take(LIMIT + 1)
        .read_to_end(&mut bytes)
        .map_err(io_err("read check file"))?;
    if bytes.len() as u64 > LIMIT {
        return Err(UpdateError::SelfCheckFailed(
            "Windows 隔离检查输出过长，已停止换版".into(),
        ));
    }
    Ok(bytes)
}

fn exact_line(bytes: &[u8], expected: &str) -> bool {
    bytes
        .strip_suffix(b"\r\n")
        .or_else(|| bytes.strip_suffix(b"\n"))
        == Some(expected.as_bytes())
}

fn verify(reply: Reply) -> Result<()> {
    if reply.code == Some(0) && reply.stderr.is_empty() && exact_line(&reply.stdout, SUCCESS) {
        return Ok(());
    }
    let message = if reply.code == Some(1)
        && reply.stdout.is_empty()
        && exact_line(&reply.stderr, IME_REJECTED)
    {
        "新版所需的输入法（IME）保护被 Windows 拒绝（系统错误码 87），已保留原程序"
    } else {
        "新版未通过 Windows 隔离检查或未提供有效结果，已保留原程序"
    };
    Err(UpdateError::SelfCheckFailed(message.into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn output_limit_checks_the_first_excess_byte_and_rewinds() {
        use std::io::Write;
        for len in [0, 4095, 4096, 4097, 8192] {
            let mut file = tempfile::tempfile().unwrap();
            let bytes = vec![b'x'; len];
            file.write_all(&bytes).unwrap();
            let result = bounded(file);
            if len <= 4096 {
                assert_eq!(result.unwrap(), bytes);
            } else {
                assert!(result.is_err());
            }
        }
    }

    fn check(code: Option<i32>, out: &str, err: &str) -> Result<()> {
        verify(Reply {
            code,
            stdout: out.as_bytes().to_vec(),
            stderr: err.as_bytes().to_vec(),
        })
    }

    #[test]
    fn only_one_success_line_with_zero_exit_and_empty_stderr_can_replace() {
        for end in ["\n", "\r\n"] {
            let line = format!("{SUCCESS}{end}");
            check(Some(0), &line, "").unwrap();
            for status in [Some(1), Some(87), None] {
                assert!(check(status, &line, "").is_err());
            }
            for out in [
                "",
                SUCCESS,
                "PMEV_WINDOWS_JOB_OK_V1\n\n",
                " PMEV_WINDOWS_JOB_OK_V1\n",
                "PMEV_WINDOWS_JOB_OK_V1\nprivate",
                "PMEV_WINDOWS_JOB_OK_V1\r\r\n",
            ] {
                assert!(check(Some(0), out, "").is_err());
            }
            assert!(check(Some(0), &line, "private").is_err());
            assert!(check(Some(0), "", &line).is_err());
        }
    }

    #[test]
    fn only_exact_ime_failure_names_ime_and_no_output_is_echoed() {
        for end in ["\n", "\r\n"] {
            let line = format!("{IME_REJECTED}{end}");
            let reason = check(Some(1), "", &line).unwrap_err().to_string();
            assert!(
                reason.contains("输入法") && reason.contains("87") && reason.contains("保留原程序")
            );
            for (status, out, err) in [
                (Some(1), "private", line.as_str()),
                (Some(0), "", line.as_str()),
                (Some(2), "", line.as_str()),
                (None, "", line.as_str()),
                (
                    Some(1),
                    "",
                    "pmev-worker: PMEV_WINDOWS_JOB_ERROR_V1 job_ui_set 87\n",
                ),
                (
                    Some(1),
                    "",
                    "pmev-worker: PMEV_WINDOWS_JOB_ERROR_V1 job_ime_unavailable 5\n",
                ),
                (
                    Some(1),
                    "",
                    "pmev-worker: PMEV_WINDOWS_JOB_ERROR_V1 job_ime_unavailable 87\nprivate",
                ),
            ] {
                let message = check(status, out, err).unwrap_err().to_string();
                assert!(
                    message.contains("保留原程序")
                        && !message.contains("输入法")
                        && !message.contains("private")
                );
            }
        }
    }
}
