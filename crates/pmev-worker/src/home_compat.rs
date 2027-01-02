//! 单次离线检查。这里只能运行内置的版本检查和求和，不能向接单流程提供执行器。

use std::fs::File;
use std::os::windows::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use pmev_sandbox::limits::{ExecSpec, Limits, MIB};
use pmev_sandbox::outcome::{ExecReport, SandboxError, Termination};
use pmev_sandbox::windows_diagnostic::{available_bytes, open_local};
use pmev_sandbox::windows_job::HomeUiSupport;

use crate::host::{Sandbox, SandboxRunner};
use crate::lean_engine::{simplified, Toolchain};
use crate::{windows_job_check, Outcome};

#[cfg(test)]
mod tests;

fn checked() -> Result<(Sandbox, HomeUiSupport), String> {
    windows_job_check::home_check().map_err(|failure| failure.message())
}

pub(super) fn check() -> Outcome {
    let (_, support) = checked()?;
    println!("{}", check_message(support)?);
    Ok(())
}

fn check_message(support: HomeUiSupport) -> Result<&'static str, String> {
    match support {
        HomeUiSupport::Full => Ok(
            "本次空 Job 的九项界面保护和资源限制检查通过。尚未运行 Lean，不能据此确认接单能力。",
        ),
        HomeUiSupport::ImeUnavailable => Err(
            "本次空 Job 检查发现 Windows 拒绝了输入法（IME）保护（job_ime_unavailable，系统错误码 87）。受限进程可能加载输入法模块，存在额外风险，默认启动不能接单。".into(),
        ),
    }
}

struct HomeRunner<'a> {
    sandbox: &'a Sandbox,
    support: HomeUiSupport,
    // 仅严格预检保留这个标志。工具链会将失败报告转换为字符串，不从字符串猜测退出码。
    init_failed: Option<&'a AtomicBool>,
}

fn observe_init_failure(flag: Option<&AtomicBool>, termination: Termination) {
    const STATUS_DLL_INIT_FAILED: i32 = 0xC000_0142_u32 as i32;
    if let (Some(flag), Termination::Exited(STATUS_DLL_INIT_FAILED)) = (flag, termination) {
        flag.store(true, Ordering::Relaxed);
    }
}

impl SandboxRunner for HomeRunner<'_> {
    fn run(
        &self,
        spec: &ExecSpec,
        limits: &Limits,
        cancel: &AtomicBool,
    ) -> Result<ExecReport, SandboxError> {
        let report = self
            .sandbox
            .run_home_lean(spec, limits, cancel, self.support)?;
        observe_init_failure(self.init_failed, report.termination);
        // 版本检查只读取输出开头，须在交给它之前排除截断及资源触顶。
        if !complete(&report) {
            return Err(SandboxError::invalid("incomplete offline Lean check"));
        }
        Ok(report)
    }
}

fn complete(report: &ExecReport) -> bool {
    report.success()
        && report.process_limit_hits == 0
        && !report.scratch_exhausted
        && !report.stdout.truncated
        && !report.stderr.truncated
        && report.outputs.is_empty()
}

struct LocalLean {
    toolchain: Toolchain,
    scratch: tempfile::TempDir,
    _executable: File,
}

#[derive(Clone, Copy, Debug)]
enum Preparation {
    LocalFiles,
    DirectoryGrant,
    UserProfile,
}

impl Preparation {
    fn message(self) -> &'static str {
        match self {
            Self::LocalFiles => "请确认可信的 Lean 4.36.0 专用副本完整，工具目录和临时目录都在本地磁盘上、互不包含且未使用链接。",
            Self::DirectoryGrant => "无法确认 PMEV 沙箱对这个 Lean 目录已有专用读取和执行权限。首次安装被拦时可能只有第一步检查可用。已停止，未更改目录权限。",
            Self::UserProfile => "无法确认当前 Windows 用户目录位于本机。为避免访问网络目录，离线验证已停止。",
        }
    }
}

fn prepare(root: &Path, startup: bool) -> Result<LocalLean, Preparation> {
    use Preparation::LocalFiles;
    // 先用本机卷和逐级句柄检查，避免在网络映射盘或联接上直接调用 canonicalize。
    let denied = |_: std::io::Error| LocalFiles;
    if !root.is_absolute() || root.file_name().is_none() {
        return Err(LocalFiles);
    }
    // 第一次核对给出明确提示，挂起进程的隔离检查仍独立核对当时的目录。
    let profile = std::env::var_os("USERPROFILE").ok_or(Preparation::UserProfile)?;
    available_bytes(Path::new(&profile)).map_err(|_| Preparation::UserProfile)?;
    open_local(&root.join("bin/lean.exe")).map_err(denied)?;
    let module = if startup { "Init.olean" } else { "Lean.olean" };
    open_local(&root.join("lib/lean").join(module)).map_err(denied)?;
    let toolchain = Toolchain::locate("leanprover/lean4:v4.36.0", root).map_err(|_| LocalFiles)?;
    open_local(&toolchain.lean).map_err(denied)?;
    // 整个检查期间只允许共享读取，不允许写入或删除该程序。来源仍须事先可信。
    const FILE_SHARE_READ: u32 = 1;
    let executable = File::options()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(&toolchain.lean)
        .map_err(denied)?;
    Sandbox::check_home_lean_access(&toolchain.root).map_err(|_| Preparation::DirectoryGrant)?;

    // Windows 的临时目录通常带末尾反斜杠。只向已核对的本地目录申请全新子目录。
    let temp = std::env::temp_dir();
    let temp = Path::new(
        temp.to_str()
            .ok_or(LocalFiles)?
            .trim_end_matches(['\\', '/']),
    );
    available_bytes(temp).map_err(denied)?;
    let temp = simplified(temp.canonicalize().map_err(denied)?);
    available_bytes(&temp).map_err(denied)?;
    let temp_key = temp.to_str().ok_or(LocalFiles)?.to_uppercase();
    let root_key = toolchain.root.to_str().ok_or(LocalFiles)?.to_uppercase();
    if Path::new(&temp_key).starts_with(&root_key) || Path::new(&root_key).starts_with(&temp_key) {
        return Err(LocalFiles);
    }
    let scratch = tempfile::tempdir_in(temp).map_err(denied)?;
    available_bytes(scratch.path()).map_err(denied)?;
    Ok(LocalLean {
        toolchain,
        scratch,
        _executable: executable,
    })
}

// 仅初始空 Job 检查返回已经脱敏的诊断。其余步骤的原始错误可能带路径或程序输出。
fn evaluate<S, T>(
    check: impl FnOnce() -> Result<(S, HomeUiSupport), String>,
    prepare: impl FnOnce(&S) -> Result<T, Preparation>,
    probe: impl FnOnce(&S, HomeUiSupport, &T) -> Outcome,
    run: impl FnOnce(&S, HomeUiSupport, &T, u16) -> Result<ExecReport, String>,
) -> Result<(HomeUiSupport, ExecReport), String> {
    let (sandbox, support) = check()?;
    let lean = prepare(&sandbox).map_err(Preparation::message)?;
    probe(&sandbox, support, &lean)
        .map_err(|_| "未能在沙箱中验证 Lean 4.36.0。请核对版本、原有只读权限和本机隔离条件。")?;
    let report = run(&sandbox, support, &lean, 1)
        .ok()
        .filter(complete)
        .ok_or("未能在沙箱中完成内置单线程求和验证。请核对本机隔离条件和可用资源。")?;
    Ok((support, report))
}

fn run_offline(
    root: &Path,
    check: impl FnOnce() -> Result<(Sandbox, HomeUiSupport), String>,
    startup: Option<&AtomicBool>,
) -> Result<(HomeUiSupport, ExecReport), String> {
    evaluate(
        check,
        |_| prepare(root, startup.is_some()),
        // Toolchain 会重建传入的目录，只给它本次新建临时目录下的两个独立子路径。
        |sandbox, support, lean| {
            lean.toolchain.probe(
                &HomeRunner {
                    sandbox,
                    support,
                    init_failed: startup,
                },
                &lean.scratch.path().join("version"),
            )
        },
        |sandbox, support, lean, threads| {
            let runner = HomeRunner {
                sandbox,
                support,
                init_failed: startup,
            };
            let scratch = lean.scratch.path().join("sum");
            if startup.is_some() {
                lean.toolchain.startup_sum(&runner, &scratch)
            } else {
                lean.toolchain.benchmark(&runner, &scratch, threads)
            }
        },
    )
}

pub(super) fn strict_preflight(root: &Path) -> Result<(), String> {
    let init_failed = AtomicBool::new(false);
    run_offline(
        root,
        || {
            let (sandbox, support) = checked()?;
            // 必须先通过九项检查。两次执行都要求沙箱重新确认 Full，不能降级。
            check_message(support)?;
            Ok((sandbox, HomeUiSupport::Full))
        },
        Some(&init_failed),
    )
    .map(|_| ())
    .map_err(|reason| {
        if init_failed.load(Ordering::Relaxed) {
            "沙箱内 Lean 进程初始化失败（0xC0000142）。若在非交互式 SSH 中运行，请在同一账号已登录的 Windows 桌面终端复测。".into()
        } else {
            reason
        }
    })
}

pub(super) fn benchmark(root: &Path) -> Outcome {
    let (support, report) = run_offline(
        root,
        || {
            let (sandbox, support) = checked()?;
            eprintln!("仅在本机离线运行可信的 Lean 4.36.0 专用副本，不会接单或更改接单条件。");
            if support == HomeUiSupport::ImeUnavailable {
                eprintln!("空 Job 检查仅确认八项界面保护，仍须确认是符合条件的旧版 Windows 客户端。缺少输入法（IME）保护，受限进程可能加载输入法模块，存在额外风险。");
            }
            Ok((sandbox, support))
        },
        None,
    )?;
    println!("{}", benchmark_message(support, &report));
    Ok(())
}

fn benchmark_message(support: HomeUiSupport, report: &ExecReport) -> String {
    let protection = match support {
        HomeUiSupport::Full => "九项界面保护",
        HomeUiSupport::ImeUnavailable => "八项界面保护，缺少输入法（IME）保护",
    };
    format!(
        "本次离线 Lean 4.36.0 单线程求和验证通过（{protection}），耗时 {:.1} 秒，峰值内存 {} MiB。仅为本地结果，不会接单。",
        report.wall_time.as_secs_f64(),
        report.peak_memory_bytes / MIB
    )
}

#[cfg(test)]
#[test]
fn only_the_observed_dll_init_exit_code_sets_the_preflight_flag() {
    use pmev_sandbox::outcome::KillReason;

    let flag = AtomicBool::new(false);
    for other in [
        Termination::Exited(0),
        Termination::Exited(1),
        Termination::Exited(-1_073_741_503),
        Termination::Signaled(-1_073_741_502),
        Termination::Killed(KillReason::WallTimeout),
    ] {
        observe_init_failure(Some(&flag), other);
        assert!(!flag.load(Ordering::Relaxed));
    }
    observe_init_failure(Some(&flag), Termination::Exited(-1_073_741_502));
    assert!(flag.load(Ordering::Relaxed));
}
