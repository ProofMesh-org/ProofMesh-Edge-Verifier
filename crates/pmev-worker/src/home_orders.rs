//! 仅供 Windows 家用节点显式确认本次风险后的启动和安装预检共用。

use std::io::{self, Write};
use std::sync::atomic::AtomicBool;

use pmev_sandbox::limits::{ExecSpec, Limits};
use pmev_sandbox::outcome::{ExecReport, SandboxError};
use pmev_sandbox::windows_job::{HomeOrderSandbox, HomeUiSupport};

use crate::host::SandboxRunner;
use crate::{windows_job_check, Outcome};

#[cfg(test)]
mod tests;

pub(super) struct Prepared {
    pub(super) runner: Box<dyn SandboxRunner>,
    pub(super) reduced: bool,
}

// 只有空 Job 交叉检查明确定位到 IME，才尝试建立兼容会话。复查失败不能改走另一条路径。
pub(crate) fn choose<S, T>(
    sandbox: S,
    support: HomeUiSupport,
    full: impl FnOnce(S) -> T,
    reduced: impl FnOnce(S) -> Result<T, String>,
) -> Result<(T, bool), String> {
    match support {
        HomeUiSupport::Full => Ok((full(sandbox), false)),
        HomeUiSupport::ImeUnavailable => Ok((reduced(sandbox)?, true)),
    }
}

pub(super) fn accepted() -> Result<Prepared, String> {
    let (sandbox, support) =
        windows_job_check::home_check().map_err(|failure| failure.message())?;
    let (runner, reduced) = choose::<_, Box<dyn SandboxRunner>>(
        sandbox,
        support,
        |sandbox| Box::new(sandbox),
        |sandbox| {
            let session = HomeOrderSandbox::begin(sandbox)
                .map_err(|_| "未能确认本机符合旧版 Windows 客户端的八项保护条件，不能接单。")?;
            Ok(Box::new(session))
        },
    )?;
    Ok(Prepared { runner, reduced })
}

impl SandboxRunner for HomeOrderSandbox {
    fn ready_for_claim(&self) -> bool {
        self.recheck().is_ok()
    }

    fn run(
        &self,
        spec: &ExecSpec,
        limits: &Limits,
        cancel: &AtomicBool,
    ) -> Result<ExecReport, SandboxError> {
        HomeOrderSandbox::run(self, spec, limits, cancel).map_err(execution_error)
    }
}

// LeanEngine 根据内存错误单独归类。其余错误正文可能包含本机路径，不写入任务详情。
fn execution_error(error: SandboxError) -> SandboxError {
    match error {
        SandboxError::InsufficientMemory { .. } => error,
        _ => SandboxError::unsupported("home_orders", "Windows sandbox execution unavailable"),
    }
}

/// 安装预检只输出空 Job 结论，随即丢弃会话，不读身份或启动接单流程。
pub(super) fn protocol() -> Outcome {
    let checked = accepted().map(|prepared| prepared.reduced);
    write_protocol(io::stdout().lock(), checked)
}

fn write_protocol(mut output: impl Write, checked: Result<bool, String>) -> Outcome {
    let line = if checked? {
        "PMEV_WINDOWS_ORDERS_LEGACY_V1"
    } else {
        "PMEV_WINDOWS_ORDERS_FULL_V1"
    };
    writeln!(output, "{line}").map_err(|_| "无法输出 Windows 接单预检结果。".into())
}
