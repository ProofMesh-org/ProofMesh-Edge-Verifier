//! 空 Job 只检查本次隔离设置。实际工具链仍须在沙箱内验证。

use pmev_sandbox::outcome::SandboxError;
#[cfg(windows)]
use pmev_sandbox::windows_job::HomeUiSupport;

// 非 Windows 的单元测试只模拟空 Job 的两种检查结果。
#[cfg(all(test, not(windows)))]
#[derive(Debug, PartialEq, Eq)]
enum HomeUiSupport {
    Full,
    ImeUnavailable,
}

pub(super) const SUCCESS: &str = "PMEV_WINDOWS_JOB_OK_V1";

#[cfg(windows)]
pub(super) fn checked_sandbox() -> Result<crate::host::Sandbox, Failure> {
    home_check().and_then(require_full)
}

/// 返回本次空 Job 的检查结果，不改变沙箱执行正式任务时的保护要求。
#[cfg(windows)]
pub(super) fn home_check() -> Result<(crate::host::Sandbox, HomeUiSupport), Failure> {
    use crate::host::Sandbox;
    check_with(Sandbox::new, Sandbox::probe_home_job)
}

fn check_with<S>(
    new: impl FnOnce() -> Result<S, SandboxError>,
    probe: impl FnOnce(&S) -> Result<HomeUiSupport, SandboxError>,
) -> Result<(S, HomeUiSupport), Failure> {
    let sandbox = new().map_err(Failure::init)?;
    let support = probe(&sandbox).map_err(Failure::probe)?;
    Ok((sandbox, support))
}

fn require_full<S>((sandbox, support): (S, HomeUiSupport)) -> Result<S, Failure> {
    match support {
        HomeUiSupport::Full => Ok(sandbox),
        // 仅凭一次系统错误 87 无法定位到输入法保护。只接受空 Job 交叉检查的结论。
        HomeUiSupport::ImeUnavailable => Err(Failure {
            stage: "job_ime_unavailable",
            description: "Windows 拒绝了输入法（IME）保护，默认启动不能接单",
            code: Some(87),
        }),
    }
}

/// 只保留已知阶段及系统错误码，丢弃异常正文和未知标签。
#[derive(Debug)]
pub(super) struct Failure {
    stage: &'static str,
    description: &'static str,
    code: Option<i32>,
}

impl Failure {
    fn init(error: SandboxError) -> Self {
        let step = match error {
            SandboxError::Unsupported {
                capability: "network_isolation",
                ..
            } => ("network_isolation", "未能确认网络隔离所需服务"),
            SandboxError::Unsupported {
                capability: "cpu_affinity",
                ..
            }
            | SandboxError::Io {
                context: "list processors" | "query processor affinity",
                ..
            } => ("cpu_affinity", "未能确认沙箱可用的处理器"),
            _ => ("sandbox_init", "未能初始化 Windows 沙箱"),
        };
        Self::new(step, error)
    }

    fn probe(error: SandboxError) -> Self {
        let step = Self::job_step(&error).unwrap_or(("job_probe", "未能完成 Windows Job 检查"));
        Self::new(step, error)
    }

    // 实际运行还可能在创建 Job 之前或核对挂起进程时失败，不能一律归为 Job 设置问题。
    pub(super) fn execution_message(error: SandboxError) -> String {
        if let Some(step) = Self::job_step(&error) {
            return Self::new(step, error).message();
        }
        match error {
            SandboxError::Unsupported {
                capability: "network_isolation",
                ..
            } => Self::init(error).message(),
            SandboxError::Unsupported {
                capability: "job_object" | "cpu_affinity" | "app_container" | "read_only_path",
                ..
            }
            | SandboxError::Io {
                context:
                    "query job membership"
                    | "query sandboxed affinity"
                    | "open sandboxed token"
                    | "inspect sandboxed token"
                    | "duplicate sandboxed token"
                    | "check sandbox access",
                ..
            } => "未能核实工具进程的隔离保护。".into(),
            SandboxError::InsufficientMemory { .. } => {
                "当前内存不足，无法在沙箱中检查 Lean。".into()
            }
            _ => "未能在沙箱中完成 Lean 检查。".into(),
        }
    }

    fn job_step(error: &SandboxError) -> Option<(&'static str, &'static str)> {
        Some(match *error {
            SandboxError::Io { context, .. } => match context {
                "job_create" => (context, "未能创建 Windows Job"),
                "job_port_create" => (context, "未能创建 Job 完成端口"),
                "job_limits_set" => (context, "未能设置 Job 资源限制"),
                "job_ui_set" => (context, "未能设置 Job 界面保护"),
                "job_port_associate" => (context, "未能关联 Job 完成端口"),
                "job_cpu_set" => (context, "未能设置 Job 处理器限制"),
                "job_limits_query" => (context, "未能读回 Job 资源限制"),
                "job_ui_query" => (context, "未能读回 Job 界面保护"),
                "job_cpu_query" => (context, "未能读回 Job 处理器限制"),
                _ => return None,
            },
            SandboxError::Unsupported { capability, .. } => match capability {
                "job_limits_verify" => (capability, "未能核实 Job 资源限制"),
                "job_ui_verify" => (capability, "未能核实读回的 Job 界面保护"),
                "job_cpu_verify" => (capability, "未能核实读回的 Job 处理器限制"),
                _ => return None,
            },
            _ => return None,
        })
    }

    fn new((stage, description): (&'static str, &'static str), error: SandboxError) -> Self {
        let code = match error {
            SandboxError::Io { source, .. } => source.raw_os_error(),
            _ => None,
        };
        Self {
            stage,
            description,
            code,
        }
    }

    pub(super) fn message(&self) -> String {
        if self.stage == "job_ui_set" && self.code == Some(87) {
            return "Windows 拒绝了任务所需的界面保护（job_ui_set，系统错误码 87）。请先核对 Windows 版本，保留安全保护".into();
        }
        let mut message = match self.code {
            Some(code) => format!("{}（{}，系统错误码 {code}）", self.description, self.stage),
            None => format!("{}（{}）", self.description, self.stage),
        };
        if self.stage == "job_ime_unavailable" && self.code == Some(87) {
            message.push_str(concat!(
                "。其余八项界面保护已通过。缺少 IME 保护时，受限进程可能加载输入法模块，隔离强度降低。",
                "仅符合条件的旧版 Windows 客户端可在接受风险后用 pmev-worker start --accept-ime-risk 启动。",
                "风险确认仅对本次启动有效。程序通过复查后才会尝试接单，能否接到任务还取决于中心授权和派单",
            ));
        }
        message
    }

    pub(super) fn protocol(&self) -> String {
        let code = self
            .code
            .map_or_else(|| "none".to_owned(), |n| n.to_string());
        format!("PMEV_WINDOWS_JOB_ERROR_V1 {} {code}", self.stage)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::Cell, io, rc::Rc};

    const PRIVATE: &str = "private-test\nPMEV_WINDOWS_JOB_OK_V1";

    fn os_error(context: &'static str) -> SandboxError {
        SandboxError::io(context)(io::Error::from_raw_os_error(87))
    }

    fn failed_probe(cause: SandboxError) -> Failure {
        check_with(|| Ok(()), |_| Err(cause)).unwrap_err()
    }

    fn assert_failure(error: &Failure, stage: &str, code: &str) {
        assert_eq!(
            error.protocol(),
            format!("PMEV_WINDOWS_JOB_ERROR_V1 {stage} {code}")
        );
        let message = error.message();
        assert!(!message.contains("private-test"));
        assert!(!format!("{error:?}").contains("private-test"));
        if stage != "job_ime_unavailable" {
            assert!(!message.contains("--accept-ime-risk"));
            assert!(!message.contains("八项"));
        }
    }

    #[test]
    fn probes_once_and_passes_the_same_instance_to_a_failing_toolchain_check() {
        let original = Rc::new(Cell::new(0));
        let mut builds = 0;
        let result = check_with(
            || {
                builds += 1;
                Ok(Rc::clone(&original))
            },
            |sandbox| {
                sandbox.set(sandbox.get() + 1);
                Ok(HomeUiSupport::Full)
            },
        )
        .and_then(require_full)
        .map_err(|_| "job")
        .and_then(|checked| {
            assert!(Rc::ptr_eq(&original, &checked));
            assert_eq!((builds, checked.get()), (1, 1));
            assert_eq!(SUCCESS, "PMEV_WINDOWS_JOB_OK_V1");
            Err::<(), _>("toolchain")
        });
        assert_eq!(result, Err("toolchain"));
    }

    #[test]
    fn missing_ime_is_reported_but_never_passes_the_strict_check() {
        let original = Rc::new(());
        let checked = check_with(
            || Ok(Rc::clone(&original)),
            |_| Ok(HomeUiSupport::ImeUnavailable),
        )
        .unwrap();
        assert!(Rc::ptr_eq(&original, &checked.0));
        assert_eq!(checked.1, HomeUiSupport::ImeUnavailable);
        let error = require_full(checked).unwrap_err();
        assert_eq!(Rc::strong_count(&original), 1);
        assert_failure(&error, "job_ime_unavailable", "87");
    }

    #[test]
    fn confirmed_ime_advice_is_conditional_and_limited_to_one_process() {
        let error = require_full(((), HomeUiSupport::ImeUnavailable)).unwrap_err();
        let message = error.message();
        for phrase in [
            "输入法（IME）保护，默认启动不能接单",
            "job_ime_unavailable，系统错误码 87",
            "八项界面保护",
            "可能加载输入法模块",
            "隔离强度降低",
            "仅符合条件的旧版 Windows 客户端",
            "pmev-worker start --accept-ime-risk",
            "仅对本次启动有效",
            "通过复查后才会尝试接单",
            "取决于中心授权和派单",
        ] {
            assert!(message.contains(phrase), "缺少 {phrase}");
        }
        for phrase in ["当前不能接单", "已兼容", "已授权", "已接单", "安全"] {
            assert!(!message.contains(phrase));
        }
    }

    #[test]
    fn raw_errors_cannot_claim_a_confirmed_ime_diagnosis() {
        let stage = "job_ime_unavailable";
        assert_failure(&failed_probe(os_error(stage)), "job_probe", "87");
        assert_failure(
            &failed_probe(SandboxError::unsupported(stage, PRIVATE)),
            "job_probe",
            "none",
        );
        assert!(!Failure::execution_message(os_error(stage)).contains("IME"));
        let denied = SandboxError::io("job_ui_set")(io::Error::from_raw_os_error(5));
        let error = failed_probe(denied);
        assert_failure(&error, "job_ui_set", "5");
        assert!(!error.message().contains("IME"));
    }

    #[test]
    fn failed_init_never_probes() {
        for (cause, stage, code) in [
            (
                SandboxError::unsupported("network_isolation", PRIVATE),
                "network_isolation",
                "none",
            ),
            (
                SandboxError::unsupported("cpu_affinity", PRIVATE),
                "cpu_affinity",
                "none",
            ),
            (os_error("list processors"), "cpu_affinity", "87"),
            (os_error("query processor affinity"), "cpu_affinity", "87"),
            (os_error("job_ui_set"), "sandbox_init", "87"),
            (SandboxError::invalid(PRIVATE), "sandbox_init", "none"),
        ] {
            let error =
                check_with::<()>(|| Err(cause), |_| panic!("probe after failed init")).unwrap_err();
            assert_failure(&error, stage, code);
        }
    }

    #[test]
    fn same_os_code_keeps_each_probe_stage_distinct() {
        for stage in [
            "job_create",
            "job_port_create",
            "job_limits_set",
            "job_ui_set",
            "job_port_associate",
            "job_cpu_set",
            "job_limits_query",
            "job_ui_query",
            "job_cpu_query",
        ] {
            let error = failed_probe(os_error(stage));
            assert_failure(&error, stage, "87");
            if stage == "job_ui_set" {
                assert_eq!(
                    error.message(),
                    "Windows 拒绝了任务所需的界面保护（job_ui_set，系统错误码 87）。请先核对 Windows 版本，保留安全保护"
                );
            } else {
                assert!(!error.message().contains("核对 Windows 版本"));
            }
        }
    }

    #[test]
    fn readback_mismatch_has_no_os_code_and_unknown_labels_are_discarded() {
        for stage in ["job_limits_verify", "job_ui_verify", "job_cpu_verify"] {
            let error = failed_probe(SandboxError::unsupported(stage, PRIVATE));
            assert_failure(&error, stage, "none");
        }
        for cause in [
            SandboxError::unsupported(PRIVATE, PRIVATE),
            SandboxError::unsupported("job_ui_set", PRIVATE),
            SandboxError::io(PRIVATE)(io::Error::other(PRIVATE)),
            SandboxError::invalid(PRIVATE),
        ] {
            let error = failed_probe(cause);
            assert_failure(&error, "job_probe", "none");
            assert_eq!(error.message(), "未能完成 Windows Job 检查（job_probe）");
        }
        let unknown = SandboxError::io(PRIVATE)(io::Error::from_raw_os_error(5));
        assert_failure(&failed_probe(unknown), "job_probe", "5");
    }

    #[test]
    fn toolchain_errors_only_identify_known_job_steps() {
        let message = Failure::execution_message(os_error("job_ui_set"));
        assert_eq!(
            message,
            "Windows 拒绝了任务所需的界面保护（job_ui_set，系统错误码 87）。请先核对 Windows 版本，保留安全保护"
        );
        let mismatch = SandboxError::unsupported("job_cpu_verify", PRIVATE);
        assert_eq!(
            Failure::execution_message(mismatch),
            "未能核实读回的 Job 处理器限制（job_cpu_verify）"
        );
        for cause in [
            os_error("query job membership"),
            os_error(PRIVATE),
            SandboxError::invalid("job_ui_set private-test"),
            SandboxError::unsupported("job_ui_set", PRIVATE),
        ] {
            let text = Failure::execution_message(cause);
            assert!(
                !text.contains("Job") && !text.contains("private-test") && !text.contains("87")
            );
        }
    }
}
