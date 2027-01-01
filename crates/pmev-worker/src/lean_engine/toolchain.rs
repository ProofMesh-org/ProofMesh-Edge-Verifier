//! 定位和探测 Lean 工具链，运行固定的基准程序。

use std::fs;
use std::path::Path;

use pmev_sandbox::limits::{ExecSpec, MIB};
use pmev_sandbox::outcome::{ExecReport, SandboxError};

use super::{fresh_dir, sandbox_limits, simplified, Toolchain, PROBE_TIMEOUT};
use crate::host::{base_environment, SandboxRunner};

fn check_error(error: SandboxError) -> String {
    #[cfg(windows)]
    {
        crate::windows_job_check::Failure::execution_message(error)
    }
    #[cfg(not(windows))]
    {
        error.to_string()
    }
}

fn scratch_error(error: std::io::Error) -> String {
    if cfg!(windows) {
        "未能准备 Lean 检查目录。".into()
    } else {
        format!("probe directory: {error}")
    }
}

impl Toolchain {
    pub fn locate(name: &str, root: &Path) -> Result<Self, String> {
        let version = name
            .rsplit_once(":v")
            .map(|(_, version)| version.to_owned())
            .ok_or("toolchain name has no version")?;
        // 沙箱按绝对路径核对，链接会让两边看到的位置不同。
        let root =
            fs::canonicalize(root).map_err(|error| format!("toolchain directory: {error}"))?;
        let root = simplified(root);
        let lean = root
            .join("bin")
            .join(if cfg!(windows) { "lean.exe" } else { "lean" });
        if !lean.is_file() {
            return Err("toolchain has no bin/lean".into());
        }
        Ok(Self {
            root,
            lean,
            version,
        })
    }

    /// 在沙箱里运行 `lean --version`，同时证明隔离可用、版本相符。
    pub fn probe(&self, sandbox: &dyn SandboxRunner, scratch: &Path) -> Result<(), String> {
        fresh_dir(scratch).map_err(scratch_error)?;
        let spec = ExecSpec {
            program: self.lean.clone(),
            args: vec!["--version".into()],
            env: base_environment(scratch).map_err(check_error)?,
            read_only: vec![self.root.clone()],
            scratch: scratch.to_owned(),
            ..ExecSpec::default()
        };
        let limits = sandbox_limits(1024 * MIB, 0, PROBE_TIMEOUT, 64);
        let report = sandbox
            .run(&spec, &limits, &std::sync::atomic::AtomicBool::new(false))
            .map_err(check_error)?;
        let stdout = String::from_utf8_lossy(&report.stdout.bytes);
        if report.success() && stdout.starts_with(&format!("Lean (version {},", self.version)) {
            Ok(())
        } else if cfg!(windows) {
            Err(format!("Lean 版本检查未通过（{:?}）。", report.termination))
        } else {
            Err(format!(
                "unexpected answer to --version ({:?}): {}",
                report.termination,
                stdout.chars().take(200).collect::<String>()
            ))
        }
    }
}

impl Toolchain {
    /// 编译一段固定的小程序，供 `benchmark` 子命令报告耗时与峰值内存。
    pub fn benchmark(
        &self,
        sandbox: &dyn SandboxRunner,
        scratch: &Path,
        threads: u16,
    ) -> Result<ExecReport, String> {
        const SOURCE: &str = "import Lean\nexample : (List.range 2000).foldl (· + ·) 0 = 1999000 := by decide +kernel\n";
        fresh_dir(scratch).map_err(scratch_error)?;
        let spec = ExecSpec {
            program: self.lean.clone(),
            args: vec!["-j".into(), threads.to_string().into(), "--stdin".into()],
            env: base_environment(scratch).map_err(check_error)?,
            read_only: vec![self.root.clone()],
            scratch: scratch.to_owned(),
            stdin: SOURCE.into(),
            ..ExecSpec::default()
        };
        let limits = sandbox_limits(4096 * MIB, 0, PROBE_TIMEOUT, 64);
        let report = sandbox
            .run(&spec, &limits, &std::sync::atomic::AtomicBool::new(false))
            .map_err(check_error)?;
        if report.success() {
            Ok(report)
        } else {
            Err(format!("the test program failed: {:?}", report.termination))
        }
    }
}
