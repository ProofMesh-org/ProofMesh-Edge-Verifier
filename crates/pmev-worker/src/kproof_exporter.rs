//! 在沙箱里编译装配好的源码，再用 `kproof-export` 从 olean 导出 `.kproof`。
//!
//! 导出程序的源码在 `tools/kproof-export`。这里的产物不可信，证明是否成立由中心判断。

use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use pmev_contract::edge_v2::ExecutionPhase;
use pmev_contract::kproof_meta::SUBMISSION_MODULE;
use pmev_sandbox::limits::ExecSpec;
use pmev_sandbox::outcome::SandboxError;
use sha2::{Digest, Sha256};

use crate::host::{base_environment, SandboxRunner};
use crate::lean_engine::{
    open_regular_file, simplified, Certificate, ExportOutcome, ExportRequest, KproofExporter,
};
use crate::loop_runner::JobControl;

const CERTIFICATE: &str = "certificate.kproof";
/// 编译用完时限后仍给导出留出的时间。为零的时限会被沙箱当成参数错误。
const MIN_EXPORT_TIME: Duration = Duration::from_secs(1);

/// 一个 `kproof-export` 程序。olean 格式随 Lean 版本变化，所以只能配同版本的工具链。
#[derive(Debug)]
pub struct ExportTool {
    #[cfg(windows)]
    _program_guard: Option<fs::File>,
    program: PathBuf,
    dir: PathBuf,
    lean_version: String,
}

impl ExportTool {
    /// 核对程序的 SHA-256（十六进制）。Windows 上调用方还要对 [`Self::dir`] 执行
    /// `allow_toolchain`，所以程序应放在专用目录里。
    pub fn locate(program: &Path, sha256: &str, lean_version: &str) -> Result<Self, String> {
        let program =
            fs::canonicalize(program).map_err(|error| format!("export program: {error}"))?;
        let program = simplified(program);
        let dir = program
            .parent()
            .ok_or("export program has no directory")?
            .to_owned();
        let digest =
            program_digest(&program).map_err(|error| format!("export program: {error}"))?;
        if !digest.eq_ignore_ascii_case(sha256) {
            return Err("export program does not match the configured SHA-256".into());
        }
        Ok(Self {
            #[cfg(windows)]
            _program_guard: None,
            program,
            dir,
            lean_version: lean_version.to_owned(),
        })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    #[cfg(windows)]
    pub(super) fn keep_program(mut self, guard: Option<fs::File>) -> Self {
        self._program_guard = guard;
        self
    }
}

// Statically linked exporters can exceed 100 MiB. Hash the entire file without
// keeping its contents resident during worker startup.
fn program_digest(path: &Path) -> io::Result<String> {
    let (mut file, _) = open_regular_file(path)?;
    let mut digest = Sha256::new();
    let mut block = vec![0; 64 * 1024];
    loop {
        match file.read(&mut block) {
            Ok(0) => return Ok(hex::encode(digest.finalize())),
            Ok(n) => digest.update(&block[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

impl KproofExporter for ExportTool {
    fn export(
        &self,
        request: &ExportRequest<'_>,
        sandbox: &dyn SandboxRunner,
        control: &JobControl,
    ) -> Result<ExportOutcome, SandboxError> {
        if request.toolchain.version != self.lean_version {
            return Err(SandboxError::unsupported(
                "kproof export",
                "the export program was built for another Lean version",
            ));
        }
        let started = Instant::now();
        let workspace = request.workspace;
        let scratch = workspace.scratch_dir();
        let module = request
            .named_source
            .map_or(SUBMISSION_MODULE, |(name, _)| name);
        let olean = format!("{SUBMISSION_MODULE}.olean");

        let mut env = base_environment(&scratch)?;
        let lean_path = match request.base_lib {
            Some(base) => std::env::join_paths([workspace.lib_dir().as_path(), base])
                .map_err(|_| SandboxError::invalid("cannot join LEAN_PATH"))?,
            None => workspace.lib_dir().into_os_string(),
        };
        env.insert("LEAN_PATH".into(), lean_path);
        for (key, value) in request.extra_env {
            env.insert(key.clone(), value.clone());
        }
        let mut read_only = vec![request.toolchain.root.clone(), workspace.lib_dir()];
        if let Some(base) = request.base_lib {
            read_only.push(base.to_path_buf());
        }
        read_only.extend(request.extra_read_only.iter().cloned());
        let mut args = request.lean_args.to_vec();
        let stdin = if let Some((_, path)) = request.named_source {
            // Keep private helper names scoped to the actual module. The same read-only
            // input is shared by an optional serial retry after a process limit.
            read_only.push(workspace.src_dir());
            args.extend([
                "-R".into(),
                workspace.src_dir().into(),
                "-o".into(),
                olean.clone().into(),
                path.into(),
            ]);
            Vec::new()
        } else {
            args.extend(["--stdin".into(), "-o".into(), olean.clone().into()]);
            request.source.to_vec()
        };
        let compile = sandbox.run(
            &ExecSpec {
                program: request.toolchain.lean.clone(),
                args,
                env,
                read_only,
                scratch: scratch.clone(),
                outputs: vec![olean.clone().into()],
                stdin,
            },
            &request.limits,
            control.cancel_flag(),
        )?;
        // 源码可以让 Lean 提前以 0 退出，此时没有 olean。
        if !compile.success() || compile.outputs.is_empty() {
            return Ok(ExportOutcome {
                compile,
                certificate: None,
            });
        }

        control.set_phase(ExecutionPhase::ExportingKproof);
        // 复制而不是移动：Windows 上文件要新建在 `src` 里，才会继承沙箱的读权限。
        let input = workspace.src_dir().join(&olean);
        hand_over(&scratch.join(&olean), &input).map_err(SandboxError::io("stage olean"))?;
        let mut env = base_environment(&scratch)?;
        // 否则 Lean 程序 panic 后会带着缺省值继续运行。
        env.insert("LEAN_ABORT_ON_PANIC".into(), "1".into());
        let mut limits = request.limits.clone();
        limits.wall_time = limits
            .wall_time
            .saturating_sub(started.elapsed())
            .max(MIN_EXPORT_TIME);
        let export = sandbox.run(
            &ExecSpec {
                program: self.program.clone(),
                args: vec![module.into(), input.into(), CERTIFICATE.into()],
                env,
                read_only: vec![self.dir.clone(), workspace.src_dir()],
                scratch: scratch.clone(),
                outputs: vec![CERTIFICATE.into()],
                stdin: Vec::new(),
            },
            &limits,
            control.cancel_flag(),
        )?;
        let certificate = if export.success() && !export.outputs.is_empty() {
            Certificate::Written(scratch.join(CERTIFICATE))
        } else {
            Certificate::Failed(export)
        };
        Ok(ExportOutcome {
            compile,
            certificate: Some(certificate),
        })
    }
}

/// 把沙箱留下的文件搬到 `to`，并清空临时目录供下一次运行使用。
fn hand_over(from: &Path, to: &Path) -> io::Result<()> {
    let (mut source, _) = open_regular_file(from)?;
    let mut target = fs::File::create_new(to)?;
    io::copy(&mut source, &mut target)?;
    drop(source);
    fs::remove_file(from)
}

#[cfg(test)]
mod tests;
