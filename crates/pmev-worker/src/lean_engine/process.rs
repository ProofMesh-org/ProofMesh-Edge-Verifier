//! 构造 Lean 子进程的环境和参数，处理进程数受限时的串行重试。

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

use pmev_contract::edge_v2::ExecutionSpec;
use pmev_sandbox::limits::ExecSpec;
use pmev_sandbox::outcome::{ExecReport, SandboxError, Termination};
use pmev_sandbox::workspace_asm::JobWorkspace;

use super::{fresh_dir, LeanEngine, Run, MIN_PID_RETRY_TIME};
use crate::host::base_environment;
use crate::log;
use crate::loop_runner::Submission;

impl LeanEngine {
    fn environment(
        &self,
        workspace: &JobWorkspace,
        base_lib: Option<&Path>,
    ) -> Result<BTreeMap<OsString, OsString>, SandboxError> {
        let mut env = base_environment(&workspace.scratch_dir())?;
        let lean_path = match base_lib {
            Some(base) => std::env::join_paths([workspace.lib_dir().as_path(), base])
                .map_err(|_| SandboxError::invalid("cannot join LEAN_PATH"))?,
            None => workspace.lib_dir().into_os_string(),
        };
        env.insert("LEAN_PATH".into(), lean_path);
        Ok(env)
    }

    fn lean_args_with(
        &self,
        spec: &ExecutionSpec,
        threads: u16,
        disable_async: bool,
    ) -> Vec<OsString> {
        let mut args = vec![
            "-M".to_owned(),
            pmev_sandbox::limits::lean_rss_limit_mb(u64::from(spec.memory_cap_mb)).to_string(),
            "-j".to_owned(),
            threads.to_string(),
            format!("-DmaxHeartbeats={}", spec.max_heartbeats),
            "-DautoImplicit=false".to_owned(),
            "--json".to_owned(),
        ];
        if disable_async {
            args.push("-DElab.async=false".to_owned());
        }
        args.into_iter().map(Into::into).collect()
    }

    /// Target submissions (Draft/Formal) never compare `.olean` hashes against the center.
    /// When `threads <= 1`, disabling `Elab.async` avoids ~32% single-thread task/snapshot
    /// overhead measured on Lean 4.36.0.
    pub(super) fn lean_args_for_target(&self, spec: &ExecutionSpec) -> Vec<OsString> {
        self.lean_args_with(spec, self.threads, self.threads <= 1)
    }

    /// Source dependency builds verify `blake3(module.olean) == expected_public_olean_blake3`.
    /// Keep `Elab.async=true` (default) even at `-j 1`, because `-DElab.async=false` alters
    /// auxiliary constant naming inside `.olean` on Lean 4.36.0 (EXP W11).
    fn lean_args_for_dependency(&self, spec: &ExecutionSpec, threads: u16) -> Vec<OsString> {
        self.lean_args_with(spec, threads, false)
    }

    pub(super) fn serial_lean_args(&self, spec: &ExecutionSpec) -> Vec<OsString> {
        self.lean_args_with(spec, 1, true)
    }

    /// Only retry serially when the initial attempt actually ran with `> 1` threads;
    /// at `threads <= 1` the first attempt was already serial, so retrying repeats the
    /// exact same failing command.
    pub(super) fn can_retry_serial(&self, run: &Run<'_>, report: &ExecReport) -> bool {
        self.threads > 1 && hit_process_limit(report) && run.remaining() >= MIN_PID_RETRY_TIME
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn run_lean(
        &self,
        run: &Run<'_>,
        workspace: &JobWorkspace,
        base_lib: Option<&Path>,
        args: Vec<OsString>,
        stdin: Vec<u8>,
        outputs: Vec<PathBuf>,
        with_sources: bool,
    ) -> Result<(ExecReport, Vec<u8>), Submission> {
        self.run_lean_with_extras(
            run,
            workspace,
            base_lib,
            args,
            stdin,
            outputs,
            with_sources,
            &[],
            &[],
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn run_lean_with_extras(
        &self,
        run: &Run<'_>,
        workspace: &JobWorkspace,
        base_lib: Option<&Path>,
        args: Vec<OsString>,
        stdin: Vec<u8>,
        outputs: Vec<PathBuf>,
        with_sources: bool,
        extra_read_only: &[PathBuf],
        extra_env: &[(OsString, OsString)],
    ) -> Result<(ExecReport, Vec<u8>), Submission> {
        let fault = |error: SandboxError| run.sandbox_fault(&error);
        let limits = run.limits()?;
        // 沙箱要求临时目录为空，上一步的产物已经收走。
        fresh_dir(&workspace.scratch_dir())
            .map_err(|error| fault(SandboxError::io("reset scratch")(error)))?;
        let mut read_only = vec![run.toolchain.root.clone(), workspace.lib_dir()];
        if let Some(base) = base_lib {
            read_only.push(base.to_path_buf());
        }
        if with_sources {
            read_only.push(workspace.src_dir());
        }
        read_only.extend(extra_read_only.iter().cloned());
        let mut env = self.environment(workspace, base_lib).map_err(fault)?;
        for (key, value) in extra_env {
            env.insert(key.clone(), value.clone());
        }
        let spec = ExecSpec {
            program: run.toolchain.lean.clone(),
            args,
            env,
            read_only,
            scratch: workspace.scratch_dir(),
            outputs,
            stdin,
        };
        let report = self
            .sandbox
            .run(&spec, &limits, run.control.cancel_flag())
            .map_err(fault)?;
        Ok((report, spec.stdin))
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn run_lean_with_pid_retry(
        &self,
        run: &Run<'_>,
        workspace: &JobWorkspace,
        base_lib: Option<&Path>,
        extra_args: &[OsString],
        stdin: Vec<u8>,
        outputs: Vec<PathBuf>,
        with_sources: bool,
        preserve_olean_hash: bool,
    ) -> Result<ExecReport, Submission> {
        let mut args = if preserve_olean_hash {
            self.lean_args_for_dependency(run.spec, self.threads)
        } else {
            self.lean_args_for_target(run.spec)
        };
        args.extend(extra_args.iter().cloned());
        let (report, stdin) = self.run_lean(
            run,
            workspace,
            base_lib,
            args,
            stdin,
            outputs.clone(),
            with_sources,
        )?;
        if self.can_retry_serial(run, &report) {
            let mut serial = if preserve_olean_hash {
                log!(
                    "dependency compile hit process limit (pids_hits={}); retrying with -j 1 (keeping Elab.async=true to preserve .olean BLAKE3)",
                    report.process_limit_hits
                );
                self.lean_args_for_dependency(run.spec, 1)
            } else {
                log!(
                    "lean hit process limit (pids_hits={}); retrying serially with -j 1 -DElab.async=false",
                    report.process_limit_hits
                );
                self.serial_lean_args(run.spec)
            };
            serial.extend(extra_args.iter().cloned());
            let (retry, _) = self.run_lean(
                run,
                workspace,
                base_lib,
                serial,
                stdin,
                outputs,
                with_sources,
            )?;
            return Ok(retry);
        }
        Ok(report)
    }
}

fn hit_process_limit(report: &ExecReport) -> bool {
    if report.success()
        || report.scratch_exhausted
        || matches!(report.termination, Termination::Killed(_))
    {
        return false;
    }
    let stderr = String::from_utf8_lossy(&report.stderr.bytes);
    if stderr.contains("lean::memory_exception") || stderr.contains("std::bad_alloc") {
        return false;
    }
    if report.process_limit_hits > 0 {
        return true;
    }
    let lower = stderr.to_ascii_lowercase();
    [
        "resource temporarily unavailable",
        "pthread_create",
        "failed to spawn thread",
        "can't create thread",
        "cannot fork",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}
