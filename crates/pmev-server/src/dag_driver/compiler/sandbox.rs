//! Set up the compiler, build Lean arguments and run each sandbox stage.

use super::{CompileError, SandboxDagCompiler, LOG_TARGET, OLEAN_OUT, WORK_PREFIX};
use crate::statement_compiler::{
    platform, prepare_work_dir, CompileGate, CompilerLimits, LeanInstall, Runner,
};
use pmev_arbiter::guard_v2::LEAN_OPTIONS;
use pmev_sandbox::limits::{ExecSpec, Limits, MIB};
use pmev_sandbox::outcome::{ExecReport, SandboxError};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;

impl SandboxDagCompiler {
    pub fn start(
        installs: BTreeMap<String, Arc<LeanInstall>>,
        work: &Path,
        limits: CompilerLimits,
        stop: Arc<AtomicBool>,
    ) -> Result<Self, String> {
        let sandbox = platform::Sandbox::new().map_err(|err| err.to_string())?;
        for install in installs.values() {
            for dir in install
                .compile_reads()
                .iter()
                .chain([&install.exporter_dir().to_path_buf()])
            {
                platform::allow_reading(dir).map_err(|err| err.to_string())?;
            }
        }
        Self::with_runner(installs, work, limits, stop, Box::new(sandbox))
    }

    pub(crate) fn with_runner(
        installs: BTreeMap<String, Arc<LeanInstall>>,
        work: &Path,
        limits: CompilerLimits,
        stop: Arc<AtomicBool>,
        sandbox: Box<dyn Runner>,
    ) -> Result<Self, String> {
        if installs.is_empty() || limits.parallel == 0 || limits.threads == 0 {
            return Err("the DAG compiler needs an installation, slot, and thread".into());
        }
        let work = prepare_work_dir(work, WORK_PREFIX)
            .map_err(|err| format!("DAG compiler work directory: {err}"))?;
        Ok(Self {
            installs,
            work,
            gate: CompileGate::new(limits.parallel),
            limits,
            sandbox,
            stop,
        })
    }

    /// Share the memory budget with statement compilation and canary generation.
    pub(crate) fn with_compile_gate(mut self, gate: Arc<CompileGate>) -> Self {
        self.gate = gate;
        self
    }

    pub(super) fn lean_args(&self, named_source: Option<(&Path, &Path)>) -> Vec<OsString> {
        let mut args: Vec<OsString> = LEAN_OPTIONS.iter().map(Into::into).collect();
        args.extend([
            "-M".into(),
            pmev_sandbox::limits::lean_rss_limit_mb(self.limits.memory_bytes / MIB)
                .to_string()
                .into(),
            "-j".into(),
            self.limits.threads.to_string().into(),
        ]);
        if let Some((src_root, src_file)) = named_source {
            // Audit MEDIUM #12: compile named DAG modules from `<src_root>/<rel_base>.lean`
            // with `-R <src_root>` so private helper names are scoped to the module name
            // (`_private.<Module>.0.*`) instead of colliding under `_private._stdin.0.*`.
            args.extend([
                "-R".into(),
                src_root.as_os_str().to_os_string(),
                "--json".into(),
                "-o".into(),
                OLEAN_OUT.into(),
                src_file.as_os_str().to_os_string(),
            ]);
        } else {
            args.extend([
                "--stdin".into(),
                "--json".into(),
                "-o".into(),
                OLEAN_OUT.into(),
            ]);
        }
        args
    }

    pub(super) fn run_sandbox(
        &self,
        what: &str,
        spec: &ExecSpec,
        wall: Duration,
    ) -> Result<ExecReport, CompileError> {
        let mut limits = Limits::new(self.limits.memory_bytes, wall);
        limits.max_file_bytes = self.limits.max_output_bytes;
        limits.scratch_bytes = self.limits.max_output_bytes.saturating_add(MIB);
        if !platform::MEASURES_PRESSURE {
            limits.watchdog.pressure = None;
        }
        self.sandbox.run(spec, &limits, &self.stop).map_err(|err| {
            tracing::warn!(target: LOG_TARGET, %err, what, "sandbox failure during DAG compilation");
            match err {
                SandboxError::InsufficientMemory { .. } => {
                    CompileError::ResourceLimit(format!("insufficient memory to run {what}"))
                }
                _ => CompileError::Inconclusive(format!("sandbox could not run {what}")),
            }
        })
    }
}
