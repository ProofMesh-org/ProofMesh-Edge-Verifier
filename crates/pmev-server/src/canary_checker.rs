//! Trusted central checker for stealth canaries (docs/DECISIONS.md D19).
//!
//! Runs the exact submission guard and official `lean --stdin --json` inside the center
//! sandbox against a verified [`LeanInstall`]. Only clean, deterministic error diagnostics
//! count as [`CheckVerdict::Rejected`]; any timeout, memory exhaustion, kill, truncation,
//! sandbox error, or unparseable non-zero exit maps to [`CheckVerdict::Inconclusive`] so an
//! infrastructure fault can never mint a canary that frames honest nodes.

mod diagnostics;

use crate::statement_compiler::{platform, prepare_work_dir, CompileGate, LeanInstall, Runner};
use diagnostics::classify_report;
use pmev_arbiter::guard_v2::{guard, GuardInput, LEAN_OPTIONS};
use pmev_contract::pm_v1::LeanPayload;
use pmev_sandbox::limits::{ExecSpec, Limits, MIB};
use pmev_scheduler::stealth_canary::{CheckVerdict, EdgeTask, TrustedChecker};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

const WORK_PREFIX: &str = "pmev-canary-";

#[derive(Debug, Clone)]
pub struct CanaryCheckerLimits {
    /// Hard OS sandbox budget, independent of the Lean process RSS check.
    pub memory_bytes: u64,
    pub threads: u16,
    pub wall_timeout: Duration,
    pub max_output_bytes: u64,
}

impl Default for CanaryCheckerLimits {
    fn default() -> Self {
        Self {
            memory_bytes: 4096 * MIB,
            threads: 1,
            wall_timeout: Duration::from_secs(120),
            max_output_bytes: 64 * MIB,
        }
    }
}

/// Runs Lean in the center sandbox to verify baselines and confirm canary candidates.
pub struct CenterCanaryChecker {
    install: Arc<LeanInstall>,
    work: PathBuf,
    limits: CanaryCheckerLimits,
    sandbox: Box<dyn Runner>,
    stop: Arc<AtomicBool>,
    compile_gate: Option<Arc<CompileGate>>,
}

impl CenterCanaryChecker {
    /// Uses the platform sandbox and shares a verified [`LeanInstall`]. `work` belongs to
    /// this checker alone and is cleared of leftovers from an earlier process.
    pub fn start(
        install: Arc<LeanInstall>,
        work: &Path,
        limits: CanaryCheckerLimits,
        stop: Arc<AtomicBool>,
    ) -> Result<Self, String> {
        let sandbox = platform::Sandbox::new().map_err(|error| error.to_string())?;
        for dir in install.compile_reads() {
            platform::allow_reading(dir).map_err(|error| error.to_string())?;
        }
        Self::with_runner(install, work, limits, stop, Box::new(sandbox))
    }

    pub(crate) fn with_runner(
        install: Arc<LeanInstall>,
        work: &Path,
        limits: CanaryCheckerLimits,
        stop: Arc<AtomicBool>,
        sandbox: Box<dyn Runner>,
    ) -> Result<Self, String> {
        if limits.threads == 0 || limits.memory_bytes < MIB || limits.wall_timeout.is_zero() {
            return Err("the canary checker needs valid resource limits".into());
        }
        let work = prepare_work_dir(work, WORK_PREFIX)
            .map_err(|error| format!("canary work directory: {error}"))?;
        Ok(Self {
            install,
            work,
            limits,
            sandbox,
            stop,
            compile_gate: None,
        })
    }

    /// Coordinate sandboxed canary Lean runs with `CenterCompiler` so background canary
    /// forging yields (`Inconclusive`) instead of stacking a concurrent cold Mathlib `lean`
    /// peak on top of active Formal statement compilation.
    pub(crate) fn with_compile_gate(mut self, gate: Arc<CompileGate>) -> Self {
        self.compile_gate = Some(gate);
        self
    }

    fn lean_args(&self) -> Vec<OsString> {
        let mut args: Vec<OsString> = LEAN_OPTIONS.iter().map(Into::into).collect();
        args.extend([
            "-M".into(),
            pmev_sandbox::limits::lean_rss_limit_mb(self.limits.memory_bytes / MIB)
                .to_string()
                .into(),
            "-j".into(),
            self.limits.threads.to_string().into(),
            "--stdin".into(),
            "--json".into(),
        ]);
        args
    }
}

impl TrustedChecker for CenterCanaryChecker {
    fn environment_fingerprint(&self) -> String {
        self.install.identity_hex()
    }

    fn check(&mut self, task: &EdgeTask) -> CheckVerdict {
        if self.stop.load(Ordering::Relaxed) || !task.required_modules.is_empty() {
            return CheckVerdict::Inconclusive;
        }
        let payload = LeanPayload {
            request: task.request.clone(),
            source: task.source.clone(),
            signatures: task.signatures.clone(),
            allowed_imports: task.allowed_imports.clone(),
            required_modules: task.required_modules.clone(),
            target_module: task.target_module.clone(),
            allow_sorry: task.allow_sorry,
            submitter_member_id: None,
        };
        // A mutation that trips the text guard is not a valid canary (LaneCanaries::insert
        // would drop it); mark inconclusive so `forge()` keeps trying other variants.
        let Ok(guarded) = guard(&GuardInput::from_payload(&payload)) else {
            return CheckVerdict::Inconclusive;
        };
        let _compile_permit = match &self.compile_gate {
            Some(gate) => match gate.try_acquire() {
                Some(permit) => Some(permit),
                None => {
                    tracing::debug!(
                        "deferring background canary check while statement compiler gate is busy"
                    );
                    return CheckVerdict::Inconclusive;
                }
            },
            None => None,
        };
        let scratch = match tempfile::Builder::new()
            .prefix(WORK_PREFIX)
            .tempdir_in(&self.work)
        {
            Ok(dir) => dir,
            Err(error) => {
                tracing::warn!(%error, "cannot create scratch directory for canary check");
                return CheckVerdict::Inconclusive;
            }
        };
        let mut env = match platform::environment(scratch.path()) {
            Ok(env) => env,
            Err(error) => {
                tracing::warn!(%error, "cannot prepare sandbox environment for canary check");
                return CheckVerdict::Inconclusive;
            }
        };
        env.extend(BTreeMap::from([(
            OsString::from("LEAN_PATH"),
            self.install.lean_path().to_os_string(),
        )]));
        let spec = ExecSpec {
            program: self.install.lean().to_path_buf(),
            args: self.lean_args(),
            env,
            read_only: self.install.compile_reads().to_vec(),
            scratch: scratch.path().to_path_buf(),
            outputs: Vec::new(),
            stdin: guarded.assembled.into_bytes(),
        };
        let mut limits = Limits::new(self.limits.memory_bytes, self.limits.wall_timeout);
        limits.max_file_bytes = self.limits.max_output_bytes;
        limits.scratch_bytes = self.limits.max_output_bytes.saturating_add(MIB);
        if !platform::MEASURES_PRESSURE {
            limits.watchdog.pressure = None;
        }
        let report = match self.sandbox.run(&spec, &limits, &self.stop) {
            Ok(report) => report,
            Err(error) => {
                tracing::warn!(%error, "sandbox failure during canary check");
                return CheckVerdict::Inconclusive;
            }
        };
        #[cfg(windows)]
        if initialization_failed(report.termination) {
            // Report once per process, without a job, worker, path or stderr.
            static WARNED: std::sync::Once = std::sync::Once::new();
            WARNED.call_once(|| {
                tracing::warn!(
                    "PMEV_CANARY_WINDOWS_INIT_FAILED: 沙箱内 Lean 初始化失败（0xC0000142），可能无法准备考题。若使用非交互式 SSH，请在同一账号已登录的 Windows 桌面复核。"
                );
            });
        }
        classify_report(&report, task.allow_sorry)
    }
}

#[cfg(any(windows, test))]
fn initialization_failed(status: pmev_sandbox::outcome::Termination) -> bool {
    use pmev_sandbox::outcome::Termination;
    status == Termination::Exited(0xC000_0142_u32 as i32)
}

#[cfg(test)]
#[test]
fn only_dll_init_exit_enables_the_windows_hint() {
    use pmev_sandbox::outcome::{KillReason, Termination};
    assert!(initialization_failed(Termination::Exited(-1_073_741_502)));
    for other in [
        Termination::Exited(0),
        Termination::Exited(-1_073_741_503),
        Termination::Signaled(-1_073_741_502),
        Termination::Killed(KillReason::WallTimeout),
    ] {
        assert!(!initialization_failed(other));
    }
}

#[cfg(test)]
mod tests;
