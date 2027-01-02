//! 执行已准备的任务，归类编译结果并处理正式档凭证。

use std::ffi::OsString;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use pmev_contract::edge_v2::{
    ClaimAssignment, DeliveryMode, DraftPassedReport, EdgeResult, ExecutionPhase,
};
use pmev_contract::pm_v1::FailureClass;
use pmev_sandbox::limits::MIB;
use pmev_sandbox::outcome::{ExecReport, SandboxError};
use pmev_sandbox::workspace_asm::{CrossVolume, JobWorkspace};

use super::upload::upload;
use super::{
    entries, fresh_dir, sandbox_limits, Certificate, ExportRequest, KproofExporter, LeanEngine,
    PreparedJob, Run, Toolchain, DAG_MODULE, MIN_PID_RETRY_TIME, PROBE_TIMEOUT,
};
use crate::host::usable_swap;
use crate::log;
use crate::loop_runner::{infra_fault, JobControl, Submission};
use crate::pch_cache::{
    should_poison_pch_and_retry, DEFAULT_IMPORT_WORKERS, LEAN_IMPORT_WORKERS_ENV,
};
use crate::verdict::{classify, rejected, stopped_by_limits, Expectation, Redactor, Verdict};

impl LeanEngine {
    /// 用每个工具链实际导出一次小证明，全部成功才声明正式档能力。
    ///
    /// 领单时能力与工具链是分开上报的，说不出“只有某个版本能做正式档”，
    /// 所以有一个工具链导不出就整体不接正式档，免得接到做不了的任务。
    pub fn enable_export(&mut self, exporter: Box<dyn KproofExporter>) -> Result<(), String> {
        for (name, toolchain) in &self.toolchains {
            self.probe_export(&*exporter, toolchain)
                .map_err(|error| format!("{name}: {error}"))?;
        }
        self.exporter = Some(exporter);
        Ok(())
    }

    fn probe_export(
        &self,
        exporter: &dyn KproofExporter,
        toolchain: &Toolchain,
    ) -> Result<(), String> {
        let workspace = JobWorkspace::assemble(
            self.store.root(),
            &self.jobs_root,
            "probe",
            &[],
            CrossVolume::Reject,
        )
        .map_err(|error| error.to_string())?;
        let request = ExportRequest {
            toolchain,
            workspace: &workspace,
            named_source: None,
            base_lib: None,
            source: b"theorem t : True := trivial\n",
            lean_args: &["--json".into()],
            limits: sandbox_limits(2048 * MIB, 0, PROBE_TIMEOUT, 64),
            extra_read_only: &[],
            extra_env: &[],
        };
        let control = JobControl::new(Instant::now() + 2 * PROBE_TIMEOUT);
        let outcome = exporter
            .export(&request, &*self.sandbox, &control)
            .map_err(|error| error.to_string())?;
        match outcome.certificate {
            Some(Certificate::Written(path)) => match upload(&path, false, true) {
                Ok(_) => Ok(()),
                Err(_) => Err("the export program wrote no usable certificate".into()),
            },
            Some(Certificate::Failed(report)) => {
                Err(format!("export failed: {:?}", report.termination))
            }
            None => Err(format!(
                "the test source did not compile: {:?}",
                outcome.compile.termination
            )),
        }
    }

    fn redactor(&self, workspace: &JobWorkspace, toolchain: &Toolchain) -> Redactor {
        let mut redact = Redactor::default();
        redact.add(workspace.root(), "<job>");
        redact.add(&toolchain.root, "<toolchain>");
        redact.add(self.store.root(), "<cache>");
        if let Some(cache) = &self.pch_cache {
            redact.add(cache.root(), "<pch>");
        }
        if let Some(home) = &self.home {
            redact.add(home, "<home>");
        }
        redact
    }

    pub(super) fn execute_inner(
        &self,
        mut prepared: PreparedJob,
        job: &ClaimAssignment,
        control: &JobControl,
    ) -> Result<Submission, Submission> {
        let spec = &job.execution_spec;
        if prepared.dag.as_ref().map(|d| d.matches(job))
            != (spec.capability == DAG_MODULE).then_some(true)
        {
            return Err(infra_fault(
                FailureClass::Environment,
                "DAG assignment changed after preparation",
            ));
        }
        let toolchain = self.toolchains.get(&spec.toolchain).ok_or_else(|| {
            infra_fault(FailureClass::Environment, "the toolchain is not installed")
        })?;
        let base_lib_buf = prepared
            .base_view
            .as_ref()
            .map(|view| view.workspace.lib_dir());
        let base_lib = base_lib_buf.as_deref();
        let mut redact = self.redactor(&prepared.workspace, toolchain);
        if let Some(view) = &prepared.base_view {
            redact.add(view.workspace.root(), "<base>");
        }
        let run = Run {
            spec,
            toolchain,
            control,
            ends: Instant::now() + Duration::from_secs(spec.timeout_secs.into()),
            swap: usable_swap().min(u64::from(spec.zram_cap_mb) * MIB),
            redact,
        };

        let modules = &job.dependency_plan.compile_from_source_modules;
        if modules.len() != prepared.builds.len() {
            return Err(infra_fault(
                FailureClass::Environment,
                "dependency count changed after preparation",
            ));
        }
        if !prepared.builds.is_empty() {
            control.set_phase(ExecutionPhase::CompilingLocalDeps);
        }
        for (build, module) in std::mem::take(&mut prepared.builds)
            .into_iter()
            .zip(modules)
        {
            let files = self.build_dependency(
                &build,
                &module.source_zst_b64,
                &run,
                &prepared.workspace,
                prepared.base_view.as_deref(),
            )?;
            prepared
                .workspace
                .add_library_files(self.store.root(), &entries(&files), CrossVolume::Reject)
                .map_err(|error| run.sandbox_fault(&error))?;
            prepared.files.extend(files);
        }

        control.set_phase(ExecutionPhase::ElaboratingTarget);
        let formal = spec.delivery_mode != DeliveryMode::DraftDiagnostics;
        let (compile, certificate) = if formal {
            self.compile_and_export(&run, &prepared, base_lib)?
        } else {
            let source = std::mem::take(&mut prepared.source);
            let report = self.run_draft_target(&run, &prepared, base_lib, source)?;
            (report, None)
        };
        // Capture the actual target report before classification, including
        // rejected proofs and interrupted runs. Never measure uploads as Lean.
        use pmev_contract::metrics::{CompileSample, CompileStop};
        use pmev_sandbox::outcome::{KillReason, Termination};
        let _ = control.compile.set(CompileSample {
            wall_ms: u64::try_from(compile.wall_time.as_millis()).unwrap_or(u64::MAX),
            peak_bytes: compile.peak_memory_bytes,
            limit_bytes: compile.memory_limit_bytes,
            stop: match compile.termination {
                Termination::Killed(KillReason::MemoryLimit) => CompileStop::MemoryLimit,
                Termination::Killed(KillReason::Cancelled | KillReason::FileSizeLimit) => {
                    CompileStop::Other
                }
                Termination::Signaled(_) | Termination::Killed(_) => CompileStop::Interrupted,
                Termination::Exited(_) => CompileStop::Other,
            },
        });
        let want = Expectation {
            memory_bytes: run.memory_bytes(),
            lean_version: &toolchain.version,
            allow_sorry: spec.allow_sorry,
            targets: &job.target_payload.target_constants,
            seals: prepared.dag.as_ref().map(|dag| &dag.seals),
        };
        let diagnostics = match classify(&compile, &want, &run.redact) {
            Verdict::Passed(diagnostics) => diagnostics,
            Verdict::Rejected(diagnostics) => return Ok(rejected(diagnostics)),
            Verdict::Fault(fault) => return Err(fault),
        };
        if !formal {
            return Ok(EdgeResult::DraftPassed(DraftPassedReport { diagnostics }).into());
        }
        match certificate {
            Some(Certificate::Written(path)) => upload(
                &path,
                self.kpz2_negotiated.load(Ordering::Relaxed),
                self.prefer_identity_upload,
            ),
            // 源码已经编译通过，导出失败不能说成证明有错。
            Some(Certificate::Failed(report)) => {
                Err(match stopped_by_limits(&report, run.memory_bytes()) {
                    Some(Verdict::Fault(fault)) => fault,
                    _ => infra_fault(
                        FailureClass::Environment,
                        &run.redact.clean(&format!(
                            "certificate export failed ({:?})\n{}",
                            report.termination,
                            String::from_utf8_lossy(&report.stderr.bytes).trim()
                        )),
                    ),
                })
            }
            None => Err(infra_fault(
                FailureClass::Environment,
                "the exporter produced no certificate",
            )),
        }
    }

    fn compile_and_export(
        &self,
        run: &Run<'_>,
        prepared: &PreparedJob,
        base_lib: Option<&Path>,
    ) -> Result<(ExecReport, Option<Certificate>), Submission> {
        let exporter = self.exporter.as_ref().ok_or_else(|| {
            infra_fault(
                FailureClass::Environment,
                "this worker cannot export certificates",
            )
        })?;
        let base_args = self.lean_args_for_target(run.spec);
        let target = if let Some(dag) = &prepared.dag {
            let file = format!("{}.lean", dag.target.replace('.', "/"));
            let path = prepared
                .workspace
                .write_source(&file, &prepared.source)
                .map_err(|error| run.sandbox_fault(&error))?;
            Some((dag.target.as_str(), path))
        } else {
            None
        };
        let named_source = target.as_ref().map(|(name, path)| (*name, path.as_path()));
        let pch = if named_source.is_none() {
            self.acquire_pch(run, prepared, base_lib, &prepared.source, &base_args)
        } else {
            None
        };
        fresh_dir(&prepared.workspace.scratch_dir())
            .map_err(|error| run.sandbox_fault(&SandboxError::io("reset scratch")(error)))?;

        let (lean_args, extra_ro, extra_env) = match &pch {
            Some(snap) => {
                let mut args = base_args.clone();
                args.push(format!("--incr-load={}", snap.snap_path().display()).into());
                (
                    args,
                    snap.sandbox_read_only_paths(),
                    vec![(
                        OsString::from(LEAN_IMPORT_WORKERS_ENV),
                        OsString::from(DEFAULT_IMPORT_WORKERS),
                    )],
                )
            }
            None => (base_args.clone(), Vec::new(), Vec::new()),
        };

        let request = ExportRequest {
            toolchain: run.toolchain,
            workspace: &prepared.workspace,
            base_lib,
            source: &prepared.source,
            named_source,
            lean_args: &lean_args,
            limits: run.limits()?,
            extra_read_only: &extra_ro,
            extra_env: &extra_env,
        };
        let outcome = exporter
            .export(&request, &*self.sandbox, run.control)
            .map_err(|error| run.sandbox_fault(&error))?;

        if let Some(snap) = pch {
            if outcome.certificate.is_none()
                && should_poison_pch_and_retry(&outcome.compile, run.memory_bytes())
            {
                if let Some(cache) = &self.pch_cache {
                    cache.poison(&snap, &outcome.compile);
                }
                drop(snap);
                if run.remaining() >= MIN_PID_RETRY_TIME {
                    fresh_dir(&prepared.workspace.scratch_dir()).map_err(|error| {
                        run.sandbox_fault(&SandboxError::io("reset scratch")(error))
                    })?;
                    let cold_request = ExportRequest {
                        toolchain: run.toolchain,
                        workspace: &prepared.workspace,
                        base_lib,
                        source: &prepared.source,
                        named_source,
                        lean_args: &base_args,
                        limits: run.limits()?,
                        extra_read_only: &[],
                        extra_env: &[],
                    };
                    log!(
                        "PCH formal compile failed abnormally ({:?}), retrying cold",
                        outcome.compile.termination
                    );
                    let retry = exporter
                        .export(&cold_request, &*self.sandbox, run.control)
                        .map_err(|error| run.sandbox_fault(&error))?;
                    return Ok((retry.compile, retry.certificate));
                }
                log!(
                    "PCH formal compile failed abnormally ({:?}), too little time for cold retry",
                    outcome.compile.termination
                );
                return Ok((outcome.compile, outcome.certificate));
            }
            drop(snap);
        }

        if outcome.certificate.is_none() && self.can_retry_serial(run, &outcome.compile) {
            log!(
                "formal compile hit process limit (pids_hits={}); retrying serially with -j 1 -DElab.async=false",
                outcome.compile.process_limit_hits
            );
            fresh_dir(&prepared.workspace.scratch_dir())
                .map_err(|error| run.sandbox_fault(&SandboxError::io("reset scratch")(error)))?;
            let serial_args = self.serial_lean_args(run.spec);
            let retry_request = ExportRequest {
                toolchain: run.toolchain,
                workspace: &prepared.workspace,
                base_lib,
                source: &prepared.source,
                named_source,
                lean_args: &serial_args,
                limits: run.limits()?,
                extra_read_only: &[],
                extra_env: &[],
            };
            let retry = exporter
                .export(&retry_request, &*self.sandbox, run.control)
                .map_err(|error| run.sandbox_fault(&error))?;
            return Ok((retry.compile, retry.certificate));
        }
        Ok((outcome.compile, outcome.certificate))
    }
}
