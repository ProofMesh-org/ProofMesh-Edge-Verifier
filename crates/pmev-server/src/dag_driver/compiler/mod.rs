//! Sandbox compilation and export of definitions, seals and frozen statements.

mod diagnostics;
mod sources;

use super::files::{read_regular, validate_rel_path, write_atomic_nested};
use super::kproof::verify_definitions_kproof;
use super::{
    generate_seal_source, module_relative_base, verify_seal_kproof, CompileError, LOG_TARGET,
};
use diagnostics::{classify_exporter_report, classify_lean_report, map_output_read_error};
pub(super) use sources::encode_source_module;
use sources::{join_lean_path, stage_upstream_oleans};

use crate::statement_compiler::{
    platform, prepare_work_dir, CompileGate, CompilerLimits, LeanInstall, Runner,
};
use pmev_arbiter::guard_v2::LEAN_OPTIONS;
use pmev_arbiter::kernel_pool::KProof;
use pmev_contract::edge_v2::SourceModule;
use pmev_contract::kproof_meta::{MAX_KPROOF_BYTES, SUBMISSION_MODULE};
use pmev_sandbox::limits::{ExecSpec, Limits, MIB};
use pmev_sandbox::outcome::{ExecReport, SandboxError};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

const WORK_PREFIX: &str = "pmev-dag-compile-";
pub(super) const OLEAN_OUT: &str = "module.olean";
const OLEAN_SERVER_OUT: &str = "module.olean.server";
const OLEAN_PRIVATE_OUT: &str = "module.olean.private";
pub(super) const KPROOF_OUT: &str = "module.kproof";

#[derive(Debug, Clone)]
pub struct DefinitionCompileRequest {
    pub environment_id: String,
    pub module_name: String,
    /// Complete Lean source with manifest-generated `import` header.
    pub assembled_source: String,
    /// Read-only directories holding center-compiled upstream `.olean` trees.
    pub upstream_olean_dirs: Vec<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledModule {
    /// Relative module paths (e.g. `Big/Defs.olean` and optional `.olean.server`/`.olean.private`)
    /// mapped to their exact compiled bytes.
    pub olean_files: BTreeMap<String, Vec<u8>>,
    /// Lowercase hex BLAKE3 digest of the primary public `.olean` file.
    pub public_olean_blake3: String,
    /// Raw `.kproof` exported directly from the center-compiled `.olean`.
    pub raw_kproof_bytes: Vec<u8>,
    /// Complete Lean source to ship to downstream edge workers via [`SourceModule`].
    pub source_for_edge: String,
}

impl CompiledModule {
    /// Encodes the compiled definition source as an `edge_v2` [`SourceModule`].
    pub fn to_source_module(&self, module_name: &str) -> Result<SourceModule, String> {
        encode_source_module(
            module_name,
            &self.source_for_edge,
            &self.public_olean_blake3,
        )
    }
}

#[derive(Debug, Clone)]
pub struct SealCompileRequest {
    pub environment_id: String,
    pub module_name: String,
    pub imports: BTreeSet<String>,
    pub deps: Vec<String>,
    pub signatures: Vec<String>,
    /// Verified theorem type digests (`constant_name -> 64-hex SHA-256`) from D39 review.
    pub expected_theorem_type_digests: BTreeMap<String, String>,
    /// Read-only directories holding center-compiled upstream `.olean` trees.
    pub upstream_olean_dirs: Vec<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledSeal {
    /// Relative module paths (e.g. `Big/A.olean` and optional sidecars) mapped to bytes.
    pub olean_files: BTreeMap<String, Vec<u8>>,
    /// Lowercase hex BLAKE3 digest of the primary public `.olean` file.
    pub public_olean_blake3: String,
    /// Raw `.kproof` exported from the center-compiled seal `.olean`, used by
    /// `dag_closure::assemble` for downstream proof modules.
    pub seal_kproof_bytes: Vec<u8>,
    /// Axiom-only Lean source shipped to downstream edge workers via [`SourceModule`].
    pub seal_source: String,
    /// Verified theorem signature digests extracted from `seal_kproof_bytes`.
    pub theorem_type_digests: BTreeMap<String, String>,
}

impl CompiledSeal {
    /// Encodes the generated seal source as an `edge_v2` [`SourceModule`].
    pub fn to_source_module(&self, module_name: &str) -> Result<SourceModule, String> {
        encode_source_module(module_name, &self.seal_source, &self.public_olean_blake3)
    }
}

#[derive(Debug, Clone)]
pub struct StatementCompileRequest {
    pub environment_id: String,
    /// The same Lean module path used for the edge proof, from the center's plan.
    pub module_name: String,
    /// Complete frozen statement source (`FrozenStatement::source`).
    pub frozen_source: String,
    /// Read-only directories holding center-compiled upstream `.olean` trees.
    pub upstream_olean_dirs: Vec<PathBuf>,
}

/// Compiles DAG `definitions` modules, `axiom`-only proof seals, and frozen statements at
/// the center. Implementations run in the sandbox in production and can be replaced by
/// deterministic fakes in unit/integration tests.
pub trait DagCompiler: Send + Sync {
    fn compile_definition(
        &self,
        req: DefinitionCompileRequest,
    ) -> Result<CompiledModule, CompileError>;

    fn compile_seal(&self, req: SealCompileRequest) -> Result<CompiledSeal, CompileError>;

    fn compile_statement(&self, req: StatementCompileRequest) -> Result<Vec<u8>, CompileError>;
}

/// Center-side sandboxed Lean compiler & `kproof-export` runner for DAG-L2 modules.
pub struct SandboxDagCompiler {
    installs: BTreeMap<String, Arc<LeanInstall>>,
    work: PathBuf,
    limits: CompilerLimits,
    sandbox: Box<dyn Runner>,
    stop: Arc<AtomicBool>,
    gate: Arc<CompileGate>,
}

struct ExportedBuild {
    olean_files: BTreeMap<String, Vec<u8>>,
    public_olean_blake3: String,
    raw_kproof_bytes: Vec<u8>,
}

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

    fn lean_args(&self, named_source: Option<(&Path, &Path)>) -> Vec<OsString> {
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

    /// Share the memory budget with statement compilation and canary generation.
    pub(crate) fn with_compile_gate(mut self, gate: Arc<CompileGate>) -> Self {
        self.gate = gate;
        self
    }

    /// Compiles `source` in the sandbox with `upstream_olean_dirs` staged read-only in
    /// `LEAN_PATH`, then runs `kproof-export` in a second sandbox.
    ///
    /// When `named_module` is `Some((module_name, rel_base))`, Lean compiles from a read-only
    /// `<src>/<rel_base>.lean` with `-R <src>` and exports under `module_name` so private
    /// helpers across distinct `definitions` modules never collide under `_stdin`.
    fn compile_and_export(
        &self,
        environment_id: &str,
        named_module: Option<(&str, &str)>,
        source: &str,
        upstream_olean_dirs: &[PathBuf],
        forbid_sorry: bool,
    ) -> Result<ExportedBuild, CompileError> {
        let Some(install) = self.installs.get(environment_id) else {
            return Err(CompileError::Inconclusive(
                "the center has no Lean installation for this environment".into(),
            ));
        };
        if self.stop.load(Ordering::Relaxed) {
            return Err(CompileError::Shutdown);
        }
        let _turn = self
            .gate
            .acquire(self.limits.queue_timeout, &self.stop)
            .map_err(|_| {
                if self.stop.load(Ordering::Relaxed) {
                    CompileError::Shutdown
                } else {
                    CompileError::ResourceLimit(
                        "no free center compilation slot before queue timeout".into(),
                    )
                }
            })?;
        let io_err = |what: &str, err: io::Error| {
            tracing::warn!(target: LOG_TARGET, %err, what, "DAG center compiler workspace error");
            CompileError::Inconclusive(format!("cannot prepare {what}"))
        };
        let job = tempfile::Builder::new()
            .prefix(WORK_PREFIX)
            .tempdir_in(&self.work)
            .map_err(|err| io_err("compile workspace", err))?;
        let mk = |name: &str| {
            let path = job.path().join(name);
            fs::create_dir(&path).map(|()| path)
        };
        let compile_dir = mk("compile").map_err(|err| io_err("compile directory", err))?;
        let handover = mk("handover").map_err(|err| io_err("handover directory", err))?;
        let export_dir = mk("export").map_err(|err| io_err("export directory", err))?;

        let mut read_only = install.compile_reads().to_vec();
        let lean_path = if upstream_olean_dirs.is_empty() {
            install.lean_path().to_os_string()
        } else {
            let upstream_view = mk("upstream").map_err(|err| io_err("upstream directory", err))?;
            stage_upstream_oleans(
                &upstream_view,
                upstream_olean_dirs,
                self.limits.max_output_bytes,
            )?;
            platform::allow_reading(&upstream_view).map_err(|err| {
                tracing::warn!(target: LOG_TARGET, %err, "cannot grant read-only access to upstream olean view");
                CompileError::Inconclusive("cannot mount upstream artifacts read-only".into())
            })?;
            read_only.push(upstream_view.clone());
            join_lean_path(&upstream_view, install.lean_path())?
        };

        let (named_source, stdin) = if let Some((_, rel_base)) = named_module {
            let src_dir = mk("src").map_err(|err| io_err("source directory", err))?;
            let rel_lean = format!("{rel_base}.lean");
            validate_rel_path(&rel_lean)
                .map_err(|err| CompileError::Inconclusive(format!("invalid source path: {err}")))?;
            let src_file = src_dir.join(&rel_lean);
            write_atomic_nested(&src_dir, &src_file, source.as_bytes())
                .map_err(|err| io_err("module source file", err))?;
            platform::allow_reading(&src_dir).map_err(|err| {
                tracing::warn!(target: LOG_TARGET, %err, "cannot grant read-only access to module source dir");
                CompileError::Inconclusive("cannot mount module source read-only".into())
            })?;
            read_only.push(src_dir.clone());
            (Some((src_dir, src_file)), Vec::new())
        } else {
            (None, source.as_bytes().to_vec())
        };

        let mut compile_env = platform::environment(&compile_dir).map_err(|err| {
            tracing::warn!(target: LOG_TARGET, %err, "sandbox environment setup failed");
            CompileError::Inconclusive("cannot build sandbox environment for Lean".into())
        })?;
        compile_env.insert("LEAN_PATH".into(), lean_path);

        let lean_args = self.lean_args(
            named_source
                .as_ref()
                .map(|(root, file)| (root.as_path(), file.as_path())),
        );
        let compile_spec = ExecSpec {
            program: install.lean().to_path_buf(),
            args: lean_args,
            env: compile_env,
            read_only,
            scratch: compile_dir.clone(),
            outputs: vec![
                OLEAN_OUT.into(),
                OLEAN_SERVER_OUT.into(),
                OLEAN_PRIVATE_OUT.into(),
            ],
            stdin,
        };
        let compile_report =
            self.run_sandbox("compiler", &compile_spec, self.limits.compile_timeout)?;
        classify_lean_report(&compile_report, forbid_sorry)?;

        let primary_path = PathBuf::from(OLEAN_OUT);
        if !compile_report.outputs.contains(&primary_path) {
            return Err(CompileError::Inconclusive(
                "Lean produced no .olean output".into(),
            ));
        }
        let max_bytes = self.limits.max_output_bytes;
        let primary_olean = read_regular(&compile_dir.join(OLEAN_OUT), max_bytes)
            .map_err(|err| map_output_read_error("compiler .olean", err))?;
        let public_olean_blake3 = blake3::hash(&primary_olean).to_hex().to_string();

        let mut olean_files = BTreeMap::new();
        let base_key = named_module.map_or("module", |(_, rel_base)| rel_base);
        olean_files.insert(format!("{base_key}.olean"), primary_olean.clone());

        platform::allow_reading(&handover).map_err(|err| {
            tracing::warn!(target: LOG_TARGET, %err, "cannot grant read-only access to handover directory");
            CompileError::Inconclusive("cannot prepare export handover".into())
        })?;
        let handover_olean = handover.join(OLEAN_OUT);
        fs::write(&handover_olean, &primary_olean).map_err(|err| io_err("handover .olean", err))?;

        for (out_name, suffix) in [
            (OLEAN_SERVER_OUT, ".olean.server"),
            (OLEAN_PRIVATE_OUT, ".olean.private"),
        ] {
            if compile_report.outputs.contains(&PathBuf::from(out_name)) {
                let sidecar = read_regular(&compile_dir.join(out_name), max_bytes)
                    .map_err(|err| map_output_read_error(out_name, err))?;
                fs::write(handover.join(out_name), &sidecar)
                    .map_err(|err| io_err(out_name, err))?;
                olean_files.insert(format!("{base_key}{suffix}"), sidecar);
            }
        }

        let mut export_env = platform::environment(&export_dir).map_err(|err| {
            tracing::warn!(target: LOG_TARGET, %err, "sandbox environment setup failed for exporter");
            CompileError::Inconclusive("cannot build sandbox environment for exporter".into())
        })?;
        export_env.insert("LEAN_ABORT_ON_PANIC".into(), "1".into());
        let export_module_name = named_module.map_or(SUBMISSION_MODULE, |(name, _)| name);
        let export_spec = ExecSpec {
            program: install.exporter().to_path_buf(),
            args: vec![
                export_module_name.into(),
                handover_olean.into(),
                KPROOF_OUT.into(),
            ],
            env: export_env,
            read_only: vec![install.exporter_dir().to_path_buf(), handover],
            scratch: export_dir.clone(),
            outputs: vec![KPROOF_OUT.into()],
            stdin: Vec::new(),
        };
        let export_report =
            self.run_sandbox("exporter", &export_spec, self.limits.export_timeout)?;
        classify_exporter_report(&export_report)?;
        if !export_report.outputs.contains(&PathBuf::from(KPROOF_OUT)) {
            return Err(CompileError::Inconclusive(
                "kproof-export wrote no output file".into(),
            ));
        }
        let kproof_limit = self.limits.max_output_bytes.min(MAX_KPROOF_BYTES);
        let raw_kproof_bytes = read_regular(&export_dir.join(KPROOF_OUT), kproof_limit)
            .map_err(|err| map_output_read_error("exported .kproof", err))?;
        KProof::from_bytes(raw_kproof_bytes.clone()).map_err(|err| {
            tracing::warn!(target: LOG_TARGET, %err, "kproof-export wrote an invalid .kproof");
            CompileError::Inconclusive(format!("exporter wrote an unusable .kproof: {err}"))
        })?;
        Ok(ExportedBuild {
            olean_files,
            public_olean_blake3,
            raw_kproof_bytes,
        })
    }

    fn run_sandbox(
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

impl DagCompiler for SandboxDagCompiler {
    fn compile_definition(
        &self,
        req: DefinitionCompileRequest,
    ) -> Result<CompiledModule, CompileError> {
        let rel_base = module_relative_base(&req.module_name)?;
        let built = self.compile_and_export(
            &req.environment_id,
            Some((&req.module_name, &rel_base)),
            &req.assembled_source,
            &req.upstream_olean_dirs,
            true,
        )?;
        // Definitions modules must not declare axioms, unsafe/partial defs, or use sorry.
        verify_definitions_kproof(&built.raw_kproof_bytes)?;
        Ok(CompiledModule {
            olean_files: built.olean_files,
            public_olean_blake3: built.public_olean_blake3,
            raw_kproof_bytes: built.raw_kproof_bytes,
            source_for_edge: req.assembled_source,
        })
    }

    fn compile_seal(&self, req: SealCompileRequest) -> Result<CompiledSeal, CompileError> {
        let rel_base = module_relative_base(&req.module_name)?;
        let seal_source = generate_seal_source(&req.imports, &req.deps, &req.signatures)?;
        let built = self.compile_and_export(
            &req.environment_id,
            Some((&req.module_name, &rel_base)),
            &seal_source,
            &req.upstream_olean_dirs,
            true,
        )?;
        // D30 / D39: seal axioms must match every verified proof theorem's exact type digest.
        let theorem_type_digests =
            verify_seal_kproof(&built.raw_kproof_bytes, &req.expected_theorem_type_digests)?;
        Ok(CompiledSeal {
            olean_files: built.olean_files,
            public_olean_blake3: built.public_olean_blake3,
            seal_kproof_bytes: built.raw_kproof_bytes,
            seal_source,
            theorem_type_digests,
        })
    }

    fn compile_statement(&self, req: StatementCompileRequest) -> Result<Vec<u8>, CompileError> {
        let rel_base = module_relative_base(&req.module_name)?;
        let built = self.compile_and_export(
            &req.environment_id,
            Some((&req.module_name, &rel_base)),
            &req.frozen_source,
            &req.upstream_olean_dirs,
            true,
        )?;
        Ok(built.raw_kproof_bytes)
    }
}
