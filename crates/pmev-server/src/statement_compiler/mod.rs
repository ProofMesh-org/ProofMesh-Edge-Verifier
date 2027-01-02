//! Compiles frozen statements at the center (docs/DECISIONS.md D16, D30).
//!
//! The statement lock compares an edge proof with what this module produces, so nothing here
//! may come from an edge worker. The frozen source is still outside content: elaborating it
//! can run arbitrary code, hence both the compiler and the exporter run in the sandbox, cut
//! off from the network and with bounded time, memory and output.
//!
//! What the programs read is checked against digests when the server starts: the native files
//! of the toolchain, the exporter, and every library file listed in the signed manifests.
//! Unlisted files are refused. A change made after that check is not noticed, so none of these
//! files may be writable for the account of the server.
//!
//! Finished exports are kept in memory only. No other program can write there, and the key
//! covers everything the result depends on.

mod cache;
mod files;
mod imports;
mod install;
mod sandbox;
mod snapshots;

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use pmev_arbiter::final_review::StatementCompiler;
use pmev_arbiter::guard_v2::{FrozenStatement, LEAN_OPTIONS};
use pmev_arbiter::kernel_pool::KProof;
use pmev_cas::packfile::VerifiedManifest;
use pmev_contract::kproof_meta::SUBMISSION_MODULE;
use pmev_sandbox::limits::{ExecSpec, Limits, MIB};
use pmev_sandbox::outcome::{KillReason, SandboxError, Termination};

use cache::{Cache, Fields};
pub(crate) use files::prepare_work_dir;
use files::{prepare_work, read_regular};
pub(crate) use sandbox::{platform, CompileGate, CompilePermit, Runner};
use snapshots::HeaderSnapshotCache;

const WORK_PREFIX: &str = "pmev-statement-";
const HEADER_DIR: &str = "header-snapshots";
const OLEAN: &str = "statement.olean";
const KPROOF: &str = "statement.kproof";
/// How much of a compiler message goes to the log.
const MAX_LOGGED_BYTES: usize = 2_000;

/// One search path directory with the signed manifests that describe all of it.
pub struct LibraryRoot {
    pub dir: PathBuf,
    pub packs: Vec<VerifiedManifest>,
}

pub struct LeanInstallConfig {
    /// The name the manifests were signed for, for example `leanprover/lean4:v4.36.0`.
    pub toolchain: String,
    /// Directory that holds `bin` and `lib`.
    pub root: PathBuf,
    /// SHA-256 of every program and shared library below `root`, by relative path with `/`.
    pub native: BTreeMap<String, String>,
    /// `kproof-export`, in a directory of its own.
    pub exporter: PathBuf,
    pub exporter_sha256: String,
    /// In search order. `lib/lean` of the toolchain has to be one of them, because Lean
    /// searches it in any case.
    pub library: Vec<LibraryRoot>,
}

/// An installation whose files matched their digests.
#[derive(Debug)]
pub struct LeanInstall {
    lean: PathBuf,
    exporter: PathBuf,
    lean_path: OsString,
    compile_reads: Vec<PathBuf>,
    exporter_dir: PathBuf,
    /// Covers every name and digest checked by [`LeanInstall::verify`].
    identity: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallError(String);

#[derive(Debug, Clone)]
pub struct CompilerLimits {
    /// Hard OS sandbox budget. Lean also counts shared, mapped library pages.
    pub memory_bytes: u64,
    pub threads: u16,
    pub compile_timeout: Duration,
    pub export_timeout: Duration,
    /// Largest `.olean` and `.kproof` of a frozen statement.
    pub max_output_bytes: u64,
    /// Statements compiled at the same time.
    pub parallel: usize,
    /// How long a statement may wait for its turn.
    pub queue_timeout: Duration,
    pub cache_bytes: usize,
    /// Maximum number of exact-import-header Lean `--incr-header-save` snapshots kept on disk
    /// (`0` disables incremental header reuse). Default `4` caps full-Mathlib tmpfs footprint
    /// at ~1.0-1.2 GiB while capturing >80% of clean eligible corpus hits.
    pub max_header_snapshots: usize,
}

impl Default for CompilerLimits {
    fn default() -> Self {
        Self {
            memory_bytes: 4096 * MIB,
            threads: 1,
            compile_timeout: Duration::from_secs(120),
            export_timeout: Duration::from_secs(60),
            max_output_bytes: 128 * MIB,
            parallel: 1,
            queue_timeout: Duration::from_secs(300),
            cache_bytes: 256 * MIB as usize,
            max_header_snapshots: 4,
        }
    }
}

pub struct CenterCompiler {
    installs: BTreeMap<String, Arc<LeanInstall>>,
    work: PathBuf,
    header_dir: PathBuf,
    header_seq: AtomicU64,
    limits: CompilerLimits,
    sandbox: Box<dyn Runner>,
    stop: Arc<AtomicBool>,
    gate: Arc<CompileGate>,
    cache: Mutex<Cache>,
    header_cache: Mutex<HeaderSnapshotCache>,
}

impl CenterCompiler {
    /// `installs` maps environment ids to installations. `work` belongs to this process alone
    /// and is cleared of what a killed predecessor left. Setting `stop` ends running programs.
    pub fn start(
        installs: BTreeMap<String, Arc<LeanInstall>>,
        work: &Path,
        limits: CompilerLimits,
        stop: Arc<AtomicBool>,
    ) -> Result<Self, String> {
        let sandbox = platform::Sandbox::new().map_err(|error| error.to_string())?;
        for install in installs.values() {
            for dir in install.compile_reads.iter().chain([&install.exporter_dir]) {
                platform::allow_reading(dir).map_err(|error| error.to_string())?;
            }
        }
        Self::with_runner(installs, work, limits, stop, Box::new(sandbox))
    }

    fn with_runner(
        installs: BTreeMap<String, Arc<LeanInstall>>,
        work: &Path,
        limits: CompilerLimits,
        stop: Arc<AtomicBool>,
        sandbox: Box<dyn Runner>,
    ) -> Result<Self, String> {
        if installs.is_empty() || limits.parallel == 0 || limits.threads == 0 {
            return Err("the statement compiler needs an installation and a thread".into());
        }
        let work = prepare_work(work).map_err(|error| format!("work directory: {error}"))?;
        let header_dir = work.join(HEADER_DIR);
        // Remove any stale snapshots left by a crashed predecessor; the directory itself is
        // created lazily on the first published snapshot so idle/no-import runs stay clean.
        let _ = fs::remove_dir_all(&header_dir);
        Ok(Self {
            installs,
            work,
            header_dir,
            header_seq: AtomicU64::new(0),
            cache: Mutex::new(Cache::new(limits.cache_bytes)),
            header_cache: Mutex::new(HeaderSnapshotCache::new(limits.max_header_snapshots)),
            gate: CompileGate::new(limits.parallel),
            limits,
            sandbox,
            stop,
        })
    }

    /// Returns the shared concurrency gate so background sandboxed Lean callers
    /// (`CenterCanaryChecker`) coordinate with live statement compilation.
    pub(crate) fn compile_gate(&self) -> Arc<CompileGate> {
        Arc::clone(&self.gate)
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
            "-o".into(),
            OLEAN.into(),
        ]);
        args
    }

    fn wait_for_turn(&self) -> Result<CompilePermit, String> {
        self.gate.acquire(self.limits.queue_timeout, &self.stop)
    }

    fn build(
        &self,
        install: &LeanInstall,
        environment_id: &str,
        source: &str,
    ) -> Result<KProof, String> {
        let io = |error: io::Error| {
            tracing::warn!(%error, "cannot prepare a frozen statement");
            "cannot prepare the compilation of the frozen statement".to_owned()
        };
        let header_snap = self.header_snapshot_for(install, environment_id, source);
        let job = tempfile::Builder::new()
            .prefix(WORK_PREFIX)
            .tempdir_in(&self.work)
            .map_err(io)?;
        let dir = |name: &str| {
            let path = job.path().join(name);
            fs::create_dir(&path).map(|()| path)
        };
        let compile_dir = dir("compile").map_err(io)?;
        let handover = dir("handover").map_err(io)?;
        let export_dir = dir("export").map_err(io)?;

        let olean = if let Some((snap_key, handle)) = header_snap {
            let mut args = self.lean_args();
            let mut flag = OsString::from("--incr-load=");
            flag.push(&handle.snap_path);
            args.push(flag);
            let mut read_only = install.compile_reads.clone();
            read_only.push(self.header_dir.clone());
            match self.run(
                "compiler",
                ExecSpec {
                    program: install.lean.clone(),
                    args,
                    env: BTreeMap::from([("LEAN_PATH".into(), install.lean_path.clone())]),
                    read_only,
                    scratch: compile_dir,
                    outputs: vec![OLEAN.into()],
                    stdin: source.into(),
                },
                self.limits.compile_timeout,
            ) {
                Ok(bytes) => bytes,
                Err(err) if self.stop.load(Ordering::Relaxed) => return Err(err),
                Err(err) => {
                    // Corrupted/stale `.snap` can crash Lean `--incr-load` (e.g. SIGSEGV);
                    // evict the snapshot and transparently retry once cold without `--incr-load`.
                    tracing::warn!(
                        %err,
                        "incremental header load failed; invalidating snapshot and retrying cold"
                    );
                    self.header_cache
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .invalidate(&snap_key, &handle);
                    drop(handle);
                    let cold_dir = dir("compile-cold").map_err(io)?;
                    self.run(
                        "compiler",
                        ExecSpec {
                            program: install.lean.clone(),
                            args: self.lean_args(),
                            env: BTreeMap::from([("LEAN_PATH".into(), install.lean_path.clone())]),
                            read_only: install.compile_reads.clone(),
                            scratch: cold_dir,
                            outputs: vec![OLEAN.into()],
                            stdin: source.into(),
                        },
                        self.limits.compile_timeout,
                    )?
                }
            }
        } else {
            self.run(
                "compiler",
                ExecSpec {
                    program: install.lean.clone(),
                    args: self.lean_args(),
                    env: BTreeMap::from([("LEAN_PATH".into(), install.lean_path.clone())]),
                    read_only: install.compile_reads.clone(),
                    scratch: compile_dir,
                    outputs: vec![OLEAN.into()],
                    stdin: source.into(),
                },
                self.limits.compile_timeout,
            )?
        };

        // Files inherit the permission of the directory when they are created in it.
        platform::allow_reading(&handover).map_err(|error| {
            tracing::warn!(%error, "cannot open the handover directory");
            "cannot prepare the export of the frozen statement".to_owned()
        })?;
        let input = handover.join(OLEAN);
        fs::write(&input, olean).map_err(io)?;
        let kproof = self.run(
            "exporter",
            ExecSpec {
                program: install.exporter.clone(),
                args: vec![SUBMISSION_MODULE.into(), input.into(), KPROOF.into()],
                env: BTreeMap::from([("LEAN_ABORT_ON_PANIC".into(), "1".into())]),
                read_only: vec![install.exporter_dir.clone(), handover],
                scratch: export_dir,
                outputs: vec![KPROOF.into()],
                stdin: Vec::new(),
            },
            self.limits.export_timeout,
        )?;
        KProof::from_bytes(kproof).map_err(|error| {
            tracing::warn!(%error, "the exporter wrote an unusable file");
            "the exporter wrote an unusable file".to_owned()
        })
    }

    /// Runs one program and returns its only output file.
    fn run(&self, what: &str, mut spec: ExecSpec, wall: Duration) -> Result<Vec<u8>, String> {
        let unavailable = |error: SandboxError| {
            tracing::warn!(%error, what, "sandbox failure on a frozen statement");
            format!("the sandbox could not run the {what} for the frozen statement")
        };
        spec.env
            .extend(platform::environment(&spec.scratch).map_err(unavailable)?);
        let mut limits = Limits::new(self.limits.memory_bytes, wall);
        limits.max_file_bytes = self.limits.max_output_bytes;
        limits.scratch_bytes = self.limits.max_output_bytes.saturating_add(MIB);
        if !platform::MEASURES_PRESSURE {
            limits.watchdog.pressure = None;
        }
        let report = self
            .sandbox
            .run(&spec, &limits, &self.stop)
            .map_err(unavailable)?;
        if !report.success() {
            tracing::warn!(
                what,
                termination = ?report.termination,
                stdout = %head(&report.stdout.bytes),
                stderr = %head(&report.stderr.bytes),
                "no export of a frozen statement"
            );
            return Err(match report.termination {
                Termination::Killed(KillReason::WallTimeout) => {
                    format!("the {what} exceeded its time limit on the frozen statement")
                }
                Termination::Killed(KillReason::Cancelled) => "the server is shutting down".into(),
                _ if report.resource_limited() => {
                    format!("the {what} exceeded a resource limit on the frozen statement")
                }
                _ => format!("the {what} refused the frozen statement"),
            });
        }
        let output = &spec.outputs[0];
        if !report.outputs.contains(output) {
            return Err(format!("the {what} wrote nothing for the frozen statement"));
        }
        read_regular(&spec.scratch.join(output), self.limits.max_output_bytes).map_err(|error| {
            tracing::warn!(%error, what, "cannot read an output");
            format!("the {what} left an unreadable file for the frozen statement")
        })
    }
}

impl StatementCompiler for CenterCompiler {
    fn compile_submission(
        &self,
        environment: &str,
        source: &pmev_arbiter::guard_v2::GuardedSource,
    ) -> Result<KProof, String> {
        let install = self
            .installs
            .get(environment)
            .ok_or("no center toolchain for this submission")?;
        // The frozen statement cache is never a substitute for compiling a proof body.
        let _turn = self.wait_for_turn()?;
        self.build(install, environment, &source.assembled)
    }

    fn compile(
        &self,
        environment_id: &str,
        module: &str,
        frozen: &FrozenStatement,
    ) -> Result<KProof, String> {
        // Lean gives a file read from stdin this name and no other.
        if module != SUBMISSION_MODULE {
            return Err("the frozen statement cannot be compiled under this module name".into());
        }
        let Some(install) = self.installs.get(environment_id) else {
            return Err("the center has no Lean installation for this environment".into());
        };
        let key = self.key(install, environment_id, &frozen.source);
        if let Some(found) = self.cached(&key) {
            return Ok(found);
        }
        let _turn = self.wait_for_turn()?;
        // Another thread may have finished the same statement in the meantime.
        if let Some(found) = self.cached(&key) {
            return Ok(found);
        }
        let proof = self.build(install, environment_id, &frozen.source)?;
        self.cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key, proof.clone());
        Ok(proof)
    }
}

fn head(bytes: &[u8]) -> String {
    String::from_utf8_lossy(&bytes[..bytes.len().min(MAX_LOGGED_BYTES)]).into_owned()
}

#[cfg(test)]
use {
    imports::extract_import_header,
    install::{is_native, walk},
    pmev_cas::packfile::FileKind,
    pmev_sandbox::outcome::ExecReport,
    sha2::{Digest, Sha256},
    snapshots::{HeaderSnapHandle, LookupAction, HEADER_SNAP, MAX_HEADER_SEEN_KEYS},
};

#[cfg(test)]
mod tests;
