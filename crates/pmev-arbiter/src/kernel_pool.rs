//! Warm fast-lean-kernel processes for the central check.
//!
//! An acceptance here is necessary for a formal pass but not sufficient: the pinned kernel
//! accepts at least one inductive type that Lean refuses (docs/DECISIONS.md D18). Only
//! `final_review` can combine it with the other evidence.

mod base;
mod engine;
mod failure;
mod process;
mod sieve;
mod staging;
#[cfg(test)]
mod tests;
mod workers;

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, TryLockError};
use std::time::Duration;

use pmev_contract::pm_v1::is_valid_sha256_hex;
#[cfg(test)]
use pmev_contract::pm_v1::FailureClass;

pub use base::{BaseError, BaseInventory, BaseRoot};
pub(crate) use engine::{check_roots, extra_modules, verify_program};
pub(crate) use failure::before_the_proof;
pub(crate) use process::{clean_command, Fault, LineProcess, Watch, MAX_REQUEST_LINE};
pub(crate) use staging::hash_file;
pub use staging::{KProof, KProofError, StagedProof, Staging};
pub(crate) use workers::{Engine, Health, RunError, WorkerPool};
pub use workers::{PoolLimits, PoolStatus};

/// Larger than any build of either kernel.
pub(crate) const MAX_PROGRAM_BYTES: u64 = 1 << 30;

#[derive(Debug, Clone)]
pub struct KernelConfig {
    pub program: PathBuf,
    /// Digest of the reviewed build. Checked before every start.
    pub program_sha256: String,
    /// Modules loaded once per process, for example `Mathlib`.
    pub preload: Vec<String>,
    pub threads: u32,
    pub limits: PoolLimits,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KernelFailureKind {
    /// A declaration was checked and is wrong.
    ProofRejected,
    /// The file uses something that no proof may use, such as another axiom.
    NotAllowed,
    /// The proof uses a constant that the loaded base does not have.
    MissingDependency,
    /// The kernel gave no usable verdict.
    NotChecked,
    Timeout,
    Memory,
    /// No process could take the request, or the center spoiled it.
    Unavailable,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelFailure {
    pub kind: KernelFailureKind,
    pub detail: String,
}

/// Proof that the kernel accepted exactly these bytes for exactly these roots. Only a check
/// in this module creates one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelAccepted {
    sha256: String,
    roots: Vec<String>,
    used_axioms: Vec<String>,
}

impl KernelAccepted {
    pub fn sha256(&self) -> &str {
        &self.sha256
    }

    pub fn roots(&self) -> &[String] {
        &self.roots
    }

    pub fn used_axioms(&self) -> &[String] {
        &self.used_axioms
    }

    #[cfg(test)]
    pub(crate) fn for_test(sha256: &str, roots: &[String]) -> Self {
        Self {
            sha256: sha256.into(),
            roots: roots.to_vec(),
            used_axioms: Vec::new(),
        }
    }
}

struct Sieve {
    config: KernelConfig,
    base: Arc<BaseInventory>,
    staging: Arc<Staging>,
    ping: AtomicU64,
}

pub struct KernelPool {
    pool: WorkerPool<Sieve>,
    /// A one-shot run loads its own base, so only one may exist at a time.
    oneshot: Mutex<()>,
    next_id: AtomicU64,
}

impl KernelPool {
    /// Checks the binary and the whole base now, so a bad deployment fails here, then warms
    /// the processes in the background. Both are checked again before every restart.
    pub fn start(
        config: KernelConfig,
        base: Arc<BaseInventory>,
        staging: Arc<Staging>,
    ) -> Result<Self, KernelFailure> {
        let invalid = |why: &str| Err(KernelFailure::new(KernelFailureKind::Unavailable, why));
        if !config.program.is_absolute() || !is_valid_sha256_hex(&config.program_sha256) {
            return invalid("the kernel needs an absolute path and a SHA-256 digest");
        }
        if config.threads == 0 || config.preload.is_empty() {
            return invalid("the kernel needs threads and a module to preload");
        }
        if let Some(module) = config.preload.iter().find(|name| !base.contains(name)) {
            return invalid(&format!("the base does not contain {module}"));
        }
        let limits = config.limits.clone();
        let engine = Sieve {
            config,
            base,
            staging,
            ping: AtomicU64::new(0),
        };
        engine.prepare(&AtomicBool::new(false))?;
        let pool = WorkerPool::start(engine, limits)
            .map_err(|why| KernelFailure::new(KernelFailureKind::Unavailable, why))?;
        Ok(Self {
            pool,
            oneshot: Mutex::new(()),
            next_id: AtomicU64::new(0),
        })
    }

    pub fn status(&self) -> PoolStatus {
        self.pool.status()
    }

    pub fn wait_ready(&self, timeout: Duration) -> bool {
        self.pool.wait_ready(timeout)
    }

    /// Blocks until the kernel answered or a limit was hit. Never repeats a failed request.
    pub fn check(
        &self,
        proof: &StagedProof,
        roots: &[String],
    ) -> Result<KernelAccepted, KernelFailure> {
        check_roots(roots)?;
        let Some(file) = proof.name_in(&self.pool.engine().staging) else {
            return Err(KernelFailure::new(
                KernelFailureKind::Unavailable,
                "the proof was staged for another pool",
            ));
        };
        let id = format!("check-{}", self.next_id.fetch_add(1, Ordering::Relaxed));
        let request = sieve::check_request(&id, file, roots);
        if request.len() >= MAX_REQUEST_LINE {
            return Err(KernelFailure::new(
                KernelFailureKind::NotChecked,
                "too many target constants for one request",
            ));
        }
        let timeout = self.pool.limits().check_timeout;
        let reply = self.pool.run(|process, watch| {
            let line = process.exchange(&request, timeout, watch)?;
            let reply = sieve::read_check(&line, &id)?;
            let health = if reply.poisoned {
                Health::Recycle
            } else {
                Health::Good
            };
            Ok((reply, health))
        })?;
        conclude(reply, proof, roots)
    }

    /// Whether `imports` names a module that the base has but the warm processes did not load.
    pub fn needs_oneshot(&self, imports: &[String]) -> bool {
        !self.extra_modules(imports).is_empty()
    }

    fn extra_modules(&self, imports: &[String]) -> Vec<String> {
        let engine = self.pool.engine();
        extra_modules(&engine.config.preload, &engine.base, imports)
    }

    /// Checks in a fresh process that also loads the listed `imports`. Far slower than
    /// [`Self::check`], and refused while another one runs.
    pub fn check_oneshot(
        &self,
        proof: &StagedProof,
        roots: &[String],
        imports: &[String],
    ) -> Result<KernelAccepted, KernelFailure> {
        check_roots(roots)?;
        let _turn = match self.oneshot.try_lock() {
            Ok(turn) => turn,
            Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
            Err(TryLockError::WouldBlock) => {
                return Err(KernelFailure::new(
                    KernelFailureKind::Unavailable,
                    "another one-shot check is running",
                ))
            }
        };
        let engine = self.pool.engine();
        let watch = self.pool.watch();
        engine.prepare(watch.stop).map_err(before_the_proof)?;
        let mut modules = engine.config.preload.clone();
        modules.extend(self.extra_modules(imports));
        let command = engine.oneshot_command(proof.path(), roots, &modules);
        let limits = self.pool.limits();
        let mut process = LineProcess::spawn(command).map_err(before_the_proof)?;
        process.close_stdin();
        let line = process.next_line(limits.startup_timeout + limits.check_timeout, watch)?;
        let status = process.finish(limits.ping_timeout, watch)?;
        conclude(sieve::read_oneshot(&line, status.code())?, proof, roots)
    }
}

fn conclude(
    reply: sieve::Reply,
    proof: &StagedProof,
    roots: &[String],
) -> Result<KernelAccepted, KernelFailure> {
    if !proof.is_unchanged() {
        return Err(KernelFailure::new(
            KernelFailureKind::Unavailable,
            "the staged proof changed during the check",
        ));
    }
    let accepted = reply
        .result
        .map_err(|failure| KernelFailure::new(failure.kind, failure.detail))?;
    Ok(KernelAccepted {
        sha256: proof.sha256().to_owned(),
        roots: roots.to_vec(),
        used_axioms: accepted.used_axioms,
    })
}
