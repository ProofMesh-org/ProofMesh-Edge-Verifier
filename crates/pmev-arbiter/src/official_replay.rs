//! Independent replay of a staged proof through the kernel of Lean 4.36.0.
//!
//! The pinned fast kernel accepts at least one inductive type that Lean refuses, so nothing
//! passes without this second verdict (docs/DECISIONS.md D18). The tool and its protocol are
//! in `tools/kproof-export/Replay.lean`.
//!
//! An earlier build of the tool let one request influence the next and then accepted 1 = 2
//! (D27). So every process has to refuse the known counterexamples in a row, and accept their
//! controls, before it serves anything, and it only serves a limited number of proofs (D34).

mod process;
mod protocol;
mod startup;

use std::num::NonZeroU32;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::{Arc, Mutex, TryLockError};
use std::time::Duration;

use serde_json::json;

use crate::kernel_pool::{
    before_the_proof, check_roots, BaseInventory, Engine, Fault, Health, KernelFailure,
    KernelFailureKind, LineProcess, PoolLimits, PoolStatus, StagedProof, Watch, WorkerPool,
    MAX_REQUEST_LINE,
};
use protocol::{parse, read_ready, Reply};

pub const LEAN_VERSION: &str = "4.36.0";
pub const LEAN_GITHASH: &str = "611c117bfaf7b7ae1cfcf246ce6fba31e8f509e9";

#[derive(Debug, Clone)]
pub struct ReplayConfig {
    /// The replay tool, statically linked so that its digest covers the kernel.
    pub program: PathBuf,
    pub program_sha256: String,
    /// The Lean installation. Its `lib/lean` must be one of the roots of the base.
    pub toolchain: PathBuf,
    pub preload: Vec<String>,
    /// A process is replaced after this many proofs, and after one that it could not finish.
    pub proofs_per_process: NonZeroU32,
    pub limits: PoolLimits,
}

/// Proof that Lean's kernel accepted exactly these bytes for exactly these roots. Only a
/// replay in this module creates one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayAccepted {
    sha256: String,
    roots: Vec<String>,
}

impl ReplayAccepted {
    pub fn sha256(&self) -> &str {
        &self.sha256
    }

    pub fn roots(&self) -> &[String] {
        &self.roots
    }

    #[cfg(test)]
    pub(crate) fn for_test(sha256: &str, roots: &[String]) -> Self {
        Self {
            sha256: sha256.into(),
            roots: roots.to_vec(),
        }
    }
}

/// Why there is no [`ReplayAccepted`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplayFailure {
    /// The tool read the file and refused it. The kind is `ProofRejected` only if the tool
    /// said that a declaration is wrong, as opposed to unknown, too large or malformed.
    Refused(KernelFailure),
    /// Nothing was learned about the file.
    NotChecked(KernelFailure),
}

impl<E: Into<KernelFailure>> From<E> for ReplayFailure {
    fn from(error: E) -> Self {
        Self::NotChecked(error.into())
    }
}

fn not_checked(why: &str) -> ReplayFailure {
    KernelFailure::new(KernelFailureKind::NotChecked, why).into()
}

struct Sample {
    name: &'static str,
    proof: StagedProof,
    root: [String; 1],
    accepted: bool,
}

struct Replay {
    config: ReplayConfig,
    base: Arc<BaseInventory>,
    samples: Vec<Sample>,
    next_id: AtomicU64,
}

impl Engine for Replay {
    fn prepare(&self, stop: &AtomicBool) -> Result<(), Fault> {
        self.verify_files(stop)
    }

    fn command(&self) -> Command {
        self.command_for(&self.config.preload)
    }

    fn await_ready(
        &self,
        process: &mut LineProcess,
        timeout: Duration,
        watch: Watch<'_>,
    ) -> Result<(), Fault> {
        read_ready(&process.next_line(timeout, watch)?)?;
        self.prove(process, watch)
    }

    fn ping(
        &self,
        process: &mut LineProcess,
        timeout: Duration,
        watch: Watch<'_>,
    ) -> Result<(), Fault> {
        let id = self.id("ping");
        let request = json!({"cmd": "ping", "id": id}).to_string();
        let value = parse(&process.exchange(&request, timeout, watch)?)?;
        if value["id"] != id.as_str() || value["ok"] != true {
            return Err(Fault::Protocol("unexpected answer to ping".into()));
        }
        Ok(())
    }
}

pub struct ReplayPool {
    pool: WorkerPool<Replay>,
    /// A one-shot replay loads its own base, so only one may exist at a time.
    oneshot: Mutex<()>,
}

impl ReplayPool {
    pub fn status(&self) -> PoolStatus {
        self.pool.status()
    }

    pub fn wait_ready(&self, timeout: Duration) -> bool {
        self.pool.wait_ready(timeout)
    }

    /// Blocks until the tool answered or a limit was hit. Never repeats a failed request.
    pub fn replay(
        &self,
        proof: &StagedProof,
        roots: &[String],
    ) -> Result<ReplayAccepted, ReplayFailure> {
        check_request(roots)?;
        let engine = self.pool.engine();
        let reply = self.pool.run(|process, watch| {
            process.proofs += 1;
            let reply = engine.replay(process, proof, roots, watch)?;
            let spent = process.proofs >= engine.config.proofs_per_process.get()
                || matches!(reply, Reply::Error(_));
            Ok((reply, if spent { Health::Spent } else { Health::Good }))
        })?;
        conclude(reply, proof, roots)
    }

    /// Whether `imports` names a module that the base has but the warm processes did not load.
    pub fn needs_oneshot(&self, imports: &[String]) -> bool {
        !self.pool.engine().extra_modules(imports).is_empty()
    }

    /// Replays in a fresh process that also loads the listed `imports`. Refused while another
    /// one runs.
    pub fn replay_oneshot(
        &self,
        proof: &StagedProof,
        roots: &[String],
        imports: &[String],
    ) -> Result<ReplayAccepted, ReplayFailure> {
        check_request(roots)?;
        let _turn = match self.oneshot.try_lock() {
            Ok(turn) => turn,
            Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
            Err(TryLockError::WouldBlock) => {
                let why = "another one-shot replay is running";
                return Err(KernelFailure::new(KernelFailureKind::Unavailable, why).into());
            }
        };
        let engine = self.pool.engine();
        let watch = self.pool.watch();
        engine.prepare(watch.stop).map_err(before_the_proof)?;
        let mut modules = engine.config.preload.clone();
        modules.extend(engine.extra_modules(imports));
        let mut process =
            LineProcess::spawn(engine.command_for(&modules)).map_err(before_the_proof)?;
        engine
            .await_ready(&mut process, self.pool.limits().startup_timeout, watch)
            .map_err(before_the_proof)?;
        let reply = engine.replay(&mut process, proof, roots, watch)?;
        conclude(reply, proof, roots)
    }
}

fn check_request(roots: &[String]) -> Result<(), ReplayFailure> {
    check_roots(roots)?;
    // Leaves ample room for the path and the JSON around the names.
    if roots.iter().map(|root| 2 * root.len() + 3).sum::<usize>() > MAX_REQUEST_LINE / 2 {
        return Err(not_checked("too many target constants for one request"));
    }
    Ok(())
}

fn conclude(
    reply: Reply,
    proof: &StagedProof,
    roots: &[String],
) -> Result<ReplayAccepted, ReplayFailure> {
    if !proof.is_unchanged() {
        let why = "the staged proof changed during the replay";
        return Err(KernelFailure::new(KernelFailureKind::Unavailable, why).into());
    }
    match reply {
        Reply::Accepted => Ok(ReplayAccepted {
            sha256: proof.sha256().to_owned(),
            roots: roots.to_vec(),
        }),
        Reply::Rejected(failure) => Err(ReplayFailure::Refused(failure)),
        Reply::Error(failure) => Err(ReplayFailure::NotChecked(failure)),
    }
}

#[cfg(test)]
mod tests;
