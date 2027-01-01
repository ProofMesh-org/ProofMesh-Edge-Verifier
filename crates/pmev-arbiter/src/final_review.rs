//! Central final review: the only place that decides whether a formal job passed.
//!
//! The text guard runs on the authoritative payload. The proof comes from an edge worker, so
//! the statement lock compares it with the frozen statements and names the exact bytes that
//! the kernel(s) then check. A passed review always requires the text guard, center statement
//! compilation + statement lock, and official Lean 4.36.0 kernel replay (`kproof-replay`),
//! plus an optional independent secondary kernel (such as `sieve`) when configured
//! (docs/DECISIONS.md D16 to D18, D46).

mod disagreement;
mod evidence;
mod reviewer;
mod service;
mod statements;
mod verified_locks;

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::SyncSender;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use pmev_contract::pm_v1::{
    sanitize_detail, ExecutionLease, FailureClass, LeanPayload, Outcome, Receipt, Request,
    SignedReceipt, DRAFT_CAPABILITY,
};

use crate::guard_v2::{guard, FrozenStatement, GuardInput, GuardedSource};
use crate::kernel_pool::{
    KProof, KProofError, KernelAccepted, KernelFailure, KernelFailureKind, KernelPool, StagedProof,
    Staging,
};
use crate::official_replay::{ReplayAccepted, ReplayFailure, ReplayPool};
use crate::receipt_signer::{receipt_worker_id, ReceiptSigner, SignerError};
use crate::statement_lock::LockError;
use reviewer::Kernels;
#[cfg(test)]
use reviewer::Pools;
use statements::{CompiledStatements, StatementGate};
use verified_locks::{Candidate, VerifiedLocks};

/// Samples are up to 256 MiB each and come from strangers.
const MAX_SAVED_SAMPLES: usize = 32;
/// Proofs up to 4 MiB (100% of observed live XUPT traffic; max observed = 3.60 MiB) run
/// `sieve` and official `kproof-replay` concurrently to cut dual-kernel wall latency.
/// Oversized proofs (> 4 MiB) still screen through `sieve` serially first so an adversarial
/// DoS blob that times out or hits OOM in `sieve` does not consume an official replay slot.
const PARALLEL_DUAL_KERNEL_MAX_BYTES: usize = 4 * 1024 * 1024;

/// What the statement lock hands to the kernels.
#[derive(Debug, Clone)]
struct LockedInput {
    source_sha256: String,
    kernel: KProof,
    roots: Vec<String>,
    foreign_inductives: Arc<[String]>,
}

/// Compiles frozen statements at the center. The result is trusted, so implementations read it
/// from nowhere else: not from an edge worker and not from a cache others can write.
pub trait StatementCompiler: Send + Sync {
    /// Rebuild the complete guarded submission from the center's job record.
    /// Implementations limited to frozen statements cannot authorize pilot work.
    fn compile_submission(
        &self,
        _environment: &str,
        _source: &GuardedSource,
    ) -> Result<KProof, String> {
        Err("full submission compilation unavailable".into())
    }

    /// Compiles `frozen.source` as `module`, cut off from the network, and exports it as a
    /// `.kproof`. An error says that there is no answer, never that a proof is wrong.
    fn compile(
        &self,
        environment_id: &str,
        module: &str,
        frozen: &FrozenStatement,
    ) -> Result<KProof, String>;
}

/// One proof to review. `worker_id` is the edge worker that delivered it.
#[derive(Debug, Clone)]
pub struct ReviewJob {
    pub payload: LeanPayload,
    pub worker_id: String,
    pub kproof_path: PathBuf,
    pub kproof_sha256: String,
}

/// What a refusal rests on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Basis {
    /// The authoritative source itself.
    Guard,
    /// The file of the worker is unusable.
    Evidence,
    /// The file does not prove the frozen statements.
    Statement,
    /// The configured kernel(s) refuse the bytes of the worker.
    Kernels,
    /// One kernel accepts what the other refuses.
    Disagreement,
    /// A kernel took the file and had no verdict: a missing constant, a timeout, too much
    /// memory, a crash. Or both refused it for unrelated reasons.
    Inconclusive,
    /// The review could not be finished.
    Infrastructure,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub basis: Basis,
    pub class: FailureClass,
    pub detail: String,
}

/// The kernels contradict each other: one of them is wrong, so an operator has to look.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Disagreement {
    pub request_id: String,
    pub worker_id: String,
    pub kproof_sha256: String,
    pub sieve: String,
    pub official: String,
    /// Where the bytes were kept, or why they were not.
    pub sample: Result<PathBuf, String>,
}

/// Confirmations over the exact locked bytes (guard + statement lock + official replay,
/// plus the secondary kernel whenever configured). There is no other way to a passed review.
#[derive(Debug, Clone, PartialEq, Eq)]
struct PassedEvidence {
    kernel_sha256: String,
    // The review, signing retry and cached lock share the same audit data.
    foreign_inductives: Arc<[String]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Verdict {
    Passed(PassedEvidence),
    Refused(Refusal),
}

/// The result of one review, bound to the request it was made for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Review {
    request: Request,
    worker_id: String,
    kproof_sha256: String,
    verdict: Verdict,
    confirmed: bool,
}

#[derive(Debug)]
pub enum SignError {
    /// The lease belongs to another request or worker.
    WrongLease,
    InvalidDecision,
    /// The proof of one worker does not settle that the submission is wrong. Have another
    /// worker compile it and combine both reviews with [`Review::confirm`].
    NeedsConfirmation,
    Signer(SignerError),
}

impl Review {
    fn refused(job: &ReviewJob, refusal: Refusal) -> Self {
        Self {
            request: job.payload.request.clone(),
            worker_id: job.worker_id.clone(),
            kproof_sha256: job.kproof_sha256.clone(),
            verdict: Verdict::Refused(refusal),
            confirmed: false,
        }
    }

    pub fn request(&self) -> &Request {
        &self.request
    }

    /// The edge worker whose proof was reviewed.
    pub fn worker_id(&self) -> &str {
        &self.worker_id
    }

    /// Digest submitted for this review. A pass also binds it to the reopened
    /// bytes and the statement lock. Guard refusals can precede file access.
    pub fn kproof_sha256(&self) -> &str {
        &self.kproof_sha256
    }

    pub fn passed(&self) -> bool {
        matches!(self.verdict, Verdict::Passed(_))
    }

    pub fn refusal(&self) -> Option<&Refusal> {
        match &self.verdict {
            Verdict::Passed(_) => None,
            Verdict::Refused(refusal) => Some(refusal),
        }
    }

    /// Inductive types that the proof brought along, for the audit log.
    pub fn foreign_inductives(&self) -> &[String] {
        match &self.verdict {
            Verdict::Passed(evidence) => &evidence.foreign_inductives,
            Verdict::Refused(_) => &[],
        }
    }

    /// Whether the `.kproof` itself is certainly bad, so that its member must not get this job
    /// again (D33). False for everything that a slow, small or broken center could cause, and
    /// for proofs on which only one kernel has an opinion.
    pub fn certificate_is_invalid(&self) -> bool {
        self.refusal().is_some_and(|refusal| match refusal.basis {
            Basis::Evidence | Basis::Statement => true,
            Basis::Kernels => refusal.class == FailureClass::ProofRejected,
            Basis::Guard | Basis::Disagreement | Basis::Inconclusive | Basis::Infrastructure => {
                false
            }
        })
    }

    /// Whether one kernel accepted what the other refused. The bytes are kept and an operator
    /// was told; this does not settle who is wrong.
    pub fn kernels_disagree(&self) -> bool {
        self.refusal()
            .is_some_and(|refusal| refusal.basis == Basis::Disagreement)
    }

    /// Whether the kernels looked at the proof and left the question open (D40). Another member
    /// may have a better one. A center that could not ask them at all does not count.
    pub fn is_inconclusive(&self) -> bool {
        self.refusal()
            .is_some_and(|refusal| refusal.basis == Basis::Inconclusive)
    }

    /// Whether the rejection rests on bytes that a dishonest worker could have made up.
    pub fn needs_confirmation(&self) -> bool {
        !self.confirmed
            && self.refusal().is_some_and(|refusal| {
                refusal.class == FailureClass::ProofRejected && refusal.basis != Basis::Guard
            })
    }

    /// Lets a rejection of the same request from another worker confirm this one. False, and
    /// without effect, when `other` is anything else.
    pub fn confirm(&mut self, other: &Review) -> bool {
        if self.needs_confirmation()
            && other.needs_confirmation()
            && self.request == other.request
            && self.worker_id != other.worker_id
        {
            self.confirmed = true;
            return true;
        }
        false
    }

    /// Authorizes signing a kernel-refuted rejection produced by a machine of the center
    /// without requiring a second untrusted worker to fail first (decision D41). Returns
    /// `false` when this review does not need confirmation.
    pub fn confirm_by_center(&mut self) -> bool {
        if self.needs_confirmation() {
            self.confirmed = true;
            return true;
        }
        false
    }

    /// Writes and signs the receipt. An `infra_fault` ends the job, so the caller signs one
    /// only once the attempts are used up.
    pub fn sign(
        &self,
        signer: &ReceiptSigner,
        lease: &ExecutionLease,
        canonical_worker: &str,
    ) -> Result<SignedReceipt, SignError> {
        self.sign_with_decision(signer, lease, canonical_worker, None)
    }

    /// A pilot receipt names the configured signing center. The execution
    /// lease is still fenced against the original worker and certificate.
    pub fn sign_with_decision(
        &self,
        signer: &ReceiptSigner,
        lease: &ExecutionLease,
        canonical_worker: &str,
        decision_id: Option<&str>,
    ) -> Result<SignedReceipt, SignError> {
        if lease.request_id != self.request.request_id || lease.worker_id != self.worker_id {
            return Err(SignError::WrongLease);
        }
        if self.needs_confirmation() {
            return Err(SignError::NeedsConfirmation);
        }
        let (outcome, class, trusted, detail) = match &self.verdict {
            Verdict::Passed(_) => (Outcome::Passed, None, true, None),
            Verdict::Refused(refusal) => {
                let rejected = refusal.class == FailureClass::ProofRejected;
                let outcome = if rejected {
                    Outcome::Failed
                } else {
                    Outcome::InfraFault
                };
                let detail = Some(refusal.detail.clone());
                (outcome, Some(refusal.class), rejected, detail)
            }
        };
        let mut lease = lease.clone();
        let detail = if let Some(id) = decision_id {
            let bound = pmev_contract::pm_v1::decision_detail(id, detail.as_deref())
                .ok_or(SignError::InvalidDecision)?;
            lease.worker_id = canonical_worker.to_owned();
            Some(bound)
        } else {
            lease.worker_id =
                receipt_worker_id(&self.request.capability, &lease.worker_id, canonical_worker)
                    .to_owned();
            detail
        };
        let receipt =
            Receipt::from_request_and_lease(&self.request, &lease, outcome, class, trusted, detail);
        signer.sign(&receipt).map_err(SignError::Signer)
    }
}

pub struct ReviewerConfig {
    /// The only environment these kernels and this base stand for.
    pub environment_id: String,
    /// Existing directory for proofs on which the kernels disagree.
    pub samples: PathBuf,
}

type Alert = Box<dyn Fn(&Disagreement) + Send + Sync>;

pub struct FinalReviewer {
    config: ReviewerConfig,
    gate: Box<dyn StatementGate>,
    kernels: Box<dyn Kernels>,
    verified_locks: VerifiedLocks,
    staging: Arc<Staging>,
    alert: Alert,
    saving: Mutex<()>,
}

impl FinalReviewer {
    fn ask_kernels(
        &self,
        job: &ReviewJob,
        guarded: &GuardedSource,
        locked: &LockedInput,
        staged: &StagedProof,
    ) -> Result<PassedEvidence, Refusal> {
        let inconclusive = |kernel: &str, failure: &KernelFailure| {
            let class = match failure.class() {
                FailureClass::ProofRejected => FailureClass::Environment,
                class => class,
            };
            let basis = match failure.kind {
                KernelFailureKind::Unavailable => Basis::Infrastructure,
                _ => Basis::Inconclusive,
            };
            Refusal::new(basis, class, &format!("{kernel}: {failure}"))
        };
        let refutes = |kind| {
            matches!(
                kind,
                KernelFailureKind::ProofRejected | KernelFailureKind::NotAllowed
            )
        };
        let (sieve, official) = if self.kernels.has_secondary()
            && locked.kernel.bytes().len() <= PARALLEL_DUAL_KERNEL_MAX_BYTES
        {
            let (sieve, official) = std::thread::scope(|scope| {
                let official_task =
                    scope.spawn(|| self.kernels.replay(staged, &locked.roots, &guarded.imports));
                let sieve = self.kernels.check(staged, &locked.roots, &guarded.imports);
                let official = official_task.join().unwrap_or_else(|_| {
                    Err(ReplayFailure::NotChecked(KernelFailure::new(
                        KernelFailureKind::NotChecked,
                        "official replay worker thread panicked",
                    )))
                });
                (sieve, official)
            });
            (sieve, Some(official))
        } else {
            (
                self.kernels.check(staged, &locked.roots, &guarded.imports),
                None,
            )
        };
        let Some(sieve) = sieve else {
            // Official-only mode (D46): no secondary kernel configured; guard, center statement
            // compilation, statement lock, and official Lean 4.36.0 replay decide.
            let official = official
                .unwrap_or_else(|| self.kernels.replay(staged, &locked.roots, &guarded.imports));
            return match official {
                Ok(second) => PassedEvidence::new_official_only(guarded, locked, &second)
                    .ok_or_else(|| {
                        let why = "the confirmation is about another proof";
                        Refusal::environment(Basis::Infrastructure, why)
                    }),
                Err(ReplayFailure::NotChecked(failure)) => Err(inconclusive("official", &failure)),
                Err(ReplayFailure::Refused(failure)) if refutes(failure.kind) => {
                    let detail = format!("official: {failure}");
                    Err(Refusal::new(
                        Basis::Kernels,
                        FailureClass::ProofRejected,
                        &detail,
                    ))
                }
                Err(ReplayFailure::Refused(failure)) => Err(inconclusive("official", &failure)),
            };
        };
        if let Err(failure) = &sieve {
            if !refutes(failure.kind) {
                return Err(inconclusive("sieve", failure));
            }
        }
        let official = official
            .unwrap_or_else(|| self.kernels.replay(staged, &locked.roots, &guarded.imports));
        match (&sieve, &official) {
            (_, Err(ReplayFailure::NotChecked(failure))) => Err(inconclusive("official", failure)),
            (_, Err(ReplayFailure::Refused(failure))) if !refutes(failure.kind) => {
                Err(inconclusive("official", failure))
            }
            (Ok(first), Ok(second)) => PassedEvidence::new(guarded, locked, first, second)
                .ok_or_else(|| {
                    let why = "the confirmations are about different proofs";
                    Refusal::environment(Basis::Infrastructure, why)
                }),
            (Err(first), Err(ReplayFailure::Refused(second))) => {
                // Two different complaints do not confirm each other (D22).
                let (basis, class) = if first.kind == second.kind {
                    (Basis::Kernels, FailureClass::ProofRejected)
                } else {
                    (Basis::Inconclusive, FailureClass::Environment)
                };
                let detail = format!("sieve: {first}; official: {second}");
                Err(Refusal::new(basis, class, &detail))
            }
            (Ok(_), Err(ReplayFailure::Refused(second))) => {
                Err(self.disagree(job, locked, "accepted", &second.to_string()))
            }
            (Err(first), Ok(_)) => Err(self.disagree(job, locked, &first.to_string(), "accepted")),
        }
    }
}

/// Runs reviews on its own threads, so that no server thread waits for a kernel (D5).
///
/// A proof may bring the process down. Count the attempt in the store before [`Self::submit`],
/// or a restart runs into the same proof for ever (D33).
///
/// Jobs that are still queued when the service is dropped are not reported. They remain
/// pending in the store, which hands them out again after a restart.
pub struct ReviewService {
    queue: Option<SyncSender<service::Submission>>,
    stop: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
}

#[cfg(test)]
mod tests;
