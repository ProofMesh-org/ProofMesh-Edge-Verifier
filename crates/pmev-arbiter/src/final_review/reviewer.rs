//! Kernel pool adapters and the review pipeline up to the kernel verdict.

use super::evidence::covers;
use super::*;

/// Official Lean kernel plus optional independent secondary kernel, so that the tests can
/// replace them. The results carry private fields, hence nobody outside this crate can make
/// one up.
pub(super) trait Kernels: Send + Sync {
    /// Whether an independent secondary kernel (`sieve`) is configured.
    fn has_secondary(&self) -> bool;

    /// Optional independent secondary kernel (e.g., `sieve`). `None` means official-only mode (D46).
    fn check(
        &self,
        proof: &StagedProof,
        roots: &[String],
        imports: &[String],
    ) -> Option<Result<KernelAccepted, KernelFailure>>;

    fn replay(
        &self,
        proof: &StagedProof,
        roots: &[String],
        imports: &[String],
    ) -> Result<ReplayAccepted, ReplayFailure>;
}

pub(super) struct Pools {
    pub(super) secondary: Option<Arc<KernelPool>>,
    pub(super) official: Arc<ReplayPool>,
}

impl Kernels for Pools {
    fn has_secondary(&self) -> bool {
        self.secondary.is_some()
    }
    fn check(
        &self,
        proof: &StagedProof,
        roots: &[String],
        imports: &[String],
    ) -> Option<Result<KernelAccepted, KernelFailure>> {
        let secondary = self.secondary.as_ref()?;
        Some(match secondary.check(proof, roots) {
            Err(failure)
                if failure.kind == KernelFailureKind::MissingDependency
                    && secondary.needs_oneshot(imports) =>
            {
                secondary.check_oneshot(proof, roots, imports)
            }
            other => other,
        })
    }

    fn replay(
        &self,
        proof: &StagedProof,
        roots: &[String],
        imports: &[String],
    ) -> Result<ReplayAccepted, ReplayFailure> {
        match self.official.replay(proof, roots) {
            Err(ReplayFailure::Refused(failure))
                if failure.kind == KernelFailureKind::MissingDependency
                    && self.official.needs_oneshot(imports) =>
            {
                self.official.replay_oneshot(proof, roots, imports)
            }
            other => other,
        }
    }
}

impl FinalReviewer {
    /// Dual-kernel constructor (`sieve` + official Lean 4.36.0 `kproof-replay`).
    /// `staging` must be the one that both pools were started with. `alert` is called for
    /// every disagreement between the kernels.
    pub fn new(
        config: ReviewerConfig,
        compiler: Arc<dyn StatementCompiler>,
        sieve: Arc<KernelPool>,
        official: Arc<ReplayPool>,
        staging: Arc<Staging>,
        alert: impl Fn(&Disagreement) + Send + Sync + 'static,
    ) -> Self {
        Self::with_optional_secondary(config, compiler, Some(sieve), official, staging, alert)
    }

    /// Official-only constructor (decision D46): requires guard, center statement compilation,
    /// statement lock, and official Lean 4.36.0 `kproof-replay` without a secondary kernel.
    pub fn new_official_only(
        config: ReviewerConfig,
        compiler: Arc<dyn StatementCompiler>,
        official: Arc<ReplayPool>,
        staging: Arc<Staging>,
        alert: impl Fn(&Disagreement) + Send + Sync + 'static,
    ) -> Self {
        Self::with_optional_secondary(config, compiler, None, official, staging, alert)
    }

    /// General constructor with an optional independent secondary kernel (decision D46).
    /// Official Lean 4.36.0 `kproof-replay` is always mandatory.
    pub fn with_optional_secondary(
        config: ReviewerConfig,
        compiler: Arc<dyn StatementCompiler>,
        secondary: Option<Arc<KernelPool>>,
        official: Arc<ReplayPool>,
        staging: Arc<Staging>,
        alert: impl Fn(&Disagreement) + Send + Sync + 'static,
    ) -> Self {
        let gate = Box::new(CompiledStatements(compiler));
        let kernels = Box::new(Pools {
            secondary,
            official,
        });
        Self::with_kernels(config, gate, kernels, staging, Box::new(alert))
    }

    pub(super) fn with_kernels(
        config: ReviewerConfig,
        gate: Box<dyn StatementGate>,
        kernels: Box<dyn Kernels>,
        staging: Arc<Staging>,
        alert: Alert,
    ) -> Self {
        Self {
            config,
            gate,
            verified_locks: VerifiedLocks::new(kernels.has_secondary()),
            kernels,
            staging,
            alert,
            saving: Mutex::new(()),
        }
    }

    /// Blocks for as long as the kernels take. Use a [`ReviewService`] from async code.
    pub fn review(&self, job: &ReviewJob) -> Review {
        self.review_submission(job, false)
    }

    pub(super) fn review_submission(&self, job: &ReviewJob, rebuild: bool) -> Review {
        match self.decide(job, rebuild) {
            Ok(evidence) => Review {
                request: job.payload.request.clone(),
                worker_id: job.worker_id.clone(),
                kproof_sha256: job.kproof_sha256.clone(),
                verdict: Verdict::Passed(evidence),
                confirmed: false,
            },
            Err(refusal) => Review::refused(job, refusal),
        }
    }

    fn decide(&self, job: &ReviewJob, rebuild: bool) -> Result<PassedEvidence, Refusal> {
        let infrastructure = |why: &str| Refusal::environment(Basis::Infrastructure, why);
        let payload = &job.payload;
        if let Err(err) = payload.validate() {
            return Err(infrastructure(&format!("invalid payload: {err}")));
        }
        if payload.request.capability == DRAFT_CAPABILITY {
            return Err(infrastructure("draft jobs have no final review"));
        }
        if payload.request.environment_id != self.config.environment_id {
            return Err(infrastructure("the job is for another environment"));
        }
        let guarded = guard(&GuardInput::from_payload(payload))
            .map_err(|err| Refusal::new(Basis::Guard, err.class, &err.detail))?;

        // Without frozen statements no lock could hold (D29).
        let frozen = guarded.frozen_statement().map_err(|err| {
            infrastructure(&format!("the statements cannot be frozen: {}", err.detail))
        })?;

        let proof = KProof::open(&job.kproof_path, &job.kproof_sha256).map_err(|err| {
            let basis = match err {
                KProofError::Malformed(_) => Basis::Evidence,
                // The digest was right when the worker handed the file in.
                KProofError::Io(..) | KProofError::WrongDigest => Basis::Infrastructure,
            };
            Refusal::environment(basis, &err.to_string())
        })?;
        let candidate = self
            .gate
            .lock(payload, frozen, &proof, &self.verified_locks)
            .map_err(|err| match err {
                LockError::Refused(why) => Refusal::environment(Basis::Statement, &why),
                LockError::Unconfirmed(why) => infrastructure(&why),
            })?;
        let locked = &candidate.input;
        if locked.source_sha256 != proof.sha256()
            || !covers(&locked.roots, &guarded.target_constants)
        {
            return Err(infrastructure(
                "the statement lock answered for another proof",
            ));
        }
        drop(proof);
        let staged = self
            .staging
            .stage(&locked.kernel)
            .map_err(|err| infrastructure(&format!("cannot stage the proof: {err}")))?;
        // Even a reused lock goes through fresh staging and every configured kernel.
        let accepted = self.ask_kernels(job, &guarded, locked, &staged)?;
        if rebuild {
            // Rebuild only after the ordinary certificate checks. The lock
            // covers the theorem, not every line in the submitted proof.
            // Compare to the original export, not the rewritten kernel input.
            // A non-reproducible build must be retried independently at the
            // center and must never be treated as a mathematical rejection.
            let own = self
                .gate
                .rebuild(&payload.request.environment_id, &guarded)
                .map_err(|_| infrastructure("the center could not rebuild the submitted proof"))?;
            if own.sha256() != job.kproof_sha256 {
                return Err(infrastructure(
                    "the center produced a different proof export",
                ));
            }
        }
        self.verified_locks.remember(candidate, &accepted);
        Ok(accepted)
    }
}
