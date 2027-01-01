use std::fmt;

use super::{
    sanitize_detail, Basis, FailureClass, GuardedSource, KernelAccepted, LockedInput,
    PassedEvidence, Refusal, ReplayAccepted, SignError,
};

impl Refusal {
    pub(super) fn new(basis: Basis, class: FailureClass, detail: &str) -> Self {
        Self {
            basis,
            class,
            detail: sanitize_detail(detail).unwrap_or_else(|| "no detail".into()),
        }
    }

    pub(super) fn environment(basis: Basis, detail: &str) -> Self {
        Self::new(basis, FailureClass::Environment, detail)
    }
}

impl PassedEvidence {
    pub(super) fn new(
        guarded: &GuardedSource,
        locked: &LockedInput,
        sieve: &KernelAccepted,
        official: &ReplayAccepted,
    ) -> Option<Self> {
        let bytes = locked.kernel.sha256();
        let consistent = !guarded.target_constants.is_empty()
            && covers(&locked.roots, &guarded.target_constants)
            && sieve.sha256() == bytes
            && official.sha256() == bytes
            && sieve.roots() == locked.roots
            && official.roots() == locked.roots;
        consistent.then(|| Self {
            kernel_sha256: bytes.to_owned(),
            foreign_inductives: locked.foreign_inductives.clone(),
        })
    }

    pub(super) fn new_official_only(
        guarded: &GuardedSource,
        locked: &LockedInput,
        official: &ReplayAccepted,
    ) -> Option<Self> {
        let bytes = locked.kernel.sha256();
        let consistent = !guarded.target_constants.is_empty()
            && covers(&locked.roots, &guarded.target_constants)
            && official.sha256() == bytes
            && official.roots() == locked.roots;
        consistent.then(|| Self {
            kernel_sha256: bytes.to_owned(),
            foreign_inductives: locked.foreign_inductives.clone(),
        })
    }
}

pub(super) fn covers(roots: &[String], targets: &[String]) -> bool {
    targets.iter().all(|target| roots.contains(target))
}

impl fmt::Display for SignError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongLease => f.write_str("the lease does not belong to this review"),
            Self::InvalidDecision => f.write_str("invalid Host decision id"),
            Self::NeedsConfirmation => {
                f.write_str("a rejection needs a second review from another worker")
            }
            Self::Signer(err) => err.fmt(f),
        }
    }
}

impl std::error::Error for SignError {}
