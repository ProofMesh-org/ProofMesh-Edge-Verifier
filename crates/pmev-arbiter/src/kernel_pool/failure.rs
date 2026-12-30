use std::fmt;

use pmev_contract::pm_v1::{sanitize_detail, FailureClass};

use super::{Fault, KernelFailure, KernelFailureKind, RunError};

impl KernelFailure {
    pub(crate) fn new(kind: KernelFailureKind, detail: impl AsRef<str>) -> Self {
        Self {
            kind,
            detail: sanitize_detail(detail.as_ref()).unwrap_or_default(),
        }
    }

    /// How to file this failure on its own. The final review decides over both kernels.
    pub fn class(&self) -> FailureClass {
        match self.kind {
            KernelFailureKind::ProofRejected => FailureClass::ProofRejected,
            KernelFailureKind::Timeout => FailureClass::Timeout,
            KernelFailureKind::Memory => FailureClass::ResourceLimit,
            KernelFailureKind::NotAllowed
            | KernelFailureKind::MissingDependency
            | KernelFailureKind::NotChecked
            | KernelFailureKind::Unavailable => FailureClass::Environment,
        }
    }
}

/// For faults of a process that has not seen a proof yet.
pub(crate) fn before_the_proof(fault: Fault) -> KernelFailure {
    KernelFailure::new(KernelFailureKind::Unavailable, fault.to_string())
}

impl From<RunError> for KernelFailure {
    fn from(error: RunError) -> Self {
        match error {
            RunError::Unavailable(why) => Self::new(KernelFailureKind::Unavailable, why),
            RunError::Fault(fault) => fault.into(),
        }
    }
}

impl From<Fault> for KernelFailure {
    fn from(fault: Fault) -> Self {
        let kind = match &fault {
            Fault::Timeout => KernelFailureKind::Timeout,
            Fault::Memory { .. } => KernelFailureKind::Memory,
            Fault::Stopped => KernelFailureKind::Unavailable,
            Fault::Exited(_) | Fault::Protocol(_) | Fault::Io(_) => KernelFailureKind::NotChecked,
        };
        Self::new(kind, fault.to_string())
    }
}

impl fmt::Display for KernelFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}: {}", self.kind, self.detail)
    }
}

impl std::error::Error for KernelFailure {}
