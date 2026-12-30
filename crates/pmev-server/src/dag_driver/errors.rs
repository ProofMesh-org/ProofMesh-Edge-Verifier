use pmev_arbiter::receipt_signer::SignerError;
use pmev_store::StoreError;
use std::fmt;
use std::io;

/// Strictly partitioned center compilation errors (`docs/DAG_L2.md` §1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompileError {
    /// Lean deterministically rejected the source (clean exit 1 with elaboration errors).
    SourceRejected(String),
    /// Sandbox or Lean hit memory, output-size, scratch, heartbeat, recursion, or time limit.
    ResourceLimit(String),
    /// No deterministic answer was obtained (missing install, sandbox error, import failure,
    /// exporter failure, seal digest mismatch, or crash).
    Inconclusive(String),
    /// The server is shutting down; callers must stop cleanly without mutating durable state.
    Shutdown,
}

impl fmt::Display for CompileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SourceRejected(detail) => write!(f, "source rejected: {detail}"),
            Self::ResourceLimit(detail) => write!(f, "resource limit: {detail}"),
            Self::Inconclusive(detail) => write!(f, "inconclusive compilation: {detail}"),
            Self::Shutdown => write!(f, "server is shutting down"),
        }
    }
}

impl std::error::Error for CompileError {}

#[derive(Debug)]
pub enum DagDriverError {
    Config(&'static str),
    Store(StoreError),
    Signer(SignerError),
    Io(String, io::Error),
    CorruptArtifact(String),
}

impl fmt::Display for DagDriverError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(why) => write!(f, "invalid DAG driver configuration: {why}"),
            Self::Store(err) => write!(f, "DAG store error: {err}"),
            Self::Signer(err) => write!(f, "DAG receipt signer error: {err}"),
            Self::Io(context, err) => write!(f, "{context}: {err}"),
            Self::CorruptArtifact(why) => write!(f, "corrupt DAG artifact: {why}"),
        }
    }
}

impl std::error::Error for DagDriverError {}

impl From<StoreError> for DagDriverError {
    fn from(err: StoreError) -> Self {
        Self::Store(err)
    }
}

impl From<SignerError> for DagDriverError {
    fn from(err: SignerError) -> Self {
        Self::Signer(err)
    }
}
