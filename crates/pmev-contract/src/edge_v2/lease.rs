use super::*;
use crate::pm_v1::is_valid_lease_id;

/// Identifies one execution of one job. All four fields must match the lease on
/// record, otherwise the message is stale.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeaseRef {
    pub lease_id: String,
    /// Opaque handle, not the Host's identifier.
    pub request_id: String,
    pub epoch: u64,
    pub attempt: u32,
}

impl LeaseRef {
    pub fn validate(&self) -> Result<(), ProtocolError> {
        check(is_valid_lease_id(&self.lease_id), "invalid lease_id")?;
        check(is_valid_job_handle(&self.request_id), "invalid request_id")?;
        check(self.epoch >= 1, "epoch must be >= 1")?;
        check(self.attempt >= 1, "attempt must be >= 1")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EdgeLease {
    pub lease_id: String,
    /// Opaque handle, not the Host's identifier.
    pub request_id: String,
    /// Always 1 on the wire, like `attempt`. The real numbers would tell a node
    /// whether a job ran before and so help to spot canaries, see decision D29. The
    /// server finds them by `lease_id`.
    pub epoch: u64,
    pub attempt: u32,
    pub expires_at_ms: u64,
}

impl EdgeLease {
    pub fn lease_ref(&self) -> LeaseRef {
        LeaseRef {
            lease_id: self.lease_id.clone(),
            request_id: self.request_id.clone(),
            epoch: self.epoch,
            attempt: self.attempt,
        }
    }
}

/// Sent right before the first sandbox of the job runs. Safe to repeat.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StartRequest {
    pub protocol_version: u16,
    pub worker_id: String,
    pub lease: LeaseRef,
}

edge_message!(StartRequest, 16 * 1024, |m| {
    check(is_valid_edge_worker_id(&m.worker_id), "invalid worker_id")?;
    m.lease.validate()
});

/// Permission to run. Any other answer, or none, means the node must not start.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StartResponse {
    pub protocol_version: u16,
    pub expires_at_ms: u64,
}

edge_message!(StartResponse, 16 * 1024, |m| {
    check(m.expires_at_ms >= 1, "invalid expires_at_ms")
});

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionPhase {
    /// The only phase allowed before `start`.
    FetchingDeps,
    CompilingLocalDeps,
    ElaboratingTarget,
    ExportingKproof,
    /// Local streaming check of a certificate too large to upload.
    VerifyingKproof,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RenewRequest {
    pub protocol_version: u16,
    pub worker_id: String,
    pub lease: LeaseRef,
    pub phase: ExecutionPhase,
    pub rss_mb: u32,
    pub zram_used_mb: u32,
    /// Percentage from `/proc/pressure/memory`; zero where unavailable.
    pub psi_some_avg10: f64,
}

edge_message!(RenewRequest, 16 * 1024, |m| {
    check(is_valid_edge_worker_id(&m.worker_id), "invalid worker_id")?;
    m.lease.validate()?;
    check(
        m.rss_mb <= MAX_MEMORY_MB && m.zram_used_mb <= MAX_MEMORY_MB,
        "invalid memory telemetry",
    )?;
    check(
        (0.0..=100.0).contains(&m.psi_some_avg10),
        "invalid psi_some_avg10",
    )
});

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RenewResponse {
    pub protocol_version: u16,
    pub expires_at_ms: u64,
    /// Stop the job; its result is no longer wanted.
    pub cancel: bool,
}

edge_message!(RenewResponse, 16 * 1024, |m| {
    check(m.expires_at_ms >= 1, "invalid expires_at_ms")
});

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeclineReason {
    InsufficientMemory,
    InsufficientDisk,
    DependencyUnavailable,
    UnsupportedEnvironment,
    /// The owner started using the machine.
    HostBusy,
    ShuttingDown,
}

/// Gives a lease back before `start`. It consumes no attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeclineRequest {
    pub protocol_version: u16,
    pub worker_id: String,
    pub lease: LeaseRef,
    pub reason: DeclineReason,
}

edge_message!(DeclineRequest, 16 * 1024, |m| {
    check(is_valid_edge_worker_id(&m.worker_id), "invalid worker_id")?;
    m.lease.validate()
});
