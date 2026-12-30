use super::DagDriverError;
use pmev_contract::pm_v1::{is_valid_identifier, is_valid_worker_id};
use std::collections::BTreeSet;
use std::time::Duration;

/// Default overall DAG deadline from the first started module (24 hours, per D29).
pub const DEFAULT_DAG_DEADLINE_MS: u64 = 24 * 60 * 60 * 1000;
/// Maximum open DAGs inspected per pass by default.
pub const DEFAULT_MAX_OPEN_DAGS_PER_PASS: u32 = 64;
/// Default poll interval used by [`super::DagDriver::run`].
pub const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(2);
/// Default canonical worker identity used when settling `lean4:dag-l2` receipts.
pub const DEFAULT_CANONICAL_WORKER_ID: &str = "dag-center";

#[derive(Debug, Clone)]
pub struct DagDriverConfig {
    /// Toolchain and immutable base roots configured for edge execution.
    pub dispatch_scope: Option<String>,
    pub lane_id: String,
    pub environment_id: String,
    pub canonical_worker_id: String,
    /// Overall deadline from the first started module (default 24h per D29).
    pub deadline_ms: u64,
    pub max_open_dags_per_pass: u32,
    pub poll_interval: Duration,
    /// Lowercase IDs of members running center-owned workers (decisions D33 / D41).
    /// Dual-kernel rejections / resource limits on certificates from these members settle
    /// directly without waiting for a second member.
    pub central_members: BTreeSet<String>,
}

impl DagDriverConfig {
    pub fn new(lane_id: impl Into<String>, environment_id: impl Into<String>) -> Self {
        Self {
            lane_id: lane_id.into(),
            dispatch_scope: None,
            environment_id: environment_id.into(),
            canonical_worker_id: DEFAULT_CANONICAL_WORKER_ID.into(),
            deadline_ms: DEFAULT_DAG_DEADLINE_MS,
            max_open_dags_per_pass: DEFAULT_MAX_OPEN_DAGS_PER_PASS,
            poll_interval: DEFAULT_POLL_INTERVAL,
            central_members: BTreeSet::new(),
        }
    }

    pub(super) fn validate(&self) -> Result<(), DagDriverError> {
        if !is_valid_identifier(&self.lane_id) {
            return Err(DagDriverError::Config("invalid lane_id"));
        }
        if !is_valid_identifier(&self.environment_id) {
            return Err(DagDriverError::Config("invalid environment_id"));
        }
        if !is_valid_worker_id(&self.canonical_worker_id) {
            return Err(DagDriverError::Config("invalid canonical_worker_id"));
        }
        if self.deadline_ms == 0 || self.max_open_dags_per_pass == 0 {
            return Err(DagDriverError::Config(
                "deadline_ms and max_open_dags_per_pass must be >= 1",
            ));
        }
        Ok(())
    }
}
