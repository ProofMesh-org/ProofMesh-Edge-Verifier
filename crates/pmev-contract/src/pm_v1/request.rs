use serde::{Deserialize, Serialize};

use super::{
    is_valid_identifier, is_valid_lease_id, is_valid_sha256_hex, is_valid_worker_id, ProtocolError,
    SCHEMA_VERSION,
};

/// Versioned verification request binding project, workbench, work item,
/// delivery, capability, environment, and content digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub schema_version: u8,
    pub request_id: String,
    pub project_id: String,
    pub bench_id: String,
    pub manifest_version: String,
    pub work_id: String,
    pub work_version: u64,
    pub delivery_id: String,
    pub capability: String,
    pub environment_id: String,
    pub content_sha256: String,
}

impl Request {
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.schema_version != SCHEMA_VERSION {
            return Err(ProtocolError::new(format!(
                "unsupported schema_version {}",
                self.schema_version
            )));
        }
        if self.work_version == 0 {
            return Err(ProtocolError::new("work_version must be >= 1"));
        }
        for (name, value) in [
            ("request_id", self.request_id.as_str()),
            ("project_id", self.project_id.as_str()),
            ("bench_id", self.bench_id.as_str()),
            ("manifest_version", self.manifest_version.as_str()),
            ("work_id", self.work_id.as_str()),
            ("delivery_id", self.delivery_id.as_str()),
            ("capability", self.capability.as_str()),
            ("environment_id", self.environment_id.as_str()),
        ] {
            if !is_valid_identifier(value) {
                return Err(ProtocolError::new(format!("invalid {name}")));
            }
        }
        if !is_valid_sha256_hex(&self.content_sha256) {
            return Err(ProtocolError::new(
                "content_sha256 must be 64 lowercase hex characters",
            ));
        }
        Ok(())
    }
}

/// Execution lease held by a verification worker, independent of PM work leases.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionLease {
    pub lease_id: String,
    pub request_id: String,
    pub worker_id: String,
    pub epoch: u64,
    pub attempt: u32,
    pub acquired_at: u64,
    pub expires_at: u64,
}

impl ExecutionLease {
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if !is_valid_lease_id(&self.lease_id) {
            return Err(ProtocolError::new("invalid opaque lease_id"));
        }
        if !is_valid_identifier(&self.request_id) {
            return Err(ProtocolError::new("invalid lease request_id"));
        }
        if !is_valid_worker_id(&self.worker_id) {
            return Err(ProtocolError::new("invalid lease worker_id"));
        }
        if self.epoch == 0 {
            return Err(ProtocolError::new("lease epoch must be >= 1"));
        }
        if self.attempt == 0 {
            return Err(ProtocolError::new("lease attempt must be >= 1"));
        }
        if self.expires_at <= self.acquired_at {
            return Err(ProtocolError::new(
                "lease expires_at must be strictly greater than acquired_at",
            ));
        }
        Ok(())
    }
}
