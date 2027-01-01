use serde::{Deserialize, Serialize};

use super::{
    is_valid_identifier, is_valid_lease_id, is_valid_sha256_hex, is_valid_worker_id,
    ExecutionLease, ProtocolError, Request, MAX_DETAIL_LEN, SCHEMA_VERSION,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    NotRun,
    Passed,
    Failed,
    InfraFault,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureClass {
    ProofRejected,
    ResourceLimit,
    Timeout,
    Environment,
}

/// Bind the Host's formal decision to the existing signed field. An ID must
/// occupy exactly the first line. Never let diagnostics displace that line.
pub fn decision_detail(id: &str, diagnostic: Option<&str>) -> Option<String> {
    if id.len() != 36
        || !id.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit() && !b.is_ascii_uppercase(),
        })
    {
        return None;
    }
    let mut detail = format!("pmev-decision-v1 {id}");
    if let Some(text) = diagnostic {
        detail.push('\n');
        detail.push_str(text);
    }
    super::sanitize_detail(&detail)
}

/// Verification receipt bound to all request fields plus execution lease metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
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
    pub lease_id: String,
    pub worker_id: String,
    pub epoch: u64,
    pub attempt: u32,
    pub outcome: Outcome,
    #[serde(default)]
    pub failure_class: Option<FailureClass>,
    pub trusted: bool,
    #[serde(default)]
    pub detail: Option<String>,
}

impl Receipt {
    /// Construct a receipt bound to a `Request` and its active `ExecutionLease`.
    pub fn from_request_and_lease(
        req: &Request,
        lease: &ExecutionLease,
        outcome: Outcome,
        failure_class: Option<FailureClass>,
        trusted: bool,
        detail: Option<String>,
    ) -> Self {
        Self {
            schema_version: req.schema_version,
            request_id: req.request_id.clone(),
            project_id: req.project_id.clone(),
            bench_id: req.bench_id.clone(),
            manifest_version: req.manifest_version.clone(),
            work_id: req.work_id.clone(),
            work_version: req.work_version,
            delivery_id: req.delivery_id.clone(),
            capability: req.capability.clone(),
            environment_id: req.environment_id.clone(),
            content_sha256: req.content_sha256.clone(),
            lease_id: lease.lease_id.clone(),
            worker_id: lease.worker_id.clone(),
            epoch: lease.epoch,
            attempt: lease.attempt,
            outcome,
            failure_class,
            trusted,
            detail,
        }
    }

    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.schema_version != SCHEMA_VERSION {
            return Err(ProtocolError::new(format!(
                "unsupported receipt schema_version {}",
                self.schema_version
            )));
        }
        if self.work_version == 0 || self.epoch == 0 || self.attempt == 0 {
            return Err(ProtocolError::new(
                "work_version, epoch, and attempt must be >= 1",
            ));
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
                return Err(ProtocolError::new(format!("invalid receipt {name}")));
            }
        }
        if !is_valid_worker_id(&self.worker_id) {
            return Err(ProtocolError::new("invalid receipt worker_id"));
        }
        if !is_valid_sha256_hex(&self.content_sha256) {
            return Err(ProtocolError::new(
                "receipt content_sha256 must be 64 lowercase hex characters",
            ));
        }
        if !is_valid_lease_id(&self.lease_id) {
            return Err(ProtocolError::new("invalid receipt opaque lease_id"));
        }
        if let Some(detail) = &self.detail {
            if detail.len() > MAX_DETAIL_LEN {
                return Err(ProtocolError::new(format!(
                    "receipt detail exceeds {MAX_DETAIL_LEN} bytes"
                )));
            }
        }
        match self.outcome {
            Outcome::NotRun => {
                if self.failure_class.is_some() {
                    return Err(ProtocolError::new(
                        "not_run receipt must not carry failure_class",
                    ));
                }
                if self.trusted {
                    return Err(ProtocolError::new(
                        "not_run receipt cannot set trusted=true",
                    ));
                }
            }
            Outcome::Passed => {
                if self.failure_class.is_some() {
                    return Err(ProtocolError::new(
                        "passed receipt must not carry failure_class",
                    ));
                }
                if !self.trusted {
                    return Err(ProtocolError::new(
                        "passed receipt must come from a trusted executor",
                    ));
                }
            }
            Outcome::Failed => {
                if self.failure_class != Some(FailureClass::ProofRejected) {
                    return Err(ProtocolError::new(
                        "failed receipt requires failure_class=proof_rejected",
                    ));
                }
                if !self.trusted {
                    return Err(ProtocolError::new(
                        "failed verdict receipt must come from a trusted executor",
                    ));
                }
            }
            Outcome::InfraFault => {
                if !matches!(
                    self.failure_class,
                    Some(
                        FailureClass::ResourceLimit
                            | FailureClass::Timeout
                            | FailureClass::Environment
                    )
                ) {
                    return Err(ProtocolError::new(
                        "infra_fault receipt requires resource_limit, timeout, or environment",
                    ));
                }
            }
        }
        Ok(())
    }

    pub fn matches_request(&self, req: &Request) -> bool {
        self.schema_version == req.schema_version
            && self.request_id == req.request_id
            && self.project_id == req.project_id
            && self.bench_id == req.bench_id
            && self.manifest_version == req.manifest_version
            && self.work_id == req.work_id
            && self.work_version == req.work_version
            && self.delivery_id == req.delivery_id
            && self.capability == req.capability
            && self.environment_id == req.environment_id
            && self.content_sha256 == req.content_sha256
    }
}

/// A receipt as sent to the Host. `mac` covers the bytes of `payload` exactly as
/// they are, so `payload` must never be re-serialized.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedReceipt {
    pub payload: String,
    pub mac: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
}
