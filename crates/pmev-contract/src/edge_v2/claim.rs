use super::validation::{all_unique, is_base64, is_valid_constant_name};
use super::*;
use crate::lane::valid_module_name;
use crate::pm_v1::{is_valid_identifier, is_valid_lean_toolchain, DRAFT_CAPABILITY};
use crate::tier::MemoryTier;
use std::collections::BTreeSet;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimRequest {
    pub protocol_version: u16,
    pub worker_id: String,
    pub wait_secs: u8,
    pub memory_tier: MemoryTier,
    pub free_ram_mb: u32,
    pub capabilities: BTreeSet<String>,
    /// Lean toolchains installed and ready to run, in the form of
    /// [`ExecutionSpec::toolchain`]. The node is given no job that needs another.
    pub toolchains: BTreeSet<String>,
}

edge_message!(ClaimRequest, 16 * 1024, |m| {
    check(is_valid_edge_worker_id(&m.worker_id), "invalid worker_id")?;
    check(m.wait_secs <= MAX_CLAIM_WAIT_SECS, "invalid wait_secs")?;
    check(m.free_ram_mb <= MAX_MEMORY_MB, "invalid free_ram_mb")?;
    check(
        (1..=16).contains(&m.capabilities.len())
            && m.capabilities.iter().all(|c| is_valid_identifier(c)),
        "invalid capabilities",
    )?;
    check(
        (1..=MAX_CLAIM_TOOLCHAINS).contains(&m.toolchains.len())
            && m.toolchains.iter().all(|t| is_valid_lean_toolchain(t)),
        "invalid toolchains",
    )
});

/// Withdraw one pending claim identified by its [`HEADER_CLAIM_ID`].
/// A 204 confirms withdrawal before delivery. Lease cleanup may still be pending.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ClaimWithdrawRequest {
    pub protocol_version: u16,
    pub worker_id: String,
    pub poll_id: String,
}

impl<'de> Deserialize<'de> for ClaimWithdrawRequest {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        // A derived struct also accepts positional arrays. An untagged struct
        // variant requires an object and still rejects duplicate fields.
        #[derive(Deserialize)]
        #[serde(untagged, deny_unknown_fields)]
        enum Body {
            Object {
                protocol_version: u16,
                worker_id: String,
                poll_id: String,
            },
        }
        let Body::Object {
            protocol_version,
            worker_id,
            poll_id,
        } = Body::deserialize(deserializer)?;
        Ok(Self {
            protocol_version,
            worker_id,
            poll_id,
        })
    }
}

edge_message!(ClaimWithdrawRequest, 1024, |m| {
    check(is_valid_edge_worker_id(&m.worker_id), "invalid worker_id")?;
    check(is_valid_poll_id(&m.poll_id), "invalid poll_id")
});

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryMode {
    /// Diagnostics only; no certificate is exported.
    DraftDiagnostics,
    /// Upload the certificate, in chunks above [`MAX_DIRECT_KPROOF_BYTES`]. The name
    /// predates decision D28.
    #[serde(rename = "kproof_upload_under_16mb")]
    KproofUploadUnder16Mb,
    /// Verify locally and send only a receipt, whatever the certificate size.
    QuorumReceipt,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionSpec {
    pub capability: String,
    /// Environment of the request, for reporting. The center has already mapped it to
    /// exact packs; manifests do not mention it, so there is nothing to compare.
    pub environment_id: String,
    /// Must equal the toolchain of every pack manifest used for the job.
    pub toolchain: String,
    pub allow_sorry: bool,
    pub memory_cap_mb: u32,
    pub zram_cap_mb: u32,
    pub fsize_cap_mb: u32,
    pub timeout_secs: u32,
    pub max_heartbeats: u64,
    pub delivery_mode: DeliveryMode,
}

impl ExecutionSpec {
    fn validate(&self) -> Result<(), ProtocolError> {
        let draft = self.capability == DRAFT_CAPABILITY;
        check(is_valid_identifier(&self.capability), "invalid capability")?;
        check(
            is_valid_identifier(&self.environment_id),
            "invalid environment_id",
        )?;
        check(
            is_valid_lean_toolchain(&self.toolchain),
            "invalid toolchain",
        )?;
        check(draft || !self.allow_sorry, "allow_sorry outside a draft")?;
        check(
            draft == (self.delivery_mode == DeliveryMode::DraftDiagnostics),
            "delivery_mode does not fit the capability",
        )?;
        check(
            (256..=MAX_MEMORY_MB).contains(&self.memory_cap_mb)
                && self.zram_cap_mb <= MAX_MEMORY_MB,
            "invalid memory cap",
        )?;
        check(
            (1..=MAX_FSIZE_CAP_MB).contains(&self.fsize_cap_mb),
            "invalid fsize_cap_mb",
        )?;
        check(
            (1..=MAX_EDGE_TIMEOUT_SECS).contains(&self.timeout_secs),
            "invalid timeout_secs",
        )?;
        // Lean reads zero as unlimited.
        check(self.max_heartbeats >= 1, "max_heartbeats must be >= 1")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TargetPayload {
    pub assembled_lean_source_zst_b64: String,
    /// Module name to compile the source under, when the job fixes one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_module: Option<String>,
    /// Distinct names to check, one per signature. Empty for module builds.
    pub target_constants: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frozen_type_check_snippet: Option<String>,
}

impl TargetPayload {
    fn validate(&self, capability: &str) -> Result<(), ProtocolError> {
        check(
            is_base64(&self.assembled_lean_source_zst_b64, MAX_EDGE_SOURCE_BYTES),
            "invalid target source",
        )?;
        check(
            self.target_module.as_deref().is_none_or(valid_module_name),
            "invalid target_module",
        )?;
        check(
            self.target_constants.len() <= MAX_TARGET_CONSTANTS
                && self
                    .target_constants
                    .iter()
                    .all(|c| is_valid_constant_name(c))
                && all_unique(self.target_constants.iter().map(String::as_str)),
            "invalid target_constants",
        )?;
        // A module build proves no theorem, and a draft may lack a named one.
        // Everything else must say what it proves.
        let targets_ok = match capability {
            DRAFT_CAPABILITY => true,
            MODULE_BUILD_CAPABILITY => {
                self.target_constants.is_empty() && self.target_module.is_some()
            }
            _ => !self.target_constants.is_empty(),
        };
        check(targets_ok, "target_constants do not fit the capability")?;
        check(
            self.frozen_type_check_snippet
                .as_ref()
                .is_none_or(|s| s.len() <= MAX_FROZEN_SNIPPET_BYTES && !s.contains('\0')),
            "invalid frozen_type_check_snippet",
        )
    }
}

/// Successful answer to a claim. Canary jobs use exactly this shape; nothing in it
/// may tell them apart.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimAssignment {
    pub protocol_version: u16,
    pub lease: EdgeLease,
    pub execution_spec: ExecutionSpec,
    pub dependency_plan: DependencyPlan,
    pub target_payload: TargetPayload,
}

// Text fields can grow sixfold through JSON escapes.
edge_message!(ClaimAssignment, 64 * 1024 * 1024, |m| {
    m.lease.lease_ref().validate()?;
    check(
        m.lease.epoch == 1 && m.lease.attempt == 1,
        "epoch and attempt sent to a node must be 1",
    )?;
    check(m.lease.expires_at_ms >= 1, "invalid expires_at_ms")?;
    m.execution_spec.validate()?;
    m.dependency_plan.validate()?;
    m.target_payload.validate(&m.execution_spec.capability)
});
