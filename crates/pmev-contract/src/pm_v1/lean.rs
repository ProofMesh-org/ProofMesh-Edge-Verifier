use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{
    is_valid_lean_toolchain, is_valid_sha256_hex, valid_signature_sizes, ProtocolError, Request,
    MAX_ALLOWED_IMPORTS, MAX_PLAN_BYTES, MAX_SOURCE_BYTES,
};
use crate::lane::{valid_module_name, valid_required_modules, LeanLane};

/// Admission depends on permitted imports even when the submitted text does
/// not currently use them. Callers with missing metadata must assume Mathlib.
pub fn needs_mathlib<'a>(imports: impl IntoIterator<Item = &'a String>) -> bool {
    imports
        .into_iter()
        .any(|name| name == "Mathlib" || name.starts_with("Mathlib."))
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// Body of `POST /v1/enqueue-lean`. Only data crosses this boundary; executable
/// and workspace paths are not part of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeanPayload {
    pub request: Request,
    pub source: String,
    pub signatures: Vec<String>,
    /// Absent means unknown, which is not the same as empty: see
    /// [`LeanPayload::requires_mathlib`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_imports: Option<BTreeSet<String>>,
    /// Modules the executor must have installed. Only for `lean4:l1`.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub required_modules: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_module: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_sorry: bool,
    /// Used to keep submitters from verifying their own work. Merges, replans and
    /// v4 deliveries do not carry it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub submitter_member_id: Option<String>,
}

impl LeanPayload {
    /// Unknown imports count as Mathlib, so memory is never underestimated.
    pub fn requires_mathlib(&self) -> bool {
        self.allowed_imports.as_ref().is_none_or(needs_mathlib)
    }

    pub fn validate(&self) -> Result<(), ProtocolError> {
        self.request.validate()?;
        let lane = LeanLane::from_scope(&self.request.capability, &self.request.environment_id)
            .ok_or_else(|| ProtocolError::new("unsupported capability for lean payload"))?;
        if self.allow_sorry && !lane.is_draft() {
            return Err(ProtocolError::new(
                "allow_sorry is only permitted for lean4:l1-draft",
            ));
        }
        if let Some(member) = &self.submitter_member_id {
            if !(1..=64).contains(&member.len()) || !member.bytes().all(|b| b.is_ascii_graphic()) {
                return Err(ProtocolError::new("invalid submitter_member_id"));
            }
        }
        if self.source.is_empty()
            || self.source.len() > MAX_SOURCE_BYTES
            || self.source.as_bytes().contains(&0)
        {
            return Err(ProtocolError::new("invalid lean source"));
        }
        if hex::encode(Sha256::digest(self.source.as_bytes())) != self.request.content_sha256 {
            return Err(ProtocolError::new("source sha256 mismatch"));
        }
        if !valid_signature_sizes(
            &self.signatures,
            &self.request.capability,
            self.target_module.as_deref(),
        ) || self
            .signatures
            .iter()
            .any(|sig| sig.trim().is_empty() || sig.as_bytes().contains(&0))
            || !lane.valid_target(self.target_module.as_deref(), &self.signatures)
        {
            return Err(ProtocolError::new("invalid signatures"));
        }
        if self.allowed_imports.as_ref().is_some_and(|imports| {
            imports.len() > MAX_ALLOWED_IMPORTS
                || !imports.iter().all(|m| valid_module_name(m))
                || (lane.is_build() && !imports.is_empty())
        }) {
            return Err(ProtocolError::new("invalid allowed_imports"));
        }
        if !self.required_modules.is_empty()
            && (self.request.capability != "lean4:l1"
                || !valid_required_modules(&self.required_modules)
                || self
                    .allowed_imports
                    .as_ref()
                    .is_none_or(|imports| !self.required_modules.is_subset(imports)))
        {
            return Err(ProtocolError::new("invalid required_modules"));
        }
        Ok(())
    }
}

/// File name of the same-host plan of a request, relative to the plan directory.
pub fn plan_file_name(request_id: &str) -> String {
    format!(
        "{}.json",
        hex::encode(Sha256::digest(request_id.as_bytes()))
    )
}

/// Absolute path without parent components. Checked as text because the plan was
/// written by the Host and is never opened through these paths here.
fn is_safe_abs_path(value: &str) -> bool {
    let bytes = value.as_bytes();
    let absolute = value.starts_with('/')
        || (bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && matches!(bytes[2], b'/' | b'\\'));
    absolute
        && value.len() <= 4_096
        && !value.contains('\0')
        && !value.split(['/', '\\']).any(|part| part == "..")
}

const DEFAULT_PLAN_TIMEOUT_SECS: u64 = 180;
const MAX_PLAN_TIMEOUT_SECS: u64 = 600;
const DEFAULT_PLAN_MEMORY_MB: u32 = 1_024;
const MATHLIB_PLAN_MEMORY_MB: u32 = 8_192;

fn default_plan_timeout() -> u64 {
    DEFAULT_PLAN_TIMEOUT_SECS
}

/// Same-host plan written by the Host for `POST /v1/enqueue`. The toolchain paths
/// describe the Host machine and must not be forwarded to edge nodes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeanPlan {
    pub request: Request,
    pub source: String,
    pub signatures: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_imports: Option<BTreeSet<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lake: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_module: Option<String>,
    pub lean: String,
    pub directory: String,
    pub revision: String,
    pub toolchain: String,
    pub manifest_sha256: String,
    #[serde(default = "default_plan_timeout")]
    pub timeout_secs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_mb: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threads: Option<u16>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_sorry: bool,
}

impl LeanPlan {
    /// Parse a plan file and check it against the envelope that announced it.
    pub fn parse(bytes: &[u8], expected: &Request) -> Result<Self, ProtocolError> {
        if bytes.len() > MAX_PLAN_BYTES {
            return Err(ProtocolError::new("lean plan exceeds the size limit"));
        }
        // The serde message may quote file content, so it is dropped.
        let plan: Self = serde_json::from_slice(bytes)
            .map_err(|_| ProtocolError::new("lean plan is not valid JSON of the expected shape"))?;
        plan.validate(expected)?;
        Ok(plan)
    }

    pub fn validate(&self, expected: &Request) -> Result<(), ProtocolError> {
        if self.request != *expected {
            return Err(ProtocolError::new("lean plan belongs to another request"));
        }
        self.to_payload().validate()?;
        if !is_safe_abs_path(&self.lean)
            || !is_safe_abs_path(&self.directory)
            || !self.lake.as_deref().is_none_or(is_safe_abs_path)
        {
            return Err(ProtocolError::new("lean plan paths must be absolute"));
        }
        let revision_ok = self.revision.len() == 40
            && self
                .revision
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if !revision_ok
            || !is_valid_lean_toolchain(&self.toolchain)
            || !is_valid_sha256_hex(&self.manifest_sha256)
        {
            return Err(ProtocolError::new("invalid lean plan baseline"));
        }
        if !(1..=MAX_PLAN_TIMEOUT_SECS).contains(&self.timeout_secs)
            || !self.memory_mb.is_none_or(|mb| (256..=32_768).contains(&mb))
            || !self.threads.is_none_or(|n| (1..=64).contains(&n))
        {
            return Err(ProtocolError::new("lean plan limits are out of range"));
        }
        Ok(())
    }

    /// Requested memory, raised to what Mathlib needs when it is importable.
    pub fn effective_memory_mb(&self) -> u32 {
        let requested = self.memory_mb.unwrap_or(DEFAULT_PLAN_MEMORY_MB);
        if self.allowed_imports.as_ref().is_none_or(needs_mathlib) {
            requested.max(MATHLIB_PLAN_MEMORY_MB)
        } else {
            requested
        }
    }

    /// The part of the plan that is independent of the Host machine. Plans carry
    /// neither a submitter nor required modules.
    pub fn to_payload(&self) -> LeanPayload {
        LeanPayload {
            request: self.request.clone(),
            source: self.source.clone(),
            signatures: self.signatures.clone(),
            allowed_imports: self.allowed_imports.clone(),
            required_modules: BTreeSet::new(),
            target_module: self.target_module.clone(),
            allow_sorry: self.allow_sorry,
            submitter_member_id: None,
        }
    }
}
