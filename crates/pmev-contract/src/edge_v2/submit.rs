use super::validation::is_hex;
use super::*;
use crate::pm_v1::{is_valid_identifier, FailureClass, DRAFT_CAPABILITY, MAX_DETAIL_LEN};
use std::collections::BTreeSet;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FailedReport {
    /// Redacted compiler output, see [`crate::pm_v1::sanitize_detail`].
    pub diagnostics: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OomTrigger {
    MemoryMax,
    PsiThrash,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemorySample {
    /// Milliseconds since the sandbox started.
    pub at_ms: u64,
    pub rss_mb: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OomReport {
    pub trigger: OomTrigger,
    pub peak_rss_mb: u32,
    pub peak_zram_mb: u32,
    pub samples: Vec<MemorySample>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InfraFaultReport {
    /// Never `proof_rejected`. Runaway memory growth and oversized output are
    /// `resource_limit`, see decision D12.
    pub failure_class: FailureClass,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DraftPassedReport {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diagnostics: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalVerdict {
    Verified,
    /// Always the case on an `.olean` base.
    TaintedVerified,
}

/// The parts of the kernel's local receipt that do not depend on the machine, so
/// that votes of different nodes can be compared. The receipt digest cannot serve
/// for that because the receipt lists input paths.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptSummary {
    /// Kernel revision, 40 lowercase hex.
    pub kernel_git_rev: String,
    pub verdict: LocalVerdict,
    /// Type digests in the order of `TargetPayload::target_constants`.
    pub target_type_sha256: Vec<String>,
    pub axioms: BTreeSet<String>,
    pub taint_reasons: BTreeSet<String>,
}

impl ReceiptSummary {
    fn validate(&self) -> Result<(), ProtocolError> {
        check(is_hex(&self.kernel_git_rev, 40), "invalid kernel_git_rev")?;
        check(
            (1..=MAX_TARGET_CONSTANTS).contains(&self.target_type_sha256.len())
                && self.target_type_sha256.iter().all(|h| is_hex(h, 64)),
            "invalid target_type_sha256",
        )?;
        check(
            [&self.axioms, &self.taint_reasons]
                .into_iter()
                .all(|names| {
                    names.len() <= MAX_SUMMARY_NAMES && names.iter().all(|n| is_valid_identifier(n))
                }),
            "invalid receipt summary names",
        )?;
        check(
            (self.verdict == LocalVerdict::Verified) == self.taint_reasons.is_empty(),
            "verdict does not fit the taint reasons",
        )
    }
}

/// Announces [`PART_PUBLIC_OLEAN`]. The certificate and the full local receipt stay
/// on the node. The receipt is unsigned and never evidence for a verdict, see
/// decision D17.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuorumReport {
    pub kproof_sha256: String,
    pub kproof_size_bytes: u64,
    pub bao_root_hash: String,
    pub public_olean_sha256: String,
    pub public_olean_size_bytes: u64,
    pub local_receipt_sha256: String,
    pub local_receipt_size_bytes: u64,
    pub receipt_summary: ReceiptSummary,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum EdgeResult {
    /// The source does not compile. For a formal job this is only a claim until a
    /// second node or the center confirms it.
    Failed(FailedReport),
    /// Escalates the memory tier without consuming an attempt.
    OomExceededTier(OomReport),
    InfraFault(InfraFaultReport),
    DraftPassed(DraftPassedReport),
    KproofUploaded(KproofReport),
    QuorumReceipt(QuorumReport),
}

impl EdgeResult {
    /// Whether this result may be reported for a job of the given capability.
    pub fn fits_capability(&self, capability: &str) -> bool {
        let draft = capability == DRAFT_CAPABILITY;
        match self {
            Self::Failed(_) | Self::OomExceededTier(_) | Self::InfraFault(_) => true,
            Self::DraftPassed(_) => draft,
            Self::KproofUploaded(_) | Self::QuorumReceipt(_) => !draft,
        }
    }

    fn validate(&self) -> Result<(), ProtocolError> {
        let detail_ok =
            |detail: Option<&String>| detail.is_none_or(|text| text.len() <= MAX_DETAIL_LEN);
        match self {
            Self::Failed(r) => check(detail_ok(Some(&r.diagnostics)), "diagnostics too long"),
            Self::DraftPassed(r) => {
                check(detail_ok(r.diagnostics.as_ref()), "diagnostics too long")
            }
            Self::OomExceededTier(r) => {
                check(
                    (1..=MAX_MEMORY_MB).contains(&r.peak_rss_mb) && r.peak_zram_mb <= MAX_MEMORY_MB,
                    "invalid peak memory",
                )?;
                check(
                    (1..=MAX_MEMORY_SAMPLES).contains(&r.samples.len())
                        && r.samples.windows(2).all(|w| w[0].at_ms < w[1].at_ms)
                        && r.samples.iter().all(|s| s.rss_mb <= r.peak_rss_mb),
                    "invalid memory samples",
                )
            }
            Self::InfraFault(r) => {
                check(
                    r.failure_class != FailureClass::ProofRejected,
                    "infra_fault cannot be proof_rejected",
                )?;
                check(detail_ok(r.detail.as_ref()), "detail too long")
            }
            Self::KproofUploaded(r) => r.validate(),
            Self::QuorumReceipt(r) => {
                check(
                    [
                        &r.kproof_sha256,
                        &r.bao_root_hash,
                        &r.public_olean_sha256,
                        &r.local_receipt_sha256,
                    ]
                    .into_iter()
                    .all(|h| is_hex(h, 64)),
                    "invalid quorum digest",
                )?;
                check(r.kproof_size_bytes >= 1, "invalid kproof_size_bytes")?;
                check(
                    (1..=MAX_PUBLIC_OLEAN_BYTES).contains(&r.public_olean_size_bytes)
                        && (1..=MAX_LOCAL_RECEIPT_BYTES).contains(&r.local_receipt_size_bytes),
                    "invalid quorum attachment size",
                )?;
                r.receipt_summary.validate()
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubmitResultRequest {
    pub protocol_version: u16,
    pub worker_id: String,
    pub lease: LeaseRef,
    pub elapsed_ms: u64,
    pub result: EdgeResult,
}

edge_message!(SubmitResultRequest, 64 * 1024, |m| {
    check(is_valid_edge_worker_id(&m.worker_id), "invalid worker_id")?;
    m.lease.validate()?;
    m.result.validate()
});

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubmitDisposition {
    /// Recorded; nothing further is expected from this node.
    Accepted,
    VerifyingCentral,
    AwaitingQuorum,
    /// Requeued for a larger memory tier.
    Escalated,
    Requeued,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubmitResultResponse {
    pub protocol_version: u16,
    pub disposition: SubmitDisposition,
    /// Keep the local certificate available for spot audits until then.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retain_kproof_until_ms: Option<u64>,
}

edge_message!(SubmitResultResponse, 16 * 1024, |m| {
    check(
        m.retain_kproof_until_ms.is_none() || m.disposition == SubmitDisposition::AwaitingQuorum,
        "retention only applies to quorum results",
    )
});
