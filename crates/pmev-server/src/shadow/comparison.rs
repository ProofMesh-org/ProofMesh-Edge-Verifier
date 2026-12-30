use super::relay::Endpoint;
use crate::config::Secret;
use hmac::{Hmac, Mac};
use pmev_contract::pm_v1::{
    is_valid_identifier, EnqueueAck, EnqueueStatus, FailureClass, JobState, Outcome, Receipt,
    Request, StatusView,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    Match,
    /// Different for a known reason that does not matter to the Host.
    Expected,
    /// The Host would see another result after the switch.
    Divergence,
    /// One side is missing, so nothing was compared.
    Inconclusive,
}

impl Class {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Match => "match",
            Self::Expected => "expected",
            Self::Divergence => "divergence",
            Self::Inconclusive => "inconclusive",
        }
    }
}

pub(super) type Finding = (Class, &'static str);

pub(super) const PASSED: &str = "passed";
pub(super) const REJECTED: &str = "rejected";

/// What a result means to the Host. Lease, epoch, attempt, key id, detail and the
/// name of the worker differ between two independent verifiers by design.
fn verdict(outcome: Outcome, failure: Option<FailureClass>) -> &'static str {
    match (outcome, failure) {
        (Outcome::Passed, _) => PASSED,
        (Outcome::Failed, _) => REJECTED,
        (Outcome::NotRun, _) => "not_run",
        (Outcome::InfraFault, Some(FailureClass::ResourceLimit)) => "fault:resource_limit",
        (Outcome::InfraFault, Some(FailureClass::Timeout)) => "fault:timeout",
        (Outcome::InfraFault, _) => "fault:environment",
    }
}

pub(super) fn compare_verdicts(primary: &str, candidate: &str) -> Finding {
    let decided = |verdict: &str| verdict == PASSED || verdict == REJECTED;
    match (decided(primary), decided(candidate)) {
        _ if primary == candidate => (Class::Match, "verdict"),
        // The dangerous direction: the new verifier accepts what the old one refused.
        (true, true) if candidate == PASSED => (Class::Divergence, "candidate_accepts"),
        (true, true) => (Class::Divergence, "candidate_rejects"),
        (true, false) => (Class::Divergence, "candidate_undecided"),
        // Memory, time and machine faults depend on the machine.
        (false, true) => (Class::Expected, "primary_undecided"),
        (false, false) => (Class::Expected, "fault_kind"),
    }
}

/// The strict acceptance meaning of a pair of settled answers. This is kept
/// separate from `Class`, whose values are part of the diagnostic report that
/// existing operators already use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum EffectiveCategory {
    SamePassed,
    SameRejected,
    CommonFault,
    SingleSidedNoVerdict,
    DifferentFaults,
    Divergence,
    Incomplete,
    Unknown,
}

impl EffectiveCategory {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::SamePassed => "effective_same_passed",
            Self::SameRejected => "effective_same_rejected",
            Self::CommonFault => "common_fault",
            Self::SingleSidedNoVerdict => "single_sided_no_verdict",
            Self::DifferentFaults => "different_faults",
            Self::Divergence => "divergence",
            Self::Incomplete => "incomplete",
            Self::Unknown => "unknown",
        }
    }
}

fn is_real_verdict(value: &str) -> bool {
    matches!(value, PASSED | REJECTED)
}

fn is_known_no_verdict(value: &str) -> bool {
    value == "not_run" || value == "exhausted" || value.starts_with("fault:")
}

/// Classify only pairs for which both sides supplied an answer. Missing and
/// interrupted records are represented by `Incomplete` or `Unknown` at the
/// journal/report boundary and never reach this function.
pub(super) fn effective_category(primary: &str, candidate: &str) -> EffectiveCategory {
    let primary_real = is_real_verdict(primary);
    let candidate_real = is_real_verdict(candidate);
    match (primary_real, candidate_real) {
        (true, true) if primary == candidate && primary == PASSED => EffectiveCategory::SamePassed,
        (true, true) if primary == candidate && primary == REJECTED => {
            EffectiveCategory::SameRejected
        }
        (true, true) => EffectiveCategory::Divergence,
        (false, true) if is_known_no_verdict(primary) => EffectiveCategory::SingleSidedNoVerdict,
        (false, true) => EffectiveCategory::Unknown,
        (true, false) if is_known_no_verdict(candidate) => EffectiveCategory::Divergence,
        (true, false) => EffectiveCategory::Unknown,
        (false, false) if is_known_no_verdict(primary) && is_known_no_verdict(candidate) => {
            if primary == candidate {
                EffectiveCategory::CommonFault
            } else {
                EffectiveCategory::DifferentFaults
            }
        }
        _ => EffectiveCategory::Unknown,
    }
}

/// Reduced answer to a submission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Reply {
    pub(super) status: u16,
    /// `enqueued`, `replayed`, or the error code.
    pub(super) code: String,
    pub(super) accepted: bool,
}

impl Reply {
    pub(super) fn read(status: u16, body: &[u8], request_id: Option<&str>) -> Self {
        #[derive(Deserialize)]
        struct Failure {
            error: String,
        }
        let mut reply = Self {
            status,
            code: String::new(),
            accepted: false,
        };
        if matches!(status, 200..=202) {
            // The Host refuses an acknowledgement for another request.
            let ack = serde_json::from_slice::<EnqueueAck>(body)
                .ok()
                .filter(|ack| Some(ack.request_id.as_str()) == request_id);
            reply.accepted = ack.is_some();
            reply.code = match ack.map(|ack| ack.status) {
                Some(EnqueueStatus::Enqueued) => "enqueued",
                Some(EnqueueStatus::Replayed) => "replayed",
                None => "malformed",
            }
            .into();
        } else if let Ok(failure) = serde_json::from_slice::<Failure>(body) {
            // Kept only if it looks like a code, never free text.
            if is_valid_identifier(&failure.error) {
                reply.code = failure.error;
            }
        }
        reply
    }
}

/// `known`: the new verifier has already accepted this request id.
pub(super) fn compare_replies(
    endpoint: Endpoint,
    primary: &Reply,
    candidate: Option<&Reply>,
    known: bool,
) -> Finding {
    let Some(candidate) = candidate.filter(|reply| reply.status < 500) else {
        return (Class::Inconclusive, "candidate_unavailable");
    };
    if matches!(candidate.status, 401 | 403) {
        return (Class::Inconclusive, "candidate_unauthorized");
    }
    match (primary.accepted, candidate.accepted) {
        (true, true) if primary.code == candidate.code => (Class::Match, "acknowledged"),
        // One side knew the request from before the shadow run or a retry.
        (true, true) => (Class::Expected, "enqueued_or_replayed"),
        // The Host removes the plan as soon as it has the old verdict.
        (true, false) if endpoint == Endpoint::Enqueue && candidate.code == "plan_rejected" => {
            (Class::Inconclusive, "plan_unavailable")
        }
        (true, false) => (Class::Divergence, "candidate_refuses_request"),
        // The conflicting first request may be older than the shadow run.
        (false, true) if primary.status == 409 && !known => {
            (Class::Inconclusive, "unknown_history")
        }
        (false, true) => (Class::Divergence, "candidate_takes_request"),
        (false, false) if primary.status == candidate.status => (Class::Match, "refused"),
        // The Host treats these alike.
        (false, false)
            if matches!(primary.status, 400 | 413 | 422)
                && matches!(candidate.status, 400 | 413 | 422) =>
        {
            (Class::Expected, "error_status")
        }
        (false, false) => (Class::Divergence, "error_status"),
    }
}

/// Check a `/v1/status` answer the way the Host does and reduce it to a verdict.
/// `None` means the job is not settled. The error names the broken rule.
pub(super) fn read_status(
    body: &[u8],
    keys: &[Secret],
    worker_id: Option<&str>,
    request_sha256: &str,
) -> Result<Option<&'static str>, &'static str> {
    let view: StatusView = serde_json::from_slice(body).map_err(|_| "status_contract")?;
    if fingerprint(&view.request) != request_sha256 {
        return Err("request_binding");
    }
    view.validate().map_err(|_| "status_contract")?;
    match view.state {
        JobState::Queued | JobState::Leased => return Ok(None),
        JobState::Exhausted => return Ok(Some("exhausted")),
        JobState::Completed => {}
    }
    if let Some(draft) = &view.draft_result {
        return Ok(Some(verdict(draft.outcome, draft.failure_class)));
    }
    let signed = view.signed.ok_or("status_contract")?;
    let tag = decode_mac(&signed.mac).ok_or("receipt_signature")?;
    let authentic = keys.iter().any(|key| {
        Hmac::<Sha256>::new_from_slice(key.expose().as_bytes()).is_ok_and(|mut mac| {
            mac.update(b"pm-verifier-v1\n");
            mac.update(signed.payload.as_bytes());
            mac.verify_slice(&tag).is_ok()
        })
    });
    if !authentic {
        return Err("receipt_signature");
    }
    let receipt: Receipt = serde_json::from_str(&signed.payload).map_err(|_| "status_contract")?;
    if worker_id.is_some_and(|expected| receipt.worker_id != expected) {
        return Err("receipt_worker");
    }
    Ok(Some(verdict(receipt.outcome, receipt.failure_class)))
}

pub(super) fn decode_mac(text: &str) -> Option<[u8; 32]> {
    let digits = text.as_bytes();
    let mut out = [0; 32];
    if digits.len() != 64 {
        return None;
    }
    for (byte, pair) in out.iter_mut().zip(digits.as_chunks::<2>().0) {
        let high = char::from(pair[0]).to_digit(16)?;
        let low = char::from(pair[1]).to_digit(16)?;
        *byte = (high * 16 + low) as u8;
    }
    Some(out)
}

fn hex(digest: impl AsRef<[u8]>) -> String {
    let digits = digest.as_ref().iter().map(|byte| format!("{byte:02x}"));
    digits.collect()
}

/// Identifies a request with all its fields.
fn fingerprint(request: &Request) -> String {
    hex(Sha256::digest(
        serde_json::to_vec(request).unwrap_or_default(),
    ))
}

pub(super) struct Mirrored {
    pub(super) request_id: String,
    pub(super) sha256: String,
    pub(super) capability: String,
}

pub(super) fn mirrored_request(endpoint: Endpoint, body: &[u8]) -> Option<Mirrored> {
    #[derive(Deserialize)]
    struct Payload {
        request: Request,
    }
    let request = match endpoint {
        Endpoint::EnqueueLean => serde_json::from_slice::<Payload>(body).ok()?.request,
        _ => serde_json::from_slice(body).ok()?,
    };
    request.validate().ok()?;
    Some(Mirrored {
        sha256: fingerprint(&request),
        request_id: request.request_id,
        capability: request.capability,
    })
}
