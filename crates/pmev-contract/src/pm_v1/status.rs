use serde::{Deserialize, Serialize};

use super::{
    is_valid_identifier, is_valid_sha256_hex, is_valid_worker_id, FailureClass, Outcome,
    ProtocolError, Receipt, Request, SignedReceipt, DRAFT_CAPABILITY, MAX_DETAIL_LEN,
    MAX_RESPONSE_BYTES,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnqueueStatus {
    Enqueued,
    Replayed,
}

/// Successful answer of both enqueue endpoints, sent with HTTP 200.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnqueueAck {
    pub status: EnqueueStatus,
    pub request_id: String,
    /// Present for formal jobs; the Host ignores it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enqueue_seq: Option<u64>,
}

/// Body of `POST /v1/status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatusRequest {
    pub request_id: String,
}

/// Job states the Host understands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobState {
    Queued,
    Leased,
    Completed,
    Exhausted,
}

/// States of the job table. Convert to [`JobState`] before answering the Host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InternalJobState {
    Queued,
    Leased,
    VerifyingCentral,
    AwaitingQuorum,
    Completed,
    Exhausted,
}

impl From<InternalJobState> for JobState {
    fn from(state: InternalJobState) -> Self {
        match state {
            InternalJobState::Queued => Self::Queued,
            InternalJobState::Leased
            | InternalJobState::VerifyingCentral
            | InternalJobState::AwaitingQuorum => Self::Leased,
            InternalJobState::Completed => Self::Completed,
            InternalJobState::Exhausted => Self::Exhausted,
        }
    }
}

/// Unsigned verdict of a draft.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DraftResult {
    pub outcome: Outcome,
    pub failure_class: Option<FailureClass>,
    pub detail: Option<String>,
    pub worker_id: String,
}

impl DraftResult {
    pub fn validate(&self) -> Result<(), ProtocolError> {
        let consistent = match self.outcome {
            Outcome::Passed => self.failure_class.is_none(),
            Outcome::Failed => self.failure_class == Some(FailureClass::ProofRejected),
            Outcome::InfraFault => self
                .failure_class
                .is_some_and(|class| class != FailureClass::ProofRejected),
            Outcome::NotRun => false,
        };
        if !consistent {
            return Err(ProtocolError::new("inconsistent draft outcome"));
        }
        if self
            .detail
            .as_ref()
            .is_some_and(|d| d.len() > MAX_DETAIL_LEN)
        {
            return Err(ProtocolError::new("draft detail is too long"));
        }
        if !is_valid_worker_id(&self.worker_id) {
            return Err(ProtocolError::new("invalid draft worker_id"));
        }
        Ok(())
    }
}

/// Answer of `POST /v1/status`. Unknown fields are ignored when reading, because
/// the previous verifier adds some that the Host does not use.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusView {
    pub request: Request,
    pub state: JobState,
    pub attempts: u32,
    /// Always serialized, as `null` when absent.
    pub signed: Option<SignedReceipt>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub draft_result: Option<DraftResult>,
    /// Optional advisory data, outside the signed receipt. Keep decoding old
    /// verifier replies independently of their own metrics formats.
    #[serde(
        skip_deserializing,
        skip_serializing_if = "Option::is_none",
        serialize_with = "crate::metrics::serialize_metrics"
    )]
    pub metrics: Option<crate::metrics::StatusMetrics>,
}

impl StatusView {
    /// A job without a verdict: queued, running or exhausted.
    pub fn unsettled(request: Request, state: JobState, attempts: u32) -> Self {
        Self {
            request,
            state,
            attempts,
            signed: None,
            draft_result: None,
            metrics: None,
        }
    }

    pub fn draft(request: Request, attempts: u32, result: DraftResult) -> Self {
        Self {
            request,
            state: JobState::Completed,
            attempts,
            signed: None,
            draft_result: Some(result),
            metrics: None,
        }
    }

    pub fn signed(request: Request, attempts: u32, signed: SignedReceipt) -> Self {
        Self {
            request,
            state: JobState::Completed,
            attempts,
            signed: Some(signed),
            metrics: None,
            draft_result: None,
        }
    }

    /// Check the invariants the Host relies on. The MAC itself needs the key and is
    /// checked by the signer.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        self.request.validate()?;
        let draft = self.request.capability == DRAFT_CAPABILITY;
        match (&self.signed, &self.draft_result) {
            (None, None) if self.state != JobState::Completed => Ok(()),
            (None, Some(result)) if draft && self.state == JobState::Completed => result.validate(),
            (Some(signed), None) if !draft && self.state == JobState::Completed => {
                if !is_valid_sha256_hex(&signed.mac)
                    || !signed.kid.as_deref().is_none_or(is_valid_identifier)
                {
                    return Err(ProtocolError::new("invalid receipt signature fields"));
                }
                let receipt: Receipt = serde_json::from_str(&signed.payload)
                    .map_err(|_| ProtocolError::new("signed payload is not a receipt"))?;
                receipt.validate()?;
                if !receipt.matches_request(&self.request) {
                    return Err(ProtocolError::new("receipt belongs to another request"));
                }
                if receipt.attempt != self.attempts {
                    return Err(ProtocolError::new("receipt attempt differs from attempts"));
                }
                Ok(())
            }
            _ => Err(ProtocolError::new("status fields do not fit the state")),
        }
    }

    /// Validate and serialize an answer the Host will accept.
    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        self.validate()?;
        let bytes = serde_json::to_vec(self)
            .map_err(|_| ProtocolError::new("status is not serializable"))?;
        if bytes.len() >= MAX_RESPONSE_BYTES && self.metrics.is_some() {
            let mut required = self.clone();
            required.metrics = None;
            return required.encode();
        }
        if bytes.len() >= MAX_RESPONSE_BYTES {
            return Err(ProtocolError::new("status exceeds the response limit"));
        }
        Ok(bytes)
    }
}
