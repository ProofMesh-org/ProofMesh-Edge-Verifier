use super::*;
use serde::de::DeserializeOwned;
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EdgeCodecError {
    TooLarge {
        limit: usize,
    },
    UnsupportedVersion,
    /// Not JSON of the expected shape. The text never quotes the input.
    Malformed {
        line: usize,
        column: usize,
    },
    Invalid(ProtocolError),
}

pub(super) const KPROOF_TOO_LARGE: &str = "kproof exceeds the size limit";

impl EdgeCodecError {
    /// The message is well formed but announces a certificate over
    /// [`MAX_KPROOF_BYTES`]. Answered with `payload_too_large`.
    pub fn is_kproof_too_large(&self) -> bool {
        matches!(self, Self::Invalid(err) if err.message == KPROOF_TOO_LARGE)
    }
}

impl fmt::Display for EdgeCodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge { limit } => write!(f, "edge message exceeds {limit} bytes"),
            Self::UnsupportedVersion => write!(f, "unsupported edge protocol version"),
            Self::Malformed { line, column } => {
                write!(f, "malformed edge message at line {line} column {column}")
            }
            Self::Invalid(err) => write!(f, "invalid edge message: {err}"),
        }
    }
}

impl std::error::Error for EdgeCodecError {}

pub trait EdgeMessage: Serialize + DeserializeOwned {
    /// Limit of the encoded JSON, enforced on both sides.
    const MAX_BYTES: usize;

    fn protocol_version(&self) -> u16;

    /// Check everything except the protocol version.
    fn validate(&self) -> Result<(), ProtocolError>;

    fn decode(bytes: &[u8]) -> Result<Self, EdgeCodecError> {
        if bytes.len() > Self::MAX_BYTES {
            return Err(EdgeCodecError::TooLarge {
                limit: Self::MAX_BYTES,
            });
        }
        #[derive(Deserialize)]
        struct Probe {
            protocol_version: u16,
        }
        let message: Self = serde_json::from_slice(bytes).map_err(|err| {
            // Another version may have other fields; report that as such.
            match serde_json::from_slice::<Probe>(bytes) {
                Ok(probe) if probe.protocol_version != EDGE_PROTOCOL_VERSION => {
                    EdgeCodecError::UnsupportedVersion
                }
                _ => EdgeCodecError::Malformed {
                    line: err.line(),
                    column: err.column(),
                },
            }
        })?;
        if message.protocol_version() != EDGE_PROTOCOL_VERSION {
            return Err(EdgeCodecError::UnsupportedVersion);
        }
        message.validate().map_err(EdgeCodecError::Invalid)?;
        Ok(message)
    }

    /// Validate and serialize, so a peer never receives what it would reject.
    fn encode(&self) -> Result<Vec<u8>, EdgeCodecError> {
        if self.protocol_version() != EDGE_PROTOCOL_VERSION {
            return Err(EdgeCodecError::UnsupportedVersion);
        }
        self.validate().map_err(EdgeCodecError::Invalid)?;
        let bytes = serde_json::to_vec(self).map_err(|_| {
            EdgeCodecError::Invalid(ProtocolError::new("message is not serializable"))
        })?;
        if bytes.len() > Self::MAX_BYTES {
            return Err(EdgeCodecError::TooLarge {
                limit: Self::MAX_BYTES,
            });
        }
        Ok(bytes)
    }
}

macro_rules! edge_message {
    ($name:ident, $max:expr, |$this:ident| $body:block) => {
        impl EdgeMessage for $name {
            const MAX_BYTES: usize = $max;

            fn protocol_version(&self) -> u16 {
                self.protocol_version
            }

            fn validate(&self) -> Result<(), ProtocolError> {
                let $this = self;
                $body
            }
        }
    };
}
pub(super) use edge_message;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeErrorCode {
    /// 400, or 409 when a withdrawal finds no matching pending claim.
    InvalidRequest,
    /// 401
    Unauthorized,
    /// 403
    WorkerQuarantined,
    /// 409; stop the job and discard its result.
    StaleLease,
    /// 409; the lease is valid but `start` has not succeeded.
    NotStarted,
    /// 409; too late to decline.
    AlreadyStarted,
    /// 409; chunks of the certificate are missing. Ask which, send them and submit
    /// again.
    IncompleteUpload,
    /// 413
    PayloadTooLarge,
    /// 426; the client must upgrade.
    UnsupportedVersion,
    /// 503; retry with backoff.
    ServerBusy,
    /// 500
    InternalError,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EdgeErrorBody {
    pub error: EdgeErrorCode,
}
