//! `pm-verifier-v1` receipt signatures and their durable sidecar files.
//!
//! `mac = HMAC-SHA256(key, "pm-verifier-v1\n" || payload)`, where `payload` is
//! compact JSON with sorted keys. The Host authenticates the payload bytes, so a
//! stored receipt is returned as it was signed and never serialized again.
use hmac::{Hmac, Mac};
use pmev_contract::pm_v1::{
    is_formal_l1, is_valid_identifier, is_valid_secret, is_valid_sha256_hex, ProtocolError,
    Receipt, SignedReceipt, DRAFT_CAPABILITY,
};
use serde_json::Value;
use sha2::Sha256;
use std::{
    collections::BTreeMap,
    fmt, io,
    path::{Path, PathBuf},
};

mod sidecar;

#[cfg(test)]
mod tests;

pub const SIGNING_DOMAIN: &[u8] = b"pm-verifier-v1\n";

#[derive(Debug)]
pub enum SignerError {
    InvalidKey,
    InvalidKeyId,
    DuplicateKeyId,
    InvalidReceipt(ProtocolError),
    /// Draft verdicts never carry a signature.
    DraftNotSignable,
    /// A sidecar exists but cannot be trusted.
    Corrupt(&'static str),
    Io(&'static str, io::Error),
}

impl fmt::Display for SignerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidKey => f.write_str("receipt key must be at least 32 printable characters"),
            Self::InvalidKeyId => f.write_str("invalid receipt key id"),
            Self::DuplicateKeyId => f.write_str("receipt key ids must be distinct"),
            Self::InvalidReceipt(err) => write!(f, "refusing to sign: {err}"),
            Self::DraftNotSignable => f.write_str("draft verdicts are never signed"),
            Self::Corrupt(what) => write!(f, "corrupt signed receipt: {what}"),
            Self::Io(what, err) => write!(f, "{what}: {err}"),
        }
    }
}

impl std::error::Error for SignerError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidReceipt(err) => Some(err),
            Self::Io(_, err) => Some(err),
            _ => None,
        }
    }
}

/// One HMAC key. The Host uses the bytes of the configured string, not a decoded
/// form of it.
#[derive(Clone)]
pub struct ReceiptKey {
    mac: Hmac<Sha256>,
    kid: Option<String>,
}

impl ReceiptKey {
    pub fn new(secret: &str, kid: Option<String>) -> Result<Self, SignerError> {
        if !is_valid_secret(secret) {
            return Err(SignerError::InvalidKey);
        }
        if !kid.as_deref().is_none_or(is_valid_identifier) {
            return Err(SignerError::InvalidKeyId);
        }
        let mac = Hmac::new_from_slice(secret.as_bytes()).map_err(|_| SignerError::InvalidKey)?;
        Ok(Self { mac, kid })
    }

    pub fn kid(&self) -> Option<&str> {
        self.kid.as_deref()
    }

    fn tag(&self, payload: &str) -> Hmac<Sha256> {
        let mut mac = self.mac.clone();
        mac.update(SIGNING_DOMAIN);
        mac.update(payload.as_bytes());
        mac
    }

    fn verifies(&self, payload: &str, tag: &[u8]) -> bool {
        self.tag(payload).verify_slice(tag).is_ok()
    }
}

impl fmt::Debug for ReceiptKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReceiptKey")
            .field("secret", &"[REDACTED]")
            .field("kid", &self.kid)
            .finish()
    }
}

/// Signs with one active key and still recognizes receipts signed with retired
/// ones. Lanes have separate keys, so each needs its own signer and state
/// directory.
#[derive(Debug)]
pub struct ReceiptSigner {
    dir: PathBuf,
    active: ReceiptKey,
    retired: Vec<ReceiptKey>,
}

impl ReceiptSigner {
    pub fn new(
        state_dir: &Path,
        active: ReceiptKey,
        retired: Vec<ReceiptKey>,
    ) -> Result<Self, SignerError> {
        for (index, key) in retired.iter().enumerate() {
            let mut others = retired[..index].iter().chain([&active]);
            if key.kid.is_some() && others.any(|other| other.kid == key.kid) {
                return Err(SignerError::DuplicateKeyId);
            }
        }
        Ok(Self {
            dir: state_dir.join("signed_receipts"),
            active,
            retired,
        })
    }

    /// Sign a receipt with the active key without storing it.
    pub fn sign(&self, receipt: &Receipt) -> Result<SignedReceipt, SignerError> {
        if receipt.capability == DRAFT_CAPABILITY {
            return Err(SignerError::DraftNotSignable);
        }
        receipt.validate().map_err(SignerError::InvalidReceipt)?;
        let payload = canonical_json(receipt)?;
        let mac = hex::encode(self.active.tag(&payload).finalize().into_bytes());
        Ok(SignedReceipt {
            payload,
            mac,
            kid: self.active.kid.clone(),
        })
    }

    /// Whether any known key signed exactly these payload bytes.
    pub fn verify(&self, signed: &SignedReceipt) -> bool {
        let Ok(tag) = hex::decode(&signed.mac) else {
            return false;
        };
        is_valid_sha256_hex(&signed.mac)
            && std::iter::once(&self.active)
                .chain(&self.retired)
                .any(|key| key.kid == signed.kid && key.verifies(&signed.payload, &tag))
    }

    /// Return the stored receipt for this verdict, or sign and store it. Call this
    /// inside the transaction that settles the job: a sidecar left behind by a
    /// transaction that was rolled back is replaced by the next verdict.
    pub fn issue(&self, receipt: &Receipt) -> Result<SignedReceipt, SignerError> {
        if let Ok(Some(existing)) = self.load(receipt) {
            return Ok(existing);
        }
        let signed = self.sign(receipt)?;
        self.persist(&signed)?;
        Ok(signed)
    }
}

/// Worker identity to put on a receipt. The Host accepts any worker for formal L1
/// jobs and only the configured one for every other lane.
pub fn receipt_worker_id<'a>(
    capability: &str,
    executing_worker: &'a str,
    canonical_worker: &'a str,
) -> &'a str {
    if is_formal_l1(capability) {
        executing_worker
    } else {
        canonical_worker
    }
}

/// Compact JSON with sorted keys. Going through a `BTreeMap` keeps the order even
/// if some dependency enables the `preserve_order` feature of `serde_json`.
fn canonical_json(receipt: &Receipt) -> Result<String, SignerError> {
    let to_io = |err: serde_json::Error| SignerError::Io("serialize receipt", err.into());
    let value = serde_json::to_value(receipt).map_err(to_io)?;
    let fields: BTreeMap<String, Value> = serde_json::from_value(value).map_err(to_io)?;
    serde_json::to_string(&fields).map_err(to_io)
}
