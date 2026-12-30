//! Cache-custody challenges: `BLAKE3(nonce || slice)` over a random 4 KiB slice.
//!
//! A correct answer proves that the node could obtain the slice before the deadline.
//! It does not prove local possession: a node can fetch 4 KiB from a mirror or a peer
//! within any deadline an honest home link can meet. The check therefore exposes nodes
//! that cannot produce claimed data and makes the rest pay for every challenge. It is
//! an input to routing and reputation, never evidence for a proof verdict.
//!
//! The slice comes from one file of a module's group (`.olean` and the sidecars listed in
//! the manifest). Files are picked uniformly, not by size, so a missing small sidecar is
//! as likely to be caught as a missing `.olean`.
//!
//! One challenge detects a node that can serve a fraction `f` of its claims with
//! probability `1 - f`, so `n` challenges detect it with probability `1 - f^n`.

mod ledger;

#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::fmt;

pub use pmev_contract::cache_digest::custody_digest;

pub const SLICE_LEN: u64 = pmev_contract::edge_v2::CUSTODY_SLICE_BYTES;
/// Answers travel in the next heartbeat (every 15 s), so the default leaves 5 s of slack.
pub const DEFAULT_DEADLINE_MS: u64 = 20_000;
pub const MAX_OUTSTANDING: usize = 65_536;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CustodyError {
    EmptyObject,
    SliceLengthMismatch,
    /// Settle or expire the current challenge first; a node cannot re-roll it.
    AlreadyOutstanding,
    TooManyOutstanding,
}

impl fmt::Display for CustodyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::EmptyObject => "cannot challenge an empty object",
            Self::SliceLengthMismatch => "reference slice does not match the plan",
            Self::AlreadyOutstanding => "worker already has an outstanding challenge",
            Self::TooManyOutstanding => "too many outstanding challenges",
        })
    }
}

impl std::error::Error for CustodyError {}

/// One file of a module group: BLAKE3 of its uncompressed content, and its length.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GroupFile {
    pub blake3: [u8; 32],
    pub len: u64,
}

/// Which bytes to read from the reference copy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlicePlan {
    module_key: [u8; 32],
    file_blake3: [u8; 32],
    offset: u64,
    len: u64,
}

impl SlicePlan {
    /// `files` is the module's whole group. `random` must be fresh CSPRNG output. Files
    /// under 4 KiB are challenged whole.
    pub fn new(
        module_key: [u8; 32],
        files: &[GroupFile],
        random: [u64; 2],
    ) -> Result<Self, CustodyError> {
        // Maps a random word to 0..n; the result is below `n`.
        let below = |r: u64, n: u128| ((u128::from(r) * n) >> 64) as u64;
        let file = files
            .get(below(random[0], files.len() as u128) as usize)
            .filter(|f| f.len > 0)
            .ok_or(CustodyError::EmptyObject)?;
        let len = file.len.min(SLICE_LEN);
        Ok(Self {
            module_key,
            file_blake3: file.blake3,
            offset: below(random[1], u128::from(file.len - len) + 1),
            len,
        })
    }

    pub fn file_blake3(&self) -> [u8; 32] {
        self.file_blake3
    }

    pub fn offset(&self) -> u64 {
        self.offset
    }

    pub fn len(&self) -> u64 {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

/// The worker hashes `len` bytes at `byte_offset` of the file and echoes `nonce`. Only
/// `file_blake3`, `byte_offset` and `nonce` go on the wire; `module_key` stays here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Challenge {
    pub module_key: [u8; 32],
    pub file_blake3: [u8; 32],
    pub byte_offset: u64,
    pub len: u64,
    pub nonce: [u8; 32],
    pub expires_at_ms: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer<'a> {
    /// Lowercase or uppercase hex of `BLAKE3(nonce || slice)`.
    Digest(&'a str),
    /// The node says it does not hold this module.
    NotHeld,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FailureReason {
    WrongDigest,
    Expired,
    ExcessiveDisclaims,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Passed {
        module_key: [u8; 32],
        elapsed_ms: u64,
    },
    /// Clear the node's affinity and record one custody failure.
    Failed {
        module_key: [u8; 32],
        reason: FailureReason,
    },
    /// Tolerated. Mark the key absent in the node's digest.
    Disclaimed { module_key: [u8; 32] },
    /// No challenge with this nonce is outstanding for this worker: a replay, a late
    /// duplicate, or another node's nonce. Nothing is consumed.
    Ignored,
}

#[derive(Debug)]
struct Outstanding {
    challenge: Challenge,
    expected: blake3::Hash,
    issued_at_ms: u64,
}

#[derive(Clone, Copy, Debug, Default)]
struct History {
    settled: u32,
    disclaimed: u32,
}

/// Outstanding challenges, at most one per worker.
#[derive(Debug)]
pub struct CustodyLedger {
    deadline_ms: u64,
    issued: u64,
    outstanding: HashMap<String, Outstanding>,
    history: HashMap<String, History>,
}
