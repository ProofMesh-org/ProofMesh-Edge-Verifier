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

use std::collections::HashMap;
use std::fmt;

pub use pmev_contract::cache_digest::custody_digest;

pub const SLICE_LEN: u64 = pmev_contract::edge_v2::CUSTODY_SLICE_BYTES;
/// Answers travel in the next heartbeat (every 15 s), so the default leaves 5 s of slack.
pub const DEFAULT_DEADLINE_MS: u64 = 20_000;
pub const MAX_OUTSTANDING: usize = 65_536;

/// An honest node must disown filter false positives and modules it has just evicted.
/// Beyond this many, plus one per `DISCLAIM_RATIO` challenges, disowning is a failure.
const DISCLAIM_FLOOR: u32 = 3;
const DISCLAIM_RATIO: u32 = 25;
/// Old history is halved so that past honesty cannot fund unlimited disowning.
const HISTORY_WINDOW: u32 = 256;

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

impl History {
    fn settle(&mut self, disclaimed: bool) {
        if self.settled >= HISTORY_WINDOW {
            self.settled /= 2;
            self.disclaimed /= 2;
        }
        self.settled += 1;
        self.disclaimed += u32::from(disclaimed);
    }

    fn over_budget(&self) -> bool {
        self.disclaimed > DISCLAIM_FLOOR + self.settled / DISCLAIM_RATIO
    }
}

/// Outstanding challenges, at most one per worker.
#[derive(Debug)]
pub struct CustodyLedger {
    deadline_ms: u64,
    issued: u64,
    outstanding: HashMap<String, Outstanding>,
    history: HashMap<String, History>,
}

impl Default for CustodyLedger {
    fn default() -> Self {
        Self::new(DEFAULT_DEADLINE_MS)
    }
}

impl CustodyLedger {
    pub fn new(deadline_ms: u64) -> Self {
        Self {
            deadline_ms,
            issued: 0,
            outstanding: HashMap::new(),
            history: HashMap::new(),
        }
    }

    /// `slice` is the reference copy of the planned bytes; only its hash is retained.
    /// `entropy` must be fresh CSPRNG output.
    pub fn issue(
        &mut self,
        worker_id: &str,
        plan: SlicePlan,
        slice: &[u8],
        entropy: &[u8; 32],
        now_ms: u64,
    ) -> Result<Challenge, CustodyError> {
        if slice.len() as u64 != plan.len {
            return Err(CustodyError::SliceLengthMismatch);
        }
        if self.outstanding.contains_key(worker_id) {
            return Err(CustodyError::AlreadyOutstanding);
        }
        if self.outstanding.len() >= MAX_OUTSTANDING {
            return Err(CustodyError::TooManyOutstanding);
        }
        // Binding the worker keeps nonces distinct between nodes, so one node's answer is
        // useless to another even if the caller's entropy repeats.
        let mut hasher = blake3::Hasher::new_derive_key("pmev-scheduler custody nonce v1");
        hasher.update(entropy);
        hasher.update(&self.issued.to_le_bytes());
        hasher.update(&now_ms.to_le_bytes());
        hasher.update(worker_id.as_bytes());
        let nonce = *hasher.finalize().as_bytes();
        self.issued = self.issued.wrapping_add(1);

        let challenge = Challenge {
            module_key: plan.module_key,
            file_blake3: plan.file_blake3,
            byte_offset: plan.offset,
            len: plan.len,
            nonce,
            expires_at_ms: now_ms.saturating_add(self.deadline_ms),
        };
        self.outstanding.insert(
            worker_id.to_owned(),
            Outstanding {
                challenge: challenge.clone(),
                expected: custody_digest(&nonce, slice),
                issued_at_ms: now_ms,
            },
        );
        Ok(challenge)
    }

    /// Settles the challenge on the first answer that names its nonce, right or wrong.
    /// `worker_id` must come from the authenticated session, not from the message.
    pub fn answer(
        &mut self,
        worker_id: &str,
        nonce: &[u8; 32],
        answer: Answer<'_>,
        now_ms: u64,
    ) -> Verdict {
        if self
            .outstanding
            .get(worker_id)
            .is_none_or(|o| o.challenge.nonce != *nonce)
        {
            return Verdict::Ignored;
        }
        let Some(settled) = self.outstanding.remove(worker_id) else {
            return Verdict::Ignored;
        };
        let module_key = settled.challenge.module_key;
        let failed = |reason| Verdict::Failed { module_key, reason };
        let history = self.history.entry(worker_id.to_owned()).or_default();
        if now_ms > settled.challenge.expires_at_ms {
            history.settle(false);
            return failed(FailureReason::Expired);
        }
        match answer {
            Answer::NotHeld => {
                history.settle(true);
                if history.over_budget() {
                    failed(FailureReason::ExcessiveDisclaims)
                } else {
                    Verdict::Disclaimed { module_key }
                }
            }
            Answer::Digest(hex) => {
                history.settle(false);
                // blake3::Hash compares in constant time.
                match blake3::Hash::from_hex(hex) {
                    Ok(got) if got == settled.expected => Verdict::Passed {
                        module_key,
                        elapsed_ms: now_ms.saturating_sub(settled.issued_at_ms),
                    },
                    _ => failed(FailureReason::WrongDigest),
                }
            }
        }
    }

    /// Removes unanswered challenges past their deadline. Each returned worker failed
    /// with [`FailureReason::Expired`].
    pub fn sweep_expired(&mut self, now_ms: u64) -> Vec<(String, [u8; 32])> {
        let expired: Vec<(String, [u8; 32])> = self
            .outstanding
            .iter()
            .filter(|(_, o)| now_ms > o.challenge.expires_at_ms)
            .map(|(worker, o)| (worker.clone(), o.challenge.module_key))
            .collect();
        for (worker, _) in &expired {
            self.outstanding.remove(worker);
            self.history
                .entry(worker.clone())
                .or_default()
                .settle(false);
        }
        expired
    }

    /// Drops all state for a deregistered worker.
    pub fn forget(&mut self, worker_id: &str) {
        self.outstanding.remove(worker_id);
        self.history.remove(worker_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mix64;

    const KEY: [u8; 32] = [7; 32];

    fn object() -> Vec<u8> {
        (0..20_000u64).map(|i| mix64(i) as u8).collect()
    }

    fn plan(len: u64, random: u64) -> Result<SlicePlan, CustodyError> {
        let blake3 = [9; 32];
        SlicePlan::new(KEY, &[GroupFile { blake3, len }], [0, random])
    }

    fn slice<'a>(object: &'a [u8], plan: &SlicePlan) -> &'a [u8] {
        &object[plan.offset() as usize..(plan.offset() + plan.len()) as usize]
    }

    fn issue(ledger: &mut CustodyLedger, worker: &str, now: u64) -> (Challenge, String) {
        let object = object();
        let plan = plan(object.len() as u64, mix64(now)).unwrap();
        let bytes = slice(&object, &plan);
        let c = ledger.issue(worker, plan, bytes, &[1; 32], now).unwrap();
        let hex = custody_digest(&c.nonce, bytes).to_hex().to_string();
        (c, hex)
    }

    fn reason(verdict: Verdict) -> Option<FailureReason> {
        match verdict {
            Verdict::Failed { reason, .. } => Some(reason),
            _ => None,
        }
    }

    #[test]
    fn offsets_cover_the_object_and_stay_in_bounds() {
        for len in [1, 4_095, 4_096, 4_097, 10_000, u64::MAX] {
            for random in [0, 1, u64::MAX / 2, u64::MAX] {
                let plan = plan(len, random).unwrap();
                assert_eq!(plan.len(), len.min(SLICE_LEN));
                assert!(plan.offset() <= len - plan.len());
            }
        }
        let end = plan(10_000, u64::MAX).unwrap();
        assert_eq!(end.offset(), 10_000 - SLICE_LEN);
        assert_eq!(plan(0, 1), Err(CustodyError::EmptyObject));
    }

    #[test]
    fn every_file_of_the_group_is_sampled() {
        let files: Vec<GroupFile> = [5_000_000, 100, 9_000]
            .iter()
            .zip(0..)
            .map(|(&len, id)| GroupFile {
                blake3: [id; 32],
                len,
            })
            .collect();
        let mut hits = [0; 3];
        for i in 0..3_000 {
            let plan = SlicePlan::new(KEY, &files, [mix64(i), mix64(i + 9_999)]).unwrap();
            let file = usize::from(plan.file_blake3()[0]);
            hits[file] += 1;
            assert!(plan.offset() + plan.len() <= files[file].len);
        }
        assert!(hits.iter().all(|h| (850..1_150).contains(h)), "{hits:?}");
        assert_eq!(
            SlicePlan::new(KEY, &[], [0, 0]),
            Err(CustodyError::EmptyObject)
        );
    }

    /// Whatever a node without any data does, it fails within four challenges.
    #[test]
    fn forged_claims_are_always_exposed() {
        for strategy in 0..3 {
            for start in 0..200u64 {
                let mut ledger = CustodyLedger::new(1_000);
                let exposed = (0..4).any(|round| {
                    let now = start * 100_000 + round * 5_000;
                    let (c, _) = issue(&mut ledger, "f", now);
                    let guess = custody_digest(&c.nonce, &[0; 4_096]).to_hex();
                    match strategy {
                        0 => !ledger.sweep_expired(now + 1_001).is_empty(),
                        1 => {
                            let answer = Answer::Digest(&guess);
                            reason(ledger.answer("f", &c.nonce, answer, now)).is_some()
                        }
                        _ => reason(ledger.answer("f", &c.nonce, Answer::NotHeld, now)).is_some(),
                    }
                });
                assert!(exposed, "strategy {strategy}");
            }
        }
    }

    #[test]
    fn correct_answer_passes_exactly_once() {
        let mut ledger = CustodyLedger::new(1_000);
        let (c, hex) = issue(&mut ledger, "a", 100);
        assert_eq!(
            ledger.answer("a", &c.nonce, Answer::Digest(&hex), 1_100),
            Verdict::Passed {
                module_key: KEY,
                elapsed_ms: 1_000
            }
        );
        assert_eq!(
            ledger.answer("a", &c.nonce, Answer::Digest(&hex), 1_100),
            Verdict::Ignored
        );
    }

    #[test]
    fn wrong_or_malformed_answers_fail_and_consume_the_challenge() {
        for bad in ["", "zz", &"0".repeat(64), &"f".repeat(4_096), "é"] {
            let mut ledger = CustodyLedger::new(1_000);
            let (c, hex) = issue(&mut ledger, "a", 0);
            assert_eq!(
                reason(ledger.answer("a", &c.nonce, Answer::Digest(bad), 1)),
                Some(FailureReason::WrongDigest)
            );
            assert_eq!(
                ledger.answer("a", &c.nonce, Answer::Digest(&hex), 2),
                Verdict::Ignored
            );
        }
    }

    #[test]
    fn late_answers_fail_even_when_correct() {
        let mut ledger = CustodyLedger::new(1_000);
        let (c, hex) = issue(&mut ledger, "a", 0);
        assert_eq!(
            reason(ledger.answer("a", &c.nonce, Answer::Digest(&hex), 1_001)),
            Some(FailureReason::Expired)
        );
    }

    #[test]
    fn answers_are_bound_to_the_challenged_worker() {
        let mut ledger = CustodyLedger::new(1_000);
        // Same entropy, module, offset and time for both workers.
        let (a, hex_a) = issue(&mut ledger, "a", 0);
        let (b, _) = issue(&mut ledger, "b", 0);
        assert_ne!(a.nonce, b.nonce);
        assert_eq!(
            ledger.answer("b", &a.nonce, Answer::Digest(&hex_a), 1),
            Verdict::Ignored
        );
        assert_eq!(
            reason(ledger.answer("b", &b.nonce, Answer::Digest(&hex_a), 1)),
            Some(FailureReason::WrongDigest)
        );
        assert!(matches!(
            ledger.answer("a", &a.nonce, Answer::Digest(&hex_a), 1),
            Verdict::Passed { .. }
        ));
    }

    #[test]
    fn replaying_an_old_answer_does_not_harm_the_next_challenge() {
        let mut ledger = CustodyLedger::new(1_000);
        let (old, old_hex) = issue(&mut ledger, "a", 0);
        ledger.answer("a", &old.nonce, Answer::Digest(&old_hex), 1);
        let (new, new_hex) = issue(&mut ledger, "a", 2);
        assert_eq!(
            ledger.answer("a", &old.nonce, Answer::Digest(&old_hex), 3),
            Verdict::Ignored
        );
        assert!(matches!(
            ledger.answer("a", &new.nonce, Answer::Digest(&new_hex), 3),
            Verdict::Passed { .. }
        ));
    }

    #[test]
    fn a_challenge_cannot_be_rerolled_and_silence_fails() {
        let mut ledger = CustodyLedger::new(1_000);
        issue(&mut ledger, "a", 0);
        let object = object();
        let plan = plan(object.len() as u64, 5).unwrap();
        let again = |ledger: &mut CustodyLedger, now| {
            ledger.issue("a", plan, slice(&object, &plan), &[2; 32], now)
        };
        assert_eq!(
            again(&mut ledger, 5_000),
            Err(CustodyError::AlreadyOutstanding)
        );
        assert!(ledger.sweep_expired(1_000).is_empty());
        assert_eq!(ledger.sweep_expired(1_001), vec![("a".to_owned(), KEY)]);
        assert!(ledger.sweep_expired(9_999).is_empty());
        assert!(again(&mut ledger, 9_999).is_ok());
        assert_eq!(
            ledger.issue("b", plan, &[0; 3], &[2; 32], 0),
            Err(CustodyError::SliceLengthMismatch)
        );
    }

    #[test]
    fn occasional_disclaims_are_tolerated_but_a_habit_is_not() {
        let mut honest = CustodyLedger::new(1_000);
        for i in 0..2_000u64 {
            let (c, hex) = issue(&mut honest, "h", i);
            let answer = if i % 100 == 99 {
                Answer::NotHeld
            } else {
                Answer::Digest(&hex)
            };
            assert_eq!(reason(honest.answer("h", &c.nonce, answer, i)), None);
        }
        // Long honest history buys only a bounded number of disclaims.
        let mut tolerated = 0;
        loop {
            let (c, _) = issue(&mut honest, "h", 3_000);
            match honest.answer("h", &c.nonce, Answer::NotHeld, 3_000) {
                Verdict::Disclaimed { .. } => tolerated += 1,
                v => break assert_eq!(reason(v), Some(FailureReason::ExcessiveDisclaims)),
            }
            assert!(tolerated < 20);
        }
        let mut fraud = CustodyLedger::new(1_000);
        let first_failure = (1..)
            .find(|&i| {
                let (c, _) = issue(&mut fraud, "f", i);
                reason(fraud.answer("f", &c.nonce, Answer::NotHeld, i)).is_some()
            })
            .unwrap();
        assert_eq!(first_failure, 4);
    }
}
