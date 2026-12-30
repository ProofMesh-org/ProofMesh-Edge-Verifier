use super::{
    custody_digest, Answer, Challenge, CustodyError, CustodyLedger, FailureReason, History,
    Outstanding, SlicePlan, Verdict, DEFAULT_DEADLINE_MS, MAX_OUTSTANDING,
};
use std::collections::HashMap;

/// An honest node must disown filter false positives and modules it has just evicted.
/// Beyond this many, plus one per `DISCLAIM_RATIO` challenges, disowning is a failure.
const DISCLAIM_FLOOR: u32 = 3;
const DISCLAIM_RATIO: u32 = 25;
/// Old history is halved so that past honesty cannot fund unlimited disowning.
const HISTORY_WINDOW: u32 = 256;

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
