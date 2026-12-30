use super::Router;
use crate::digest::{Baseline, BaselineOutcome, Delta, DeltaOutcome, DigestError, NodeDigest};

/// Untrusted nodes may use this share of the budget, so that a crowd of new accounts
/// cannot push out the digests of trusted ones.
const UNTRUSTED_BUDGET_PERCENT: usize = 75;
/// Room that must be left before a node is asked for a baseline.
const DIGEST_RESERVE_BYTES: usize = 64 << 10;

impl Router {
    pub fn digest(&self, worker_id: &str) -> Option<&NodeDigest> {
        Some(&self.node(*self.index.get(worker_id)?)?.digest)
    }

    /// The only way a digest changes, so the memory totals cannot drift. A digest that no
    /// longer fits the budget is dropped; the node then counts as holding nothing.
    pub(super) fn with_digest<T>(
        &mut self,
        worker_id: &str,
        change: impl FnOnce(&mut NodeDigest) -> T,
    ) -> Option<T> {
        let id = *self.index.get(worker_id)?;
        let node = self.nodes.get_mut(id as usize)?.as_mut()?;
        let untrusted = !node.spec.trusted;
        let mut digest = std::mem::replace(&mut node.digest, NodeDigest::new());
        let before = digest.heap_bytes();
        self.digest_bytes -= before;
        self.untrusted_digest_bytes -= if untrusted { before } else { 0 };
        let value = change(&mut digest);
        let after = digest.heap_bytes();
        if self.fits(untrusted, after) {
            self.digest_bytes += after;
            self.untrusted_digest_bytes += if untrusted { after } else { 0 };
            self.nodes[id as usize].as_mut()?.digest = digest;
        }
        Some(value)
    }

    /// Whether `more` bytes fit on top of what the totals hold now.
    fn fits(&self, untrusted: bool, more: usize) -> bool {
        self.digest_bytes.saturating_add(more) <= self.digest_budget
            && (!untrusted
                || self.untrusted_digest_bytes.saturating_add(more)
                    <= self.digest_budget / 100 * UNTRUSTED_BUDGET_PERCENT)
    }

    /// `None` for an unknown worker, as for the calls below.
    pub fn apply_baseline(
        &mut self,
        worker_id: &str,
        baseline: Baseline,
    ) -> Option<Result<BaselineOutcome, DigestError>> {
        self.with_digest(worker_id, |d| d.apply_baseline(baseline))
    }

    pub fn apply_delta(
        &mut self,
        worker_id: &str,
        delta: Delta,
    ) -> Option<Result<DeltaOutcome, DigestError>> {
        self.with_digest(worker_id, |d| d.apply_delta(delta))
    }

    /// The node admitted that it does not hold this key.
    pub fn mark_absent(&mut self, worker_id: &str, key: u64) -> bool {
        self.with_digest(worker_id, |d| d.mark_absent(key))
            .is_some()
    }

    /// Forgets everything the node claimed; it has to send a new baseline.
    pub fn reset_digest(&mut self, worker_id: &str) -> bool {
        self.with_digest(worker_id, |d| *d = NodeDigest::new())
            .is_some()
    }

    /// Whether to ask the node for a baseline: it is needed and there is room for it.
    pub fn wants_baseline(&self, worker_id: &str) -> bool {
        self.index
            .get(worker_id)
            .and_then(|&id| self.node(id))
            .is_some_and(|n| {
                n.digest.needs_baseline() && self.fits(!n.spec.trusted, DIGEST_RESERVE_BYTES)
            })
    }

    /// Heap memory of all digests.
    pub fn digest_bytes(&self) -> usize {
        self.digest_bytes
    }
}
