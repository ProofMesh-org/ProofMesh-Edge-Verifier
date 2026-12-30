use super::{
    Baseline, BaselineOutcome, Delta, DeltaOutcome, DigestError, NodeDigest, OverlayEntry,
    MAX_DELTA_KEYS, MAX_OVERLAY_KEYS, MAX_PENDING_DELTAS, MAX_REORDER_DISTANCE, MAX_REPORTED_KEYS,
};
use std::collections::HashSet;

impl Delta {
    fn len(&self) -> usize {
        self.added.len().saturating_add(self.evicted.len())
    }

    fn validate(&self) -> Result<(), DigestError> {
        if self.len() > MAX_DELTA_KEYS {
            return Err(DigestError::TooLarge);
        }
        if !self.added.is_empty() && !self.evicted.is_empty() {
            let added: HashSet<u64> = self.added.iter().copied().collect();
            if self.evicted.iter().any(|k| added.contains(k)) {
                return Err(DigestError::ContradictoryDelta);
            }
        }
        Ok(())
    }
}

impl NodeDigest {
    /// Replaces the snapshot and keeps only overlay entries newer than it. A filter with
    /// more than [`MAX_REPORTED_KEYS`] is refused.
    pub fn apply_baseline(&mut self, baseline: Baseline) -> Result<BaselineOutcome, DigestError> {
        if baseline.filter.key_count() as usize > MAX_REPORTED_KEYS {
            return Err(DigestError::TooLarge);
        }
        let version = (baseline.incarnation, baseline.generation);
        if self.version.is_some_and(|current| version <= current) {
            return Ok(BaselineOutcome::Stale);
        }
        if self
            .version
            .is_none_or(|(inc, _)| inc != baseline.incarnation)
        {
            self.overlay.clear();
            self.pending.clear();
            self.false_positives.clear();
            self.last_seq = baseline.covers_seq;
        }
        self.version = Some(version);
        self.overlay.retain(|e| e.seq > baseline.covers_seq);
        self.overlay.shrink_to_fit();
        self.pending.retain(|&seq, _| seq > baseline.covers_seq);
        self.last_seq = self.last_seq.max(baseline.covers_seq);
        self.baseline = Some(baseline.filter);
        // An intervening snapshot can split an add/evict pair. The overlay
        // keeps only the last change, so its original membership is now unknown.
        self.needs_baseline = baseline.covers_seq < self.last_seq;
        self.drain_pending();
        Ok(BaselineOutcome::Applied)
    }

    pub fn apply_delta(&mut self, delta: Delta) -> Result<DeltaOutcome, DigestError> {
        delta.validate()?;
        let Some((incarnation, _)) = self.version else {
            return Ok(DeltaOutcome::NeedBaseline);
        };
        if delta.incarnation > incarnation {
            self.needs_baseline = true;
            return Ok(DeltaOutcome::NeedBaseline);
        }
        if delta.incarnation < incarnation || delta.seq <= self.last_seq {
            return Ok(DeltaOutcome::Stale);
        }
        let ahead = delta.seq - self.last_seq;
        if ahead > 1 {
            let known = self.pending.contains_key(&delta.seq);
            let held: usize = self.pending.values().map(Delta::len).sum();
            if ahead > MAX_REORDER_DISTANCE
                || (!known
                    && (self.pending.len() >= MAX_PENDING_DELTAS
                        || held + delta.len() > MAX_OVERLAY_KEYS))
            {
                self.needs_baseline = true;
                return Ok(DeltaOutcome::NeedBaseline);
            }
            // First copy wins, so a replay cannot rewrite a held delta.
            self.pending.entry(delta.seq).or_insert(delta);
            return Ok(DeltaOutcome::Buffered {
                waiting_for: self.last_seq + 1,
            });
        }
        if !self.fold(&delta) {
            return Ok(DeltaOutcome::NeedBaseline);
        }
        self.drain_pending();
        Ok(DeltaOutcome::Applied {
            through_seq: self.last_seq,
        })
    }

    fn drain_pending(&mut self) {
        while let Some(next) = self.last_seq.checked_add(1) {
            let Some(delta) = self.pending.remove(&next) else {
                return;
            };
            if !self.fold(&delta) {
                return;
            }
        }
    }

    fn fold(&mut self, delta: &Delta) -> bool {
        // Later entries win when keys repeat, and the delta is newer than the overlay.
        let entry = |present| {
            move |&key| OverlayEntry {
                key,
                seq: delta.seq,
                present,
                from_baseline: !present,
            }
        };
        let mut fresh: Vec<OverlayEntry> = delta
            .added
            .iter()
            .map(entry(true))
            .chain(delta.evicted.iter().map(entry(false)))
            .collect();
        fresh.sort_unstable_by_key(|e| e.key);
        fresh.dedup_by_key(|e| e.key);
        let kept = self
            .overlay
            .iter()
            .filter(|e| fresh.binary_search_by_key(&e.key, |f| f.key).is_err())
            .count();
        if kept + fresh.len() > MAX_OVERLAY_KEYS {
            self.needs_baseline = true;
            return false;
        }
        // Contiguous deltas are set differences. Preserve the first change
        // across later replacements, even if the filter has a false positive.
        for entry in &mut fresh {
            if let Ok(at) = self.overlay_at(entry.key) {
                entry.from_baseline = self.overlay[at].from_baseline;
            }
        }
        let mut merged = Vec::with_capacity(kept + fresh.len());
        merged.extend(
            self.overlay
                .iter()
                .filter(|e| fresh.binary_search_by_key(&e.key, |f| f.key).is_err()),
        );
        if !self.false_positives.is_empty() {
            let added = |key: &u64| {
                fresh
                    .binary_search_by_key(key, |f| f.key)
                    .is_ok_and(|i| fresh[i].present)
            };
            self.false_positives.retain(|d| !added(&d.key));
        }
        merged.append(&mut fresh);
        merged.sort_unstable_by_key(|e| e.key);
        self.overlay = merged;
        self.last_seq = delta.seq;
        true
    }
}
