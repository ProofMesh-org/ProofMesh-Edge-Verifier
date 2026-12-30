//! What each node says it has cached: a filter plus an ordered overlay of changes.
//!
//! A digest is a routing hint supplied by an untrusted node. It is never evidence
//! that a file is present: a false positive or a lie costs one extra fetch, and
//! `custody` measures how honest the claims are.
//!
//! Memory is bounded per node; [`NodeDigest::heap_bytes`] lets the caller bound the sum.

use std::collections::{BTreeMap, HashSet};

pub use pmev_contract::cache_digest::{
    digest_key, BaselineFilter, DigestError, MAX_BASELINE_KEYS, MAX_REPORTED_KEYS,
};
pub use pmev_contract::edge_v2::MAX_DELTA_KEYS;

/// Changes kept since the last baseline. More of them call for a new baseline.
pub const MAX_OVERLAY_KEYS: usize = 2_048;
pub const MAX_PENDING_DELTAS: usize = 8;
/// A delta further ahead than this cannot be bridged by reordering.
pub const MAX_REORDER_DISTANCE: u64 = 64;
pub const MAX_KNOWN_FALSE_POSITIVES: usize = 256;

/// A full snapshot. `incarnation` increases whenever the worker restarts its delta
/// sequence; `covers_seq` is the last delta already folded into the filter.
#[derive(Clone, Debug)]
pub struct Baseline {
    pub incarnation: u64,
    pub generation: u64,
    pub covers_seq: u64,
    pub filter: BaselineFilter,
}

/// Changes since the previous delta. `seq` starts at `covers_seq + 1`, without gaps.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Delta {
    pub incarnation: u64,
    pub seq: u64,
    pub added: Vec<u64>,
    pub evicted: Vec<u64>,
}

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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BaselineOutcome {
    Applied,
    /// Replayed or older than the current snapshot; ignored.
    Stale,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeltaOutcome {
    Applied {
        through_seq: u64,
    },
    /// Arrived early; held until the missing sequence numbers arrive.
    Buffered {
        waiting_for: u64,
    },
    /// Replay or a previous incarnation; ignored.
    Stale,
    /// The gap or the overlay cannot be reconciled. Ask the worker for a baseline.
    NeedBaseline,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Claim {
    Absent,
    /// Reported by the filter only, so it may be a false positive.
    Filter,
    /// Explicitly listed in a delta.
    Exact,
}

#[derive(Clone, Copy, Debug)]
struct OverlayEntry {
    key: u64,
    seq: u64,
    present: bool,
    /// The first change was an eviction, so this key consumed a baseline slot.
    from_baseline: bool,
}

#[derive(Debug)]
struct Disclaimer {
    key: u64,
    generation: u64,
}

#[derive(Debug, Default)]
pub struct NodeDigest {
    version: Option<(u64, u64)>,
    last_seq: u64,
    baseline: Option<BaselineFilter>,
    /// Sorted by key. A sorted vector takes a third of the memory of a hash map.
    overlay: Vec<OverlayEntry>,
    pending: BTreeMap<u64, Delta>,
    /// Sorted by key. Routing exclusions survive snapshots in the same incarnation.
    false_positives: Vec<Disclaimer>,
    needs_baseline: bool,
}

impl NodeDigest {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn needs_baseline(&self) -> bool {
        self.warmth().is_none()
    }

    /// Conservative indication of a populated, synchronized cache. A routing
    /// hint only. File contents still require independent custody checks.
    pub fn has_cached_keys(&self) -> bool {
        self.warmth() == Some(true)
    }

    /// Only a synchronized, definitely empty report is cold. A disclaimer
    /// alone may describe a filter false positive instead of a real eviction.
    pub fn warmth(&self) -> Option<bool> {
        let filter = self.baseline.as_ref()?;
        if self.needs_baseline || !self.pending.is_empty() {
            return None;
        }
        let mut remaining = filter.key_count() as usize;
        // Common case: even if every exception removed a different key,
        // the baseline cannot be exhausted.
        if remaining > self.overlay.len() + self.false_positives.len() {
            return Some(true);
        }
        for entry in &self.overlay {
            if entry.present {
                return Some(true);
            }
            if entry.from_baseline {
                if !filter.contains(entry.key) {
                    return None; // Eviction without a matching claim.
                }
                remaining = remaining.checked_sub(1)?;
            }
        }
        if remaining == 0 {
            return Some(false);
        }
        // A fresh snapshot already counts the keys held after earlier
        // disclaimers. Tombstones account for confirmed evictions.
        let (_, generation) = self.version?;
        let uncertain = self
            .false_positives
            .iter()
            .filter(|d| {
                d.generation == generation
                    && self.overlay_at(d.key).is_err()
                    && filter.contains(d.key)
            })
            .count();
        (remaining > uncertain).then_some(true)
    }

    pub fn last_seq(&self) -> u64 {
        self.last_seq
    }

    /// Approximate heap memory in use.
    pub fn heap_bytes(&self) -> usize {
        let pending: usize = self
            .pending
            .values()
            .map(|d| 8 * (d.added.capacity() + d.evicted.capacity()) + 128)
            .sum();
        self.baseline.as_ref().map_or(0, BaselineFilter::heap_bytes)
            + self.overlay.capacity() * std::mem::size_of::<OverlayEntry>()
            + self.false_positives.capacity() * std::mem::size_of::<Disclaimer>()
            + pending
    }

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

    fn overlay_at(&self, key: u64) -> Result<usize, usize> {
        self.overlay.binary_search_by_key(&key, |e| e.key)
    }

    fn disclaimer_at(&self, key: u64) -> Result<usize, usize> {
        self.false_positives.binary_search_by_key(&key, |d| d.key)
    }

    /// Records a claim the node itself has disowned, such as a filter false positive.
    /// Survives later baselines and is cleared when a delta adds the key.
    pub fn mark_absent(&mut self, key: u64) {
        let Some((_, generation)) = self.version else {
            return;
        };
        if let Ok(at) = self.overlay_at(key) {
            self.overlay[at].present = false;
        }
        match self.disclaimer_at(key) {
            Ok(at) => self.false_positives[at].generation = generation,
            Err(at) if self.false_positives.len() < MAX_KNOWN_FALSE_POSITIVES => {
                self.false_positives
                    .insert(at, Disclaimer { key, generation });
            }
            Err(_) => {}
        }
    }

    pub fn claim(&self, key: u64) -> Claim {
        match self.overlay_at(key) {
            Ok(at) if self.overlay[at].present => Claim::Exact,
            Ok(_) => Claim::Absent,
            Err(_)
                if self.baseline.as_ref().is_some_and(|b| b.contains(key))
                    && self.disclaimer_at(key).is_err() =>
            {
                Claim::Filter
            }
            Err(_) => Claim::Absent,
        }
    }

    pub fn contains(&self, key: u64) -> bool {
        self.claim(key) != Claim::Absent
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mix64;

    fn keys(range: std::ops::Range<u64>) -> Vec<u64> {
        range.map(mix64).collect()
    }

    fn baseline(incarnation: u64, generation: u64, covers_seq: u64, keys: &[u64]) -> Baseline {
        Baseline {
            incarnation,
            generation,
            covers_seq,
            filter: BaselineFilter::build(keys).unwrap(),
        }
    }

    fn delta(seq: u64, added: &[u64], evicted: &[u64]) -> Delta {
        Delta {
            incarnation: 1,
            seq,
            added: added.to_vec(),
            evicted: evicted.to_vec(),
        }
    }

    #[test]
    fn deltas_override_the_baseline() {
        let mut d = NodeDigest::new();
        assert!(d.needs_baseline());
        assert_eq!(
            d.apply_delta(delta(1, &[1], &[])),
            Ok(DeltaOutcome::NeedBaseline)
        );
        d.apply_baseline(baseline(1, 1, 0, &[10, 11])).unwrap();
        assert_eq!(d.claim(10), Claim::Filter);
        assert_eq!(
            d.apply_delta(delta(1, &[20], &[10])),
            Ok(DeltaOutcome::Applied { through_seq: 1 })
        );
        assert_eq!(d.claim(20), Claim::Exact);
        assert_eq!(d.claim(10), Claim::Absent);
        assert!(d.contains(11));
        assert_eq!(
            d.apply_delta(delta(2, &[5], &[5])),
            Err(DigestError::ContradictoryDelta)
        );
        assert_eq!(d.last_seq(), 1);
    }

    #[test]
    fn reordered_and_replayed_deltas_converge() {
        let mut d = NodeDigest::new();
        d.apply_baseline(baseline(1, 1, 0, &[])).unwrap();
        // 1 adds the key, 2 evicts it, 3 adds another. Delivery order: 3, 2, 1.
        assert_eq!(
            d.apply_delta(delta(3, &[8], &[])),
            Ok(DeltaOutcome::Buffered { waiting_for: 1 })
        );
        // A forged copy of a held sequence number does not replace it.
        d.apply_delta(delta(3, &[99], &[])).unwrap();
        d.apply_delta(delta(2, &[], &[7])).unwrap();
        assert!(!d.contains(8));
        assert_eq!(
            d.apply_delta(delta(1, &[7], &[])),
            Ok(DeltaOutcome::Applied { through_seq: 3 })
        );
        assert!(!d.contains(7) && d.contains(8) && !d.contains(99));
        assert_eq!(d.apply_delta(delta(1, &[7], &[])), Ok(DeltaOutcome::Stale));
        assert!(!d.contains(7));
    }

    #[test]
    fn unbridgeable_gaps_request_a_baseline() {
        let mut d = NodeDigest::new();
        d.apply_baseline(baseline(1, 1, 0, &[])).unwrap();
        assert_eq!(
            d.apply_delta(delta(MAX_REORDER_DISTANCE + 1, &[1], &[])),
            Ok(DeltaOutcome::NeedBaseline)
        );
        assert!(d.needs_baseline());
        d.apply_baseline(baseline(1, 2, 0, &[])).unwrap();
        for seq in 2..2 + MAX_PENDING_DELTAS as u64 {
            assert!(matches!(
                d.apply_delta(delta(seq, &[seq], &[])),
                Ok(DeltaOutcome::Buffered { .. })
            ));
        }
        assert_eq!(
            d.apply_delta(delta(20, &[1], &[])),
            Ok(DeltaOutcome::NeedBaseline)
        );
        assert_eq!(
            d.apply_delta(delta(u64::MAX, &[1], &[])),
            Ok(DeltaOutcome::NeedBaseline)
        );
    }

    #[test]
    fn baseline_keeps_only_newer_deltas_and_rejects_replay() {
        let mut d = NodeDigest::new();
        d.apply_baseline(baseline(1, 1, 0, &[1])).unwrap();
        d.apply_delta(delta(1, &[100], &[])).unwrap();
        d.apply_delta(delta(2, &[200], &[1])).unwrap();
        // Built after delta 1 but before delta 2.
        assert_eq!(
            d.apply_baseline(baseline(1, 2, 1, &[1, 100])),
            Ok(BaselineOutcome::Applied)
        );
        assert_eq!(d.claim(100), Claim::Filter);
        assert_eq!(d.claim(200), Claim::Exact);
        assert_eq!(d.claim(1), Claim::Absent);
        for (inc, generation) in [(1, 2), (1, 1), (0, 9)] {
            assert_eq!(
                d.apply_baseline(baseline(inc, generation, 9, &[])),
                Ok(BaselineOutcome::Stale)
            );
        }
        assert_eq!(d.last_seq(), 2);
    }

    #[test]
    fn restart_resets_the_sequence_and_ignores_old_incarnations() {
        let mut d = NodeDigest::new();
        d.apply_baseline(baseline(1, 5, 0, &[])).unwrap();
        d.apply_delta(delta(1, &[42], &[])).unwrap();
        let newer = Delta {
            incarnation: 2,
            ..delta(1, &[43], &[])
        };
        assert_eq!(d.apply_delta(newer.clone()), Ok(DeltaOutcome::NeedBaseline));
        d.apply_baseline(baseline(2, 1, 0, &[])).unwrap();
        assert!(!d.contains(42));
        assert_eq!(d.apply_delta(delta(2, &[44], &[])), Ok(DeltaOutcome::Stale));
        assert_eq!(
            d.apply_delta(newer),
            Ok(DeltaOutcome::Applied { through_seq: 1 })
        );
    }

    #[test]
    fn disclaimed_eviction_counts_once_even_after_a_later_snapshot() {
        let mut d = NodeDigest::new();
        d.apply_baseline(baseline(1, 1, 0, &[10, 11])).unwrap();
        d.mark_absent(11);
        d.apply_delta(delta(1, &[], &[11])).unwrap();
        assert!(d.has_cached_keys() && d.contains(10) && !d.contains(11));
        d.apply_baseline(baseline(1, 2, 1, &[10])).unwrap();
        assert!(d.has_cached_keys());
        d.apply_delta(delta(2, &[], &[10])).unwrap();
        assert_eq!(d.warmth(), Some(false));
    }

    #[test]
    fn reordered_evictions_only_remove_keys_from_their_original_set() {
        let mut d = NodeDigest::new();
        d.apply_baseline(baseline(1, 1, 0, &[10])).unwrap();
        d.apply_delta(delta(2, &[], &[11])).unwrap();
        assert_eq!(d.warmth(), None);
        d.apply_delta(delta(1, &[11], &[])).unwrap();
        assert!(d.has_cached_keys() && !d.contains(11));
        d.apply_delta(delta(3, &[], &[10])).unwrap();
        assert_eq!(d.warmth(), Some(false));
        d.apply_delta(delta(4, &[10], &[])).unwrap();
        d.apply_delta(delta(5, &[], &[10])).unwrap();
        assert_eq!(d.warmth(), Some(false));
    }

    #[test]
    fn a_snapshot_between_an_add_and_eviction_needs_a_current_count() {
        let mut d = NodeDigest::new();
        d.apply_baseline(baseline(1, 1, 0, &[])).unwrap();
        d.apply_delta(delta(1, &[10], &[])).unwrap();
        d.apply_delta(delta(2, &[], &[10])).unwrap();
        d.apply_baseline(baseline(1, 2, 1, &[10])).unwrap();
        assert!(!d.contains(10) && d.needs_baseline());
        d.apply_baseline(baseline(1, 3, 2, &[])).unwrap();
        assert_eq!(d.warmth(), Some(false));
    }

    #[test]
    fn ambiguous_disclaimer_requests_a_snapshot_until_eviction_is_confirmed() {
        let mut d = NodeDigest::new();
        d.apply_baseline(baseline(1, 1, 0, &[10])).unwrap();
        d.mark_absent(10);
        assert!(d.needs_baseline());
        assert_eq!(d.warmth(), None);
        d.apply_delta(delta(1, &[], &[10])).unwrap();
        assert_eq!(d.warmth(), Some(false));
    }

    #[test]
    fn fresh_snapshot_resolves_a_singleton_filter_false_positive() {
        for held in [1, 323] {
            let mut d = NodeDigest::new();
            d.apply_baseline(baseline(1, 1, 0, &[1])).unwrap();
            // The pinned BinaryFuse8 filter for [1] also matches 323.
            assert_eq!(d.claim(323), Claim::Filter);
            d.mark_absent(323);
            assert_eq!(d.warmth(), None);
            assert!(d.needs_baseline());

            // A replay cannot resolve the disclaimer. A newer snapshot can,
            // even if the worker acquired 323 instead of retaining 1.
            d.apply_baseline(baseline(1, 1, 0, &[1])).unwrap();
            assert!(d.needs_baseline());
            d.apply_baseline(baseline(1, 2, 0, &[held])).unwrap();
            assert_eq!(d.warmth(), Some(true), "held {held}");
            assert!(!d.needs_baseline());

            d.apply_delta(delta(1, &[], &[held])).unwrap();
            assert_eq!(d.warmth(), Some(false));
            d.apply_baseline(baseline(1, 3, 1, &[])).unwrap();
            assert_eq!(d.warmth(), Some(false));
        }
    }

    #[test]
    fn disowned_keys_stay_absent_until_added_again() {
        let mut d = NodeDigest::new();
        d.apply_baseline(baseline(1, 1, 0, &[5])).unwrap();
        d.mark_absent(5);
        d.apply_baseline(baseline(1, 2, 0, &[5])).unwrap();
        assert!(!d.contains(5));
        assert_eq!(d.warmth(), Some(true));
        d.mark_absent(5);
        assert_eq!(d.warmth(), None);
        d.apply_delta(delta(1, &[5], &[])).unwrap();
        assert_eq!(d.claim(5), Claim::Exact);
        assert_eq!(d.warmth(), Some(true));
        d.apply_baseline(baseline(1, 3, 1, &[5])).unwrap();
        assert_eq!(d.claim(5), Claim::Filter);
    }

    #[test]
    fn extreme_sequence_numbers_do_not_overflow() {
        let mut d = NodeDigest::new();
        d.apply_baseline(baseline(u64::MAX, u64::MAX, u64::MAX, &[]))
            .unwrap();
        let last = Delta {
            incarnation: u64::MAX,
            ..delta(u64::MAX, &[1], &[])
        };
        assert_eq!(d.apply_delta(last), Ok(DeltaOutcome::Stale));
    }

    #[test]
    fn oversized_reports_are_refused() {
        let mut d = NodeDigest::new();
        let big = delta(1, &keys(0..MAX_DELTA_KEYS as u64 + 1), &[]);
        assert_eq!(d.apply_delta(big), Err(DigestError::TooLarge));
        let many = keys(0..MAX_REPORTED_KEYS as u64 + 1);
        assert_eq!(
            d.apply_baseline(baseline(1, 1, 0, &many)),
            Err(DigestError::TooLarge)
        );
        assert!(d.needs_baseline() && d.heap_bytes() == 0);
    }

    #[test]
    fn memory_is_bounded_whatever_the_node_sends() {
        let mut d = NodeDigest::new();
        d.apply_baseline(baseline(1, 1, 0, &keys(0..MAX_REPORTED_KEYS as u64)))
            .unwrap();
        let step = 512;
        let full = MAX_OVERLAY_KEYS as u64 / step;
        for i in 0..full {
            let batch = keys(i * step..(i + 1) * step);
            assert!(matches!(
                d.apply_delta(delta(i + 1, &batch, &[])),
                Ok(DeltaOutcome::Applied { .. })
            ));
        }
        // Changing known keys again needs no more room.
        assert_eq!(
            d.apply_delta(delta(full + 1, &[], &keys(0..step))),
            Ok(DeltaOutcome::Applied {
                through_seq: full + 1
            })
        );
        assert!(!d.contains(mix64(0)) && d.contains(mix64(step)));
        for i in 0..2 * MAX_KNOWN_FALSE_POSITIVES as u64 {
            d.mark_absent(mix64(i + 1_000_000));
        }
        for seq in 0..20 {
            let batch = keys(seq * 4_000..seq * 4_000 + 300);
            d.apply_delta(delta(full + 3 + seq, &batch, &[])).unwrap();
        }
        assert_eq!(
            d.apply_delta(delta(full + 2, &[1], &[])),
            Ok(DeltaOutcome::NeedBaseline)
        );
        assert!(d.needs_baseline());
        assert_eq!(d.last_seq(), full + 1);
        assert!(d.heap_bytes() < 128 * 1024, "{}", d.heap_bytes());
    }
}
