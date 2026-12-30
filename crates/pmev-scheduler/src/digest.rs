//! What each node says it has cached: a filter plus an ordered overlay of changes.
//!
//! A digest is a routing hint supplied by an untrusted node. It is never evidence
//! that a file is present: a false positive or a lie costs one extra fetch, and
//! `custody` measures how honest the claims are.
//!
//! Memory is bounded per node; [`NodeDigest::heap_bytes`] lets the caller bound the sum.

mod updates;

#[cfg(test)]
mod tests;

use std::collections::BTreeMap;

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
