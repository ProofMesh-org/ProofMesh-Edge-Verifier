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
