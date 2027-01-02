use super::ExpiryFence;
use crate::edge_api::EdgeError;

const A: &str = "lease-0000000000000001";
const B: &str = "lease-0000000000000002";

#[test]
fn expiry_during_slot_wait_survives_clock_rollback_for_this_lease_only() {
    let fence = ExpiryFence::default();
    // The completion path has already authenticated the ticket and excluded replay.
    let check = |lease, now| fence.check_completion(lease, 10_000, || now);
    assert_eq!(check(A, 9_999), Ok(()));
    assert_eq!(check(A, 10_000), Err(EdgeError::INCOMPLETE));
    assert_eq!(check(A, 9_999), Err(EdgeError::INCOMPLETE));
    assert_eq!(check(B, 9_999), Ok(()));
}

#[test]
fn only_the_highest_rejected_signed_deadline_is_remembered() {
    let fence = ExpiryFence::default();
    let check = |deadline, now| fence.check_completion(A, deadline, || now);
    let expired = Err(EdgeError::INCOMPLETE);
    assert_eq!(check(10_000, 10_000), expired);
    assert_eq!(check(12_000, 99_000), expired);
    assert_eq!(check(10_000, 10_000), expired);
    assert_eq!(check(11_000, 9_000), expired);
    assert_eq!(check(12_000, 9_000), expired);
    // A forward jump must not turn the observed wall clock into a cutoff.
    assert_eq!(check(13_000, 9_000), Ok(()));
    assert_eq!(fence.rejected.lock().unwrap().len(), 1);
}

#[test]
fn issuing_a_ticket_respects_the_fence_without_advancing_it() {
    let fence = ExpiryFence::default();
    let issue = |lease, deadline, now| fence.check_issue(lease, deadline, || now);
    let busy = Err(EdgeError::busy(5));
    assert_eq!(issue(A, 10_000, 9_999), Ok(()));
    assert_eq!(
        fence.check_completion(A, 10_000, || 10_000),
        Err(EdgeError::INCOMPLETE)
    );
    assert_eq!(issue(A, 9_000, 8_000), busy);
    assert_eq!(issue(A, 10_000, 8_000), busy);
    assert_eq!(issue(B, 10_000, 8_000), Ok(()));
    assert_eq!(issue(A, 11_000, 11_000), busy);
    assert_eq!(issue(A, 11_000, 10_999), Ok(()));
    assert_eq!(fence.check_completion(A, 11_000, || 10_999), Ok(()));
}

#[test]
fn sweep_removes_only_unchanged_inactive_entries() {
    let fence = ExpiryFence::default();
    let check = |lease, deadline, now| fence.check_completion(lease, deadline, || now);
    let expired = Err(EdgeError::INCOMPLETE);
    assert_eq!(check(A, 10_000, 10_000), expired);
    assert_eq!(check(B, 10_000, 10_000), expired);
    fence.sweep(|lease| {
        // Interleave a later rejection between the sweep snapshot and removal.
        assert!(fence.rejected.try_lock().is_ok());
        if lease == A {
            std::thread::scope(|scope| {
                let update = scope.spawn(|| check(A, 11_000, 11_000));
                assert_eq!(update.join().unwrap(), expired);
            });
        }
        lease == B
    });
    assert_eq!(check(A, 11_000, 9_000), expired);
    assert_eq!(check(B, 10_000, 9_000), expired);
    fence.sweep(|lease| lease == A);
    assert_eq!(check(A, 11_000, 9_000), expired);
    assert_eq!(check(B, 10_000, 9_000), Ok(()));
}
