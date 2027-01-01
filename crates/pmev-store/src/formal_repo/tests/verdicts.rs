//! The admission fixture is shared with the claim suite. All reports go
//! through the writer, including retries and sidecar fencing.
use super::*;
use crate::{CentralAttempt, CompletionStatus, ResourceDecision, SubmitOutcome, Verdict};
use pmev_contract::pm_v1::{FailureClass, InternalJobState};
use std::collections::BTreeMap;
const ID: &str = "pmformal-review";
const DECISION: &str = "9fe6c5cd-896b-456b-bc5b-9c91beb78b73";
const OTHER: &str = "4c0e872d-0fd6-448f-b44b-a2e96b27fbb3";
fn start() -> (TempDir, Store, FormalPermit, JobLease) {
    let (dir, store) = open();
    let permit = qualify(&store, "edge", "Ada", "env");
    enqueue(&store, ID, Some("Bob"), false);
    mark(&store, ID);
    let lease = work(&store, &permit, ID).expect("restricted claim");
    store
        .start(&lease.lease_ref(), "edge", 30_000, 102)
        .unwrap();
    (dir, store, permit, lease)
}
fn report(lease: &JobLease, report: WorkerReport) -> Submission {
    Submission {
        lease: lease.lease_ref(),
        worker_id: lease.worker_id.clone(),
        digest: "1".repeat(64),
        report,
    }
}

// Store checks the canonical payload. HMAC generation and verification
// belong to pmev-arbiter's pilot_receipt test.
fn receipt(store: &Store, lease: &JobLease, id: &str, diagnostic: Option<&str>) -> SignedReceipt {
    let request = store.job("L1", ID).unwrap().unwrap().request;
    let mut execution = lease.execution_lease();
    execution.worker_id = "signer".into();
    let failure = diagnostic.map(|_| FailureClass::ProofRejected);
    let outcome = if failure.is_some() {
        Outcome::Failed
    } else {
        Outcome::Passed
    };
    let body = Receipt::from_request_and_lease(
        &request,
        &execution,
        outcome,
        failure,
        true,
        decision_detail(id, diagnostic),
    );
    let fields: BTreeMap<String, serde_json::Value> =
        serde_json::from_value(serde_json::to_value(body).unwrap()).unwrap();
    SignedReceipt {
        payload: serde_json::to_string(&fields).unwrap(),
        mac: "a".repeat(64),
        kid: None,
    }
}

fn center_rerun(store: &Store, old: &JobLease) -> JobLease {
    let job = store.job("L1", ID).unwrap().unwrap();
    assert_eq!((job.state, job.attempts), (InternalJobState::Queued, 0));
    assert!(store.pending_verifications(None, 1).unwrap().is_empty());
    let history = store.lease_history("L1", ID).unwrap();
    assert!(!history[0].active);
    assert_ne!(history[0].reported_outcome, Some(Outcome::Failed));
    assert!(store.claim(filter("other", ID), 109).unwrap().is_none());
    assert!(store.claim(filter("center", ID), 109).unwrap().is_none());
    assert!(store
        .claim_and_start(filter("center", ID), 30_000, 109)
        .unwrap()
        .is_none());
    assert!(!matches!(
        store.claim_reviewer(filter("center", ID), 1, "different-device", 109),
        Ok(Some(_))
    ));
    let next = store
        .claim_reviewer(filter("center", ID), 1, "center", 110)
        .unwrap()
        .expect("new center lease")
        .lease;
    store
        .start(&next.lease_ref(), "center", 30_000, 110)
        .unwrap();
    assert_ne!(old.lease_id, next.lease_id);
    assert!(next.epoch > old.epoch);
    assert_eq!(next.attempt, 1);
    next
}

#[test]
fn restricted_reports_never_vote_and_only_a_decided_center_can_reject() {
    for result in [
        WorkerReport::Failed {
            detail: "claimed failure".into(),
            confirmations: 1,
        },
        WorkerReport::InfraFault {
            failure_class: FailureClass::Timeout,
            detail: None,
        },
        WorkerReport::OomExceededTier {
            detail: "out of memory".into(),
            next: ResourceDecision::Finish,
            exclude_member: true,
            state: "{}".into(),
        },
    ] {
        let (_dir, store, permit, lease) = start();
        let first = report(&lease, result);
        let reply = store
            .submit_with_center_confirmation(first.clone(), true, 103)
            .unwrap();
        assert_eq!(reply.outcome, SubmitOutcome::AwaitingConfirmation);
        assert!(store.submit(first, 104).unwrap().replayed);
        let center = center_rerun(&store, &lease);
        let failed = WorkerReport::Failed {
            detail: "center diagnostic".into(),
            confirmations: 2,
        };
        store.submit(report(&center, failed), 111).unwrap();
        let reference = center.lease_ref();
        let finish = |id| {
            store.complete(
                &reference,
                "center",
                Verdict::Signed(receipt(&store, &center, id, Some("center diagnostic"))),
                115,
            )
        };
        assert!(finish(DECISION).is_err());
        assert!(store
            .freeze_formal(&reference, "center", None)
            .unwrap()
            .is_none());
        assert!(finish(DECISION).is_err());
        store
            .decide_formal(&reference, "center", None, Some(DECISION), 114)
            .unwrap();
        assert!(finish(OTHER).is_err());
        assert_eq!(finish(DECISION).unwrap(), CompletionStatus::Completed);
        assert_eq!(finish(DECISION).unwrap(), CompletionStatus::Replayed);
        assert_eq!(store.formal_progress(&permit).unwrap().approved, 0);
    }
}

#[test]
fn invalid_or_disputed_certificates_and_denials_go_to_center() {
    for case in ["forged", "disputed", "denied"] {
        let (_dir, store, _, lease) = start();
        let digest = "3".repeat(64);
        let cert = WorkerReport::KproofUploaded {
            sha256: digest.clone(),
            size_bytes: 1024,
        };
        store.submit(report(&lease, cert), 103).unwrap();
        let reference = lease.lease_ref();
        match case {
            "forged" => store
                .reject_evidence(&reference, "edge", case, 104)
                .unwrap(),
            "disputed" => {
                store
                    .dispute_evidence(&reference, "edge", case, 104)
                    .unwrap();
            }
            _ => {
                store
                    .freeze_formal(&reference, "edge", Some(&digest))
                    .unwrap();
                store
                    .decide_formal(&reference, "edge", Some(&digest), None, 104)
                    .unwrap();
            }
        }
        center_rerun(&store, &lease);
        assert!(store
            .complete_certificate(&reference, "edge", &digest, 111, || panic!(
                "stale lease reached the signer"
            ))
            .is_err());
    }
}

#[test]
fn frozen_pilot_recovers_without_votes_or_duplicate_credit() {
    let (dir, store, permit, lease) = start();
    let digest = "3".repeat(64);
    let cert = WorkerReport::KproofUploaded {
        sha256: digest.clone(),
        size_bytes: 1024,
    };
    store.submit(report(&lease, cert), 103).unwrap();
    let reference = lease.lease_ref();
    store.begin_verification(&reference, "edge", 104).unwrap();
    store
        .freeze_formal(&reference, "edge", Some(&digest))
        .unwrap();
    drop(store);
    let store = Store::open(dir.path(), StoreOptions::default()).unwrap();
    let (lane_id, pending, checksum) = store.next_formal_decision(None).unwrap().unwrap();
    assert_eq!(lane_id, "L1");
    assert_eq!(pending.lease_ref(), reference);
    assert_eq!(checksum, Some(digest.clone()));
    assert!(store
        .next_formal_decision(Some(&pending.lease_id))
        .unwrap()
        .is_none());
    store.revoke_formal_permit(&permit, 105).unwrap();
    for _ in 0..10 {
        assert_eq!(
            store.begin_verification(&reference, "edge", 106).unwrap(),
            CentralAttempt::Begun { number: 1 }
        );
    }
    assert!(store.open_quorum(&reference, "edge", vec![1], 106).is_err());
    assert!(store
        .reject_evidence(&reference, "edge", "ambiguous", 106)
        .is_err());
    assert!(store
        .dispute_evidence(&reference, "edge", "ambiguous", 106)
        .is_err());
    assert!(store
        .abandon(&reference, "edge", FailureClass::Timeout, "expired", 106)
        .is_err());
    assert!(store
        .complete_certificate(&reference, "edge", &digest, 106, || panic!(
            "missing decision reached signer"
        ))
        .is_err());
    store
        .freeze_formal(&reference, "edge", Some(&digest))
        .unwrap();
    store
        .decide_formal(&reference, "edge", Some(&digest), Some(DECISION), 107)
        .unwrap();
    assert!(store.next_formal_decision(None).unwrap().is_none());
    assert!(store
        .decide_formal(&reference, "edge", Some(&digest), Some(OTHER), 107)
        .is_err());
    let signed = receipt(&store, &lease, DECISION, None);
    assert!(store
        .complete(&reference, "edge", Verdict::Signed(signed.clone()), 108)
        .is_err());
    let wrong = receipt(&store, &lease, OTHER, None);
    assert!(store
        .complete_certificate(&reference, "edge", &digest, 108, move || Ok(wrong))
        .is_err());
    assert_eq!(store.formal_progress(&permit).unwrap().approved, 0);
    store
        .complete_certificate(&reference, "edge", &digest, 109, move || Ok(signed))
        .unwrap();
    assert!(store
        .complete_certificate(&reference, "edge", &digest, 110, || panic!(
            "already signed"
        ))
        .is_err());
    assert_eq!(store.formal_progress(&permit).unwrap().approved, 1);
}
