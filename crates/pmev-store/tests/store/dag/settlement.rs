#[test]
fn a_dag_settles_with_a_signed_failure() {
    let f = Fixture::new();
    f.store.enqueue_dag(dag("d", &["A"]), T0).unwrap();
    let first = f.store.settle_dag(LANE, "d", "center", T0).unwrap();
    let f = f.reopen();
    // Interrupted before signing: take it again.
    let lease = f.store.settle_dag(LANE, "d", "center", T0 + 1).unwrap();
    assert_eq!(lease.epoch, first.epoch + 1);
    assert_eq!((first.attempt, lease.attempt), (1, 1));
    assert_eq!(f.store.pending_verifications(None, 10).unwrap(), []);
    assert_eq!(
        f.store.reap_expired(T0 + 1_000 * TTL, 10).unwrap(),
        ReapSummary::default()
    );

    let class = Some(FailureClass::ProofRejected);
    stale(f.settle(&first, Outcome::Failed, class, T0 + 2));
    assert!(matches!(
        f.settle(&lease, Outcome::Passed, None, T0 + 2),
        Err(StoreError::VerdictNotPermitted(_))
    ));
    f.settle(&lease, Outcome::Failed, class, T0 + 2).unwrap();
    let view = f.store.job_status(LANE, "d").unwrap().unwrap().view;
    view.validate().unwrap();
    assert!(view.signed.is_some());

    assert_eq!(f.store.open_dags(LANE, 10).unwrap(), [""; 0]);
    let settled = StoreError::AlreadySettled;
    assert_eq!(
        f.store.save_dag(LANE, "d", 1, String::new(), T0 + 3),
        Err(settled.clone())
    );
    assert_eq!(
        f.store.settle_dag(LANE, "d", "center", T0 + 3),
        Err(settled)
    );
    f.enqueue("plain");
    assert_eq!(
        f.store.settle_dag(LANE, "plain", "center", T0),
        Err(StoreError::UnknownJob)
    );
}

#[test]
fn a_dag_may_end_as_infra_fault() {
    let f = Fixture::new();
    f.store.enqueue_dag(dag("d", &["A"]), T0).unwrap();
    let lease = f.store.settle_dag(LANE, "d", "center", T0).unwrap();
    let class = Some(FailureClass::Environment);
    f.settle(&lease, Outcome::InfraFault, class, T0).unwrap();
    let view = f.store.job_status(LANE, "d").unwrap().unwrap().view;
    view.validate().unwrap();
}

#[test]
fn dag_settles_as_passed_only_via_complete_dag_passed_with_closure_digest() {
    let f = Fixture::new();
    f.store.enqueue_dag(dag("d", &["A", "B"]), T0).unwrap();
    let stale_lease = f.store.settle_dag(LANE, "d", "center", T0).unwrap();
    let lease = f.store.settle_dag(LANE, "d", "center", T0 + 1).unwrap();
    let closure = sha("verified-full-closure-kproof");

    let passed_receipt = receipt(&f.store, &lease, Outcome::Passed, None);
    let failed_receipt = receipt(
        &f.store,
        &lease,
        Outcome::Failed,
        Some(FailureClass::ProofRejected),
    );
    let fault_receipt = receipt(
        &f.store,
        &lease,
        Outcome::InfraFault,
        Some(FailureClass::Environment),
    );

    // Ordinary `complete` continues to refuse `Passed` on `lean4:dag-l2`.
    assert!(matches!(
        f.store.complete(
            &lease.lease_ref(),
            "center",
            Verdict::Signed(passed_receipt.clone()),
            T0 + 2
        ),
        Err(StoreError::VerdictNotPermitted(_))
    ));

    // Invalid closure digests are refused.
    for bad_digest in ["", "xyz", &"AB".repeat(32), &sha("x")[..63]] {
        assert!(
            matches!(
                f.store.complete_dag_passed(
                    &lease.lease_ref(),
                    "center",
                    passed_receipt.clone(),
                    bad_digest,
                    T0 + 2
                ),
                Err(StoreError::Invalid(_))
            ),
            "{bad_digest}"
        );
    }

    // Non-passed receipts are refused by `complete_dag_passed`.
    for non_pass in [failed_receipt, fault_receipt] {
        assert!(matches!(
            f.store
                .complete_dag_passed(&lease.lease_ref(), "center", non_pass, &closure, T0 + 2),
            Err(StoreError::VerdictNotPermitted(_))
        ));
    }

    // Stale lease is refused.
    let stale_receipt = receipt(&f.store, &stale_lease, Outcome::Passed, None);
    stale(f.store.complete_dag_passed(
        &stale_lease.lease_ref(),
        "center",
        stale_receipt,
        &closure,
        T0 + 2,
    ));

    // Non-DAG jobs cannot use `complete_dag_passed`.
    f.enqueue("plain");
    let plain_lease = f.run("a", T0);
    f.submit(&plain_lease, kproof(), T0).unwrap();
    let plain_passed = receipt(&f.store, &plain_lease, Outcome::Passed, None);
    assert!(matches!(
        f.store.complete_dag_passed(
            &plain_lease.lease_ref(),
            "a",
            plain_passed,
            &closure,
            T0 + 2
        ),
        Err(StoreError::VerdictNotPermitted(_))
    ));

    // Valid call completes the DAG as `Passed` and records `closure_sha256`.
    assert_eq!(
        f.store.complete_dag_passed(
            &lease.lease_ref(),
            "center",
            passed_receipt.clone(),
            &closure,
            T0 + 3
        ),
        Ok(CompletionStatus::Completed)
    );
    let view = f.store.job_status(LANE, "d").unwrap().unwrap().view;
    view.validate().unwrap();
    assert_eq!(view.signed.as_ref(), Some(&passed_receipt));
    assert!(f.store.open_dags(LANE, 10).unwrap().is_empty());

    let history = f.store.lease_history(LANE, "d").unwrap();
    let winner = history.last().unwrap();
    assert!(!winner.active);
    assert_eq!(winner.reported_outcome, Some(Outcome::Passed));
    assert_eq!(winner.kproof_sha256.as_deref(), Some(closure.as_str()));

    // Exact replay succeeds as Replayed; altered closure digest or receipt is AlreadySettled.
    assert_eq!(
        f.store.complete_dag_passed(
            &lease.lease_ref(),
            "center",
            passed_receipt.clone(),
            &closure,
            T0 + 4
        ),
        Ok(CompletionStatus::Replayed)
    );
    assert_eq!(
        f.store.complete_dag_passed(
            &lease.lease_ref(),
            "center",
            passed_receipt,
            &sha("other-closure"),
            T0 + 4
        ),
        Err(StoreError::AlreadySettled)
    );
    assert_eq!(
        f.store.save_dag(LANE, "d", 1, "late".into(), T0 + 5),
        Err(StoreError::AlreadySettled)
    );
    assert_eq!(
        f.store.settle_dag(LANE, "d", "center", T0 + 5),
        Err(StoreError::AlreadySettled)
    );

    let f = f.reopen();
    f.store.integrity_check().unwrap();
    assert_eq!(
        f.store.dag(LANE, "d").unwrap().unwrap().state,
        InternalJobState::Completed
    );
}
