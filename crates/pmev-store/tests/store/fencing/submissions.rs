#[test]
fn competing_certificate_reviews_issue_only_for_the_current_lease_once() {
    let f = Fixture::new();
    f.enqueue("r");
    let old = f.run("a", T0);
    f.submit(&old, kproof(), T0).unwrap();
    f.store
        .dispute_evidence(&old.lease_ref(), "a", "inconclusive", T0)
        .unwrap();
    let new = f.run("b", T0);
    f.submit(&new, kproof(), T0).unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let review = |lease: &JobLease, digest: &str| {
        let signed = receipt(&f.store, lease, Outcome::Passed, None);
        let calls = Arc::clone(&calls);
        f.store.complete_certificate(
            &lease.lease_ref(),
            &lease.worker_id,
            digest,
            T0,
            move || {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok(signed)
            },
        )
    };
    let digest = sha("kproof");
    stale(review(&old, &digest));
    stale(review(&new, &sha("other")));
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        f.store
            .complete_certificate(&new.lease_ref(), "b", &digest, T0, || {
                Err(StoreError::Io("sidecar failure".into()))
            }),
        Err(StoreError::Io("sidecar failure".into()))
    );
    assert_eq!(f.store.pending_certificates("member-b"), Ok(1));
    let barrier = Barrier::new(2);
    let race = || {
        barrier.wait();
        review(&new, &digest)
    };
    let answers = std::thread::scope(|s| {
        let other = s.spawn(race);
        [race(), other.join().unwrap()]
    });
    assert!(answers.contains(&Ok(CompletionStatus::Completed)));
    assert!(answers.contains(&Err(StoreError::AlreadySettled)));
    assert_eq!(review(&old, &digest), Err(StoreError::AlreadySettled));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(f.store.pending_certificates("member-b"), Ok(0));
    assert_eq!(
        f.store
            .has_verified_accepted_certificates("member-a", T0, 1),
        Ok(false)
    );
}

#[test]
fn a_quorum_or_an_unsubmitted_lease_cannot_issue_a_central_certificate() {
    let f = Fixture::new();
    f.enqueue("r");
    let held = f.run("a", T0);
    let lease = held.lease_ref();
    let review = || {
        f.store
            .complete_certificate(&lease, "a", &sha("kproof"), T0, || {
                panic!("must not issue a receipt")
            })
    };
    stale(review());
    f.submit(&held, kproof(), T0).unwrap();
    f.store.open_quorum(&lease, "a", vec![1], T0).unwrap();
    assert!(matches!(review(), Err(StoreError::VerdictNotPermitted(_))));
}

#[test]
fn submit_with_center_confirmation_and_certificate_is_needed_stay_atomic() {
    let f = Fixture::new();
    f.enqueue("r-fail");
    let unstarted = f.claim("a", T0);
    let fail = WorkerReport::Failed {
        detail: "bad".into(),
        confirmations: 2,
    };
    assert_eq!(
        f.store
            .submit_with_center_confirmation(submission(&unstarted, fail.clone()), true, T0,),
        Err(StoreError::NotStarted)
    );
    // Unstarted submission must not have flipped `center_confirms = 1`; two subsequent
    // started failures with `confirm_failure_at_center = false` settle directly.
    f.store.start(&unstarted.lease_ref(), "a", TTL, T0).unwrap();
    let r1 = f
        .store
        .submit_with_center_confirmation(submission(&unstarted, fail.clone()), false, T0)
        .unwrap();
    assert_eq!(r1.outcome, SubmitOutcome::AwaitingConfirmation);
    let second = f.run("b", T0 + 1);
    let r2 = f
        .store
        .submit_with_center_confirmation(submission(&second, fail), false, T0 + 1)
        .unwrap();
    assert_eq!(
        r2.outcome,
        SubmitOutcome::NeedsReceipt {
            outcome: Outcome::Failed,
            failure_class: pmev_contract::pm_v1::FailureClass::ProofRejected,
        }
    );

    // Certificate needed tracks unsettled submitted kproofs only.
    f.enqueue("r-cert");
    let cert_lease = f.run("a", T0 + 2);
    let sha = "a".repeat(64);
    assert_eq!(f.store.certificate_is_needed(&sha), Ok(false));
    let report = WorkerReport::KproofUploaded {
        sha256: sha.clone(),
        size_bytes: 128,
    };
    f.submit(&cert_lease, report, T0 + 2).unwrap();
    assert_eq!(f.store.certificate_is_needed(&sha), Ok(true));
    f.settle(&cert_lease, Outcome::Passed, None, T0 + 3)
        .unwrap();
    assert_eq!(f.store.certificate_is_needed(&sha), Ok(false));
}

#[test]
fn a_repeated_submission_gets_the_first_answer() {
    let f = Fixture::new();
    f.enqueue("r");
    let lease = f.run("a", T0);
    let first = f.store.submit(submission(&lease, fault()), T0).unwrap();
    assert!(!first.replayed);
    let f = f.reopen();
    f.run("b", T0);
    let again = f
        .store
        .submit(submission(&lease, fault()), T0 + 50 * TTL)
        .unwrap();
    assert!(again.replayed);
    assert_eq!(again.outcome, first.outcome);
    stale(f.store.submit(submission(&lease, kproof()), T0));
    assert_eq!(f.attempts("r"), 2, "replays change nothing");
}
