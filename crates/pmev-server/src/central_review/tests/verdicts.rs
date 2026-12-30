use super::*;

#[test]
fn a_certificate_waits_for_the_kernels_and_then_passes() {
    let mut center = Center::new();
    for id in ["one", "two", "three"] {
        center.enqueue(id);
        assert!(center.deliver("a", id, PROOF));
    }
    // Without kernels nothing is decided, and waiting costs nothing.
    for _ in 0..10 {
        center.review.pass().unwrap();
    }
    center.settle();
    assert_eq!(center.state("one"), WAITING);
    assert!(center.count("pmev_central_review_attached{environment=\"env-v1\"} 0"));
    assert!(center.count("pmev_certificates_waiting 3"));

    // They were delivered to an earlier process.
    center.restart();
    center.attach();
    assert!(center.count("pmev_central_review_attached{environment=\"env-v1\"} 1"));
    center.until("all are decided", |c| {
        ["one", "two", "three"]
            .iter()
            .all(|id| c.state(id) == COMPLETED)
    });
    for id in ["one", "two", "three"] {
        let receipt = center.receipt(id);
        assert_eq!((receipt.outcome, receipt.trusted), (Outcome::Passed, true));
        assert_eq!((receipt.request_id.as_str(), receipt.attempt), (id, 1));
        assert_eq!(receipt.worker_id, "worker-a");
    }
    // Each by both kernels, exactly once.
    assert_eq!((center.sieve.checks(), center.official.checks()), (3, 3));
    assert!(center.count("pmev_central_reviews_total{result=\"passed\"} 3"));
    assert!(center.count("pmev_certificates_waiting 0"));
}

#[test]
fn a_late_pass_never_writes_a_receipt_for_a_released_lease() {
    let mut center = Center::new();
    center.attach();
    center.wait_ready();
    center.enqueue("job");
    assert!(center.deliver("a", "job", PROOF));
    center.review.pass().unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    while lock(&center.review.inbox.results).is_empty() {
        assert!(Instant::now() < deadline, "review did not finish");
        std::thread::sleep(Duration::from_millis(10));
    }
    let mut first = lock(&center.review.state).reviewing.remove("job").unwrap();
    let late = lock(&center.review.inbox.results).pop().unwrap();
    assert!(late.passed());
    let record = |work: &Work, review: Review| {
        center
            .review
            .record(&mut lock(&center.review.state), work, review)
    };
    // An equal request ID alone must not route evidence to a different job
    // or certificate, even while the original lease is still current.
    first.request.work_version += 1;
    assert!(matches!(
        record(&first, late.clone()),
        Err(StoreError::StaleLease(_))
    ));
    first.request.work_version -= 1;
    first.kproof_sha256 = digest(STATEMENTS);
    assert!(matches!(
        record(&first, late.clone()),
        Err(StoreError::StaleLease(_))
    ));
    first.kproof_sha256 = digest(PROOF);
    let reference = first.lease.lease_ref();
    center
        .store
        .reject_evidence(&reference, "worker-a", "already replaced", now_ms())
        .unwrap();
    // A pending result can be delayed before its first recording or retried
    // after a different member already finished this request.
    assert!(matches!(
        record(&first, late.clone()),
        Err(StoreError::StaleLease(_))
    ));
    assert!(!center.dir.path().join("lanes/L1/signed_receipts").exists());
    assert!(center.deliver("b", "job", PROOF));
    center.until("the current lease passes", |c| c.state("job") == COMPLETED);
    let current = center.receipt("job");
    assert_eq!(current.worker_id, "worker-b");
    assert_ne!(current.lease_id, first.lease.lease_id);
    let signer = &center.review.lanes["L1"].signer;
    let signed = signer.load(&current).unwrap().unwrap();
    assert_eq!(record(&first, late), Err(StoreError::AlreadySettled));
    assert_eq!(signer.load(&current).unwrap(), Some(signed));
    assert_eq!((center.sieve.checks(), center.official.checks()), (2, 2));
}

#[test]
fn a_rejection_needs_proofs_of_two_members() {
    let mut center = Center::new();
    center.sieve.refuse();
    center.official.refuse();
    center.attach();
    center.enqueue("job");
    assert!(center.deliver("a", "job", PROOF));
    center.until("the first is refused", |c| c.state("job") == QUEUED);
    assert_eq!(center.store.invalid_certificates("member-a", 0), Ok(1));
    // For good, not only for a moment.
    std::thread::sleep(Duration::from_millis(20));
    assert!(!center.deliver("a", "job", PROOF));

    assert!(center.deliver("b", "job", PROOF));
    center.until("the second settles it", |c| c.state("job") == COMPLETED);
    let receipt = center.receipt("job");
    assert_eq!(receipt.outcome, Outcome::Failed);
    assert_eq!(receipt.failure_class, Some(FailureClass::ProofRejected));
    assert_eq!(center.store.invalid_certificates("member-b", 0), Ok(0));
}

#[test]
fn proofs_refused_for_two_members_leave_the_job_to_the_center() {
    // What the machine of the center then delivers decides.
    for good in [true, false] {
        let mut center = Center::new();
        center.sieve.refuse();
        center.official.refuse();
        center.review.know_center(crate::edge_api::Center {
            members: ["member-center".to_owned()].into(),
            can_run: Box::new(|environment, _| environment == "env-v1"),
        });
        center.attach();
        center.enqueue("job");
        for name in ["a", "b"] {
            assert!(center.deliver(name, "job", PROOF));
            center.until("it is refused", |c| c.state("job") == QUEUED);
            let member = format!("member-{name}");
            assert_eq!(center.store.invalid_certificates(&member, 0), Ok(1));
        }
        std::thread::sleep(Duration::from_millis(20));
        for name in ["a", "b", "c"] {
            assert!(!center.deliver(name, "job", PROOF), "{name}");
        }
        if good {
            for kernel in [&center.sieve, &center.official] {
                fs::remove_file(kernel.dir.path().join("refuse")).unwrap();
            }
        }
        assert!(center.deliver("center", "job", PROOF));
        center.until("the center settles it", |c| c.state("job") == COMPLETED);
        let receipt = center.receipt("job");
        let (outcome, class) = if good {
            (Outcome::Passed, None)
        } else {
            (Outcome::Failed, Some(FailureClass::ProofRejected))
        };
        assert_eq!((receipt.outcome, receipt.failure_class), (outcome, class));
    }
}

#[test]
fn official_only_central_review_passes_valid_and_requires_confirmation_on_rejection() {
    let mut center = Center::new();
    center.attach_official_only(1);
    center.wait_ready();

    // 1. Valid proof passes via official replay alone (zero sieve checks).
    center.enqueue("ok-official");
    assert!(center.deliver("a", "ok-official", PROOF));
    center.until("official-only pass", |c| {
        c.state("ok-official") == COMPLETED
    });
    let receipt = center.receipt("ok-official");
    assert_eq!(receipt.outcome, Outcome::Passed);
    assert!(receipt.trusted);
    assert_eq!(center.sieve.checks(), 0);
    assert!(center.official.checks() >= 1);

    // 2. When official replay rejects a proof, member-a alone MUST NOT settle ProofRejected
    //    (D33 / D41): job requeues for another member, and settles only after member-b confirms!
    center.official.refuse();
    center.enqueue("rej-official");
    assert!(center.deliver("a", "rej-official", PROOF));
    center.until("first rejection requeued", |c| {
        c.state("rej-official") == InternalJobState::Queued
    });
    assert!(center.deliver("b", "rej-official", PROOF));
    center.until("second member confirms rejection", |c| {
        c.state("rej-official") == COMPLETED
    });
    let rej_receipt = center.receipt("rej-official");
    assert_eq!(rej_receipt.outcome, Outcome::Failed);
    assert_eq!(rej_receipt.failure_class, Some(FailureClass::ProofRejected));
    assert_eq!(center.sieve.checks(), 0);
}

#[test]
fn central_member_kernel_refusal_settles_without_prior_history_or_barring() {
    // 1. Central member runs first (empty `state.rejections`, e.g. `trusted_only` job):
    //    must settle immediately as Failed/ProofRejected with 0 invalid_certificates/faults.
    let mut center = Center::new();
    center.sieve.refuse();
    center.official.refuse();
    center.review.know_center(crate::edge_api::Center {
        members: ["MEMBER-CENTER".to_owned()].into(),
        can_run: Box::new(|environment, _| environment == "env-v1"),
    });
    center.attach();
    center.enqueue("first-central");
    assert!(center.deliver("center", "first-central", PROOF));
    center.until("central refusal settles immediately", |c| {
        c.state("first-central") == COMPLETED
    });
    let receipt = center.receipt("first-central");
    assert_eq!(
        (receipt.outcome, receipt.failure_class, receipt.trusted),
        (Outcome::Failed, Some(FailureClass::ProofRejected), true)
    );
    assert_eq!(center.store.invalid_certificates("member-center", 0), Ok(0));
    assert_eq!(
        center
            .store
            .member_faults("member-center", 0)
            .unwrap()
            .faults,
        0
    );

    // 2. Two untrusted members fail -> `reject_evidence_for_center` sets `center_only = 1`,
    //    then server restarts (clearing in-memory `state.rejections`), then central member runs
    //    and is kernel-refuted -> must STILL settle as Failed/ProofRejected without sticking
    //    the job in Queued or barring `member-center`.
    center.enqueue("after-restart");
    for name in ["a", "b"] {
        assert!(center.deliver(name, "after-restart", PROOF));
        center.until("untrusted refusal requeued", |c| {
            c.state("after-restart") == QUEUED
        });
    }
    center.restart();
    center.review.know_center(crate::edge_api::Center {
        members: ["member-center".to_owned()].into(),
        can_run: Box::new(|environment, _| environment == "env-v1"),
    });
    center.attach();
    assert!(lock(&center.review.state).rejections.is_empty());
    assert!(center.deliver("center", "after-restart", PROOF));
    center.until("central settles after restart", |c| {
        c.state("after-restart") == COMPLETED
    });
    let receipt = center.receipt("after-restart");
    assert_eq!(
        (receipt.outcome, receipt.failure_class, receipt.trusted),
        (Outcome::Failed, Some(FailureClass::ProofRejected), true)
    );
    assert_eq!(center.store.invalid_certificates("member-center", 0), Ok(0));
    assert_eq!(
        center
            .store
            .member_faults("member-center", 0)
            .unwrap()
            .faults,
        0
    );
}
