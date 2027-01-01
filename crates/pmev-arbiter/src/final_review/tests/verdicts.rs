#[test]
fn pilot_receipt_signs_the_host_decision_without_rebinding_execution() {
    let center = Center::new();
    let reviewer = center.scripted(Gate::Open, sieve_accepts(), official_accepts());
    let review = reviewer.review(&center.goal(CONTROL));
    let decision = "af21539b-421f-470b-862e-80b3b44b7308";
    let sign =
        |worker, id| review.sign_with_decision(&center.signer, &lease(worker), CANONICAL, Some(id));
    assert!(matches!(
        sign(CANONICAL, decision),
        Err(SignError::WrongLease)
    ));
    assert!(matches!(
        sign("edge-1", "bad\nvalue"),
        Err(SignError::InvalidDecision)
    ));
    let signed = sign("edge-1", decision).unwrap();
    assert!(center.signer.verify(&signed));
    let receipt: Receipt = serde_json::from_str(&signed.payload).unwrap();
    assert_eq!(receipt.worker_id, CANONICAL);
    assert_eq!(receipt.outcome, Outcome::Passed);
    assert_eq!(receipt.detail, Some(format!("pmev-decision-v1 {decision}")));
    assert_eq!(receipt.lease_id, lease("edge-1").lease_id);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&signed.payload)
            .unwrap()
            .as_object()
            .unwrap()
            .len(),
        19
    );
    let mut changed = signed;
    changed.payload = changed.payload.replace(decision, "another");
    assert!(!center.signer.verify(&changed));
}

#[test]
fn four_confirmations_make_a_signed_pass() {
    let center = Center::new();
    let reviewer = center.scripted(Gate::Open, sieve_accepts(), official_accepts());
    let review = reviewer.review(&center.goal(CONTROL));
    assert!(review.passed(), "{:?}", review.refusal());
    assert_eq!(review.foreign_inductives(), ["Gap.T"]);
    let receipt = center.receipt(&review);
    assert_eq!(receipt.outcome, Outcome::Passed);
    assert_eq!(receipt.failure_class, None);
    assert!(receipt.trusted);
    assert_eq!(receipt.worker_id, "edge-1");
    assert_eq!(receipt.attempt, 1);
    assert!(is_staging_empty(&center));
}

#[test]
fn failures_are_filed_by_what_both_kernels_say() {
    use FailureClass::{Environment, ProofRejected, ResourceLimit, Timeout};
    use KernelFailureKind as Kind;
    let center = Center::new();
    for (check, replay, basis, class) in [
        (
            sieve_fails(Kind::ProofRejected),
            official_refuses(Kind::ProofRejected),
            Basis::Kernels,
            ProofRejected,
        ),
        (
            sieve_fails(Kind::NotAllowed),
            official_refuses(Kind::NotAllowed),
            Basis::Kernels,
            ProofRejected,
        ),
        (
            sieve_fails(Kind::ProofRejected),
            official_refuses(Kind::NotChecked),
            Basis::Inconclusive,
            Environment,
        ),
        (
            sieve_fails(Kind::ProofRejected),
            official_refuses(Kind::NotAllowed),
            Basis::Inconclusive,
            Environment,
        ),
        (
            sieve_fails(Kind::ProofRejected),
            official_refuses(Kind::MissingDependency),
            Basis::Inconclusive,
            Environment,
        ),
        (
            sieve_fails(Kind::ProofRejected),
            official_fails(Kind::Timeout),
            Basis::Inconclusive,
            Timeout,
        ),
        (
            sieve_accepts(),
            official_fails(Kind::Memory),
            Basis::Inconclusive,
            ResourceLimit,
        ),
        (
            sieve_accepts(),
            official_fails(Kind::Unavailable),
            Basis::Infrastructure,
            Environment,
        ),
        (
            sieve_fails(Kind::Unavailable),
            official_accepts(),
            Basis::Infrastructure,
            Environment,
        ),
        (
            sieve_fails(Kind::Timeout),
            official_accepts(),
            Basis::Inconclusive,
            Timeout,
        ),
        (
            sieve_fails(Kind::NotChecked),
            official_accepts(),
            Basis::Inconclusive,
            Environment,
        ),
        (
            sieve_fails(Kind::MissingDependency),
            official_accepts(),
            Basis::Inconclusive,
            Environment,
        ),
    ] {
        let review = center
            .scripted(Gate::Open, check, replay)
            .review(&center.goal(CONTROL));
        let refusal = review.refusal().unwrap();
        assert_eq!(
            (refusal.basis, refusal.class),
            (basis, class),
            "{refusal:?}"
        );
        assert_eq!(review.needs_confirmation(), class == ProofRejected);
        assert_eq!(review.certificate_is_invalid(), class == ProofRejected);
        assert!(!review.kernels_disagree());
        assert_eq!(review.is_inconclusive(), basis == Basis::Inconclusive);
    }
    assert!(center.alerts.lock().unwrap().is_empty());
}

/// D4: the signer would sign `not_run`, but it must not end a job.
#[test]
fn no_receipt_says_not_run() {
    let center = Center::new();
    for basis in [
        Basis::Guard,
        Basis::Evidence,
        Basis::Statement,
        Basis::Kernels,
        Basis::Disagreement,
        Basis::Inconclusive,
        Basis::Infrastructure,
    ] {
        for (class, outcome) in [
            (FailureClass::ProofRejected, Outcome::Failed),
            (FailureClass::ResourceLimit, Outcome::InfraFault),
            (FailureClass::Timeout, Outcome::InfraFault),
            (FailureClass::Environment, Outcome::InfraFault),
        ] {
            let refusal = Refusal::new(basis, class, "why");
            let mut review = Review::refused(&center.goal(CONTROL), refusal);
            review.confirmed = true;
            let receipt = center.receipt(&review);
            assert_eq!(
                (receipt.outcome, receipt.failure_class),
                (outcome, Some(class))
            );
        }
    }
}

#[test]
fn non_refuting_official_refusals_are_inconclusive_even_when_sieve_accepts() {
    use KernelFailureKind as Kind;

    for kind in [Kind::MissingDependency, Kind::NotChecked] {
        let center = Center::new();
        let reviewer = center.scripted(Gate::Open, sieve_accepts(), official_refuses(kind));
        let review = reviewer.review(&center.goal(CONTROL));
        let refusal = review.refusal().unwrap();
        assert_eq!(refusal.basis, Basis::Inconclusive, "{kind:?}");
        assert_eq!(refusal.class, FailureClass::Environment);
        assert!(!review.kernels_disagree());
        assert!(center.alerts.lock().unwrap().is_empty());
        assert_eq!(fs::read_dir(center.config().samples).unwrap().count(), 0);
    }
}

#[test]
fn kernels_that_disagree_never_sign_a_pass() {
    use KernelFailureKind as Kind;
    for (check, replay) in [
        (sieve_accepts(), official_refuses(Kind::ProofRejected)),
        (sieve_accepts(), official_refuses(Kind::NotAllowed)),
        (sieve_fails(Kind::ProofRejected), official_accepts()),
        (sieve_fails(Kind::NotAllowed), official_accepts()),
    ] {
        let center = Center::new();
        let reviewer = center.scripted(Gate::Open, check, replay);
        center.assert_disagreement(&reviewer.review(&center.goal(CONTROL)), CONTROL);
    }
}

#[test]
fn confirmations_must_be_about_the_locked_bytes_and_roots() {
    let digest = "1".repeat(64);
    let other = digest.clone();
    let roots = vec!["Other.goal".to_owned()];
    let fewer = roots.clone();
    let cases: Vec<(Checks, Replays)> = vec![
        (
            Box::new(move |_, roots| Ok(KernelAccepted::for_test(&digest, roots))),
            official_accepts(),
        ),
        (
            sieve_accepts(),
            Box::new(move |_, roots| Ok(ReplayAccepted::for_test(&other, roots))),
        ),
        (
            Box::new(move |proof, _| Ok(KernelAccepted::for_test(proof.sha256(), &roots))),
            official_accepts(),
        ),
        (
            sieve_accepts(),
            Box::new(move |proof, _| Ok(ReplayAccepted::for_test(proof.sha256(), &fewer))),
        ),
    ];
    let center = Center::new();
    for (check, replay) in cases {
        let review = center
            .scripted(Gate::Open, check, replay)
            .review(&center.goal(CONTROL));
        assert_eq!(review.refusal().unwrap().class, FailureClass::Environment);
    }
}

#[test]
fn nothing_reaches_a_kernel_before_guard_and_lock_agree() {
    fn never<T: 'static>() -> Answer<T> {
        Box::new(|_, _| panic!("a kernel was asked"))
    }
    let center = Center::new();
    let refuse = |gate: Gate, job: ReviewJob, basis: Basis, class: FailureClass| {
        let review = center.scripted(gate, never(), never()).review(&job);
        let refusal = review.refusal().unwrap();
        assert_eq!(
            (refusal.basis, refusal.class),
            (basis, class),
            "{refusal:?}"
        );
        assert_eq!(
            review.certificate_is_invalid(),
            matches!(basis, Basis::Evidence | Basis::Statement)
        );
    };
    let environment = FailureClass::Environment;

    for (gate, basis) in [
        (
            Gate::Fails(LockError::Refused("x".into())),
            Basis::Statement,
        ),
        (
            Gate::Fails(LockError::Unconfirmed("x".into())),
            Basis::Infrastructure,
        ),
        (Gate::Foreign, Basis::Infrastructure),
        (Gate::Uncovered, Basis::Infrastructure),
    ] {
        refuse(gate, center.goal(CONTROL), basis, environment);
    }

    let mut cheat = payload("Gap.goal", "1 = 1");
    cheat.source = "axiom cheat : False\ntheorem Gap.goal : 1 = 1 := cheat.elim\n".into();
    cheat.request.content_sha256 = hex::encode(Sha256::digest(cheat.source.as_bytes()));
    let job = center.job("edge-1", CONTROL, cheat);
    refuse(Gate::Open, job, Basis::Guard, FailureClass::ProofRejected);

    // D29: without a frozen statement even a gate that vouches for everything is not asked.
    let mut job = center.goal(CONTROL);
    job.payload.source.insert_str(0, "import Lib.A\n");
    job.payload.request.content_sha256 = hex::encode(Sha256::digest(job.payload.source.as_bytes()));
    refuse(Gate::Open, job, Basis::Infrastructure, environment);

    let mut job = center.goal(CONTROL);
    job.payload.request.environment_id = "lean437".into();
    refuse(Gate::Open, job, Basis::Infrastructure, environment);

    let mut job = center.goal(CONTROL);
    job.payload.request.capability = DRAFT_CAPABILITY.into();
    refuse(Gate::Open, job, Basis::Infrastructure, environment);

    let job = center.goal(b"not a proof");
    refuse(Gate::Open, job, Basis::Evidence, environment);

    // Damaged after it arrived, which is not the worker's doing (D33).
    let job = center.goal(CONTROL);
    fs::write(&job.kproof_path, b"not a proof").unwrap();
    refuse(Gate::Open, job, Basis::Infrastructure, environment);

    let mut job = center.goal(CONTROL);
    job.kproof_path.set_extension("gone");
    refuse(Gate::Open, job, Basis::Infrastructure, environment);
}

#[test]
fn a_rejection_needs_two_workers() {
    use KernelFailureKind::ProofRejected;
    let center = Center::new();
    let reviewer = center.scripted(
        Gate::Open,
        sieve_fails(ProofRejected),
        official_refuses(ProofRejected),
    );
    let review =
        |worker: &str| reviewer.review(&center.job(worker, CONTROL, payload("Gap.goal", "1 = 1")));
    let mut first = review("edge-1");
    assert!(matches!(
        first.sign(&center.signer, &lease("edge-1"), CANONICAL),
        Err(SignError::NeedsConfirmation)
    ));
    assert!(!first.confirm(&review("edge-1")));
    let mut other = review("edge-2");
    other.request.work_version += 1;
    assert!(!first.confirm(&other));
    let mut passed = center
        .scripted(Gate::Open, sieve_accepts(), official_accepts())
        .review(&center.job("edge-2", CONTROL, payload("Gap.goal", "1 = 1")));
    assert!(!first.confirm(&passed));
    assert!(!passed.confirm(&first));
    assert!(first.needs_confirmation());

    assert!(first.confirm(&review("edge-2")));
    let receipt = center.receipt(&first);
    assert_eq!(receipt.outcome, Outcome::Failed);
    assert_eq!(receipt.failure_class, Some(FailureClass::ProofRejected));
    assert!(receipt.trusted);

    let mut central = review("center-1");
    assert!(central.needs_confirmation());
    assert!(central.confirm_by_center());
    assert!(!central.needs_confirmation());
    assert!(!central.confirm_by_center());
    assert!(!passed.confirm_by_center());
    let central_receipt = center.receipt(&central);
    assert_eq!(central_receipt.outcome, Outcome::Failed);
    assert_eq!(
        central_receipt.failure_class,
        Some(FailureClass::ProofRejected)
    );
    assert!(central_receipt.trusted);
}

#[test]
fn a_review_is_only_signed_for_its_own_lease() {
    let center = Center::new();
    let review = center
        .scripted(Gate::Open, sieve_accepts(), official_accepts())
        .review(&center.goal(CONTROL));
    let mut wrong_request = lease("edge-1");
    wrong_request.request_id = "pmjob-ffffffffffffffffffffffffffffffff".into();
    for lease in [lease("edge-2"), wrong_request] {
        assert!(matches!(
            review.sign(&center.signer, &lease, CANONICAL),
            Err(SignError::WrongLease)
        ));
    }
}
