/// Programs, base and limits for a reviewer that talks to processes.
struct Installation {
    sieve: PathBuf,
    sieve_sha256: String,
    replay: PathBuf,
    replay_sha256: String,
    toolchain: PathBuf,
    limits: PoolLimits,
}

impl Installation {
    fn base(&self) -> Arc<BaseInventory> {
        let library = self.toolchain.join("lib").join("lean");
        let root = BaseRoot {
            packs: sign_tree(&library),
            dir: library,
        };
        Arc::new(BaseInventory::new(TOOLCHAIN, vec![root]).unwrap())
    }

    fn sieve_config(&self) -> KernelConfig {
        KernelConfig {
            program: self.sieve.clone(),
            program_sha256: self.sieve_sha256.clone(),
            preload: vec!["Init".into()],
            threads: 4,
            limits: self.limits.clone(),
        }
    }

    fn replay_config(&self) -> ReplayConfig {
        ReplayConfig {
            program: self.replay.clone(),
            program_sha256: self.replay_sha256.clone(),
            toolchain: self.toolchain.clone(),
            preload: vec!["Init".into()],
            proofs_per_process: NonZeroU32::new(100).unwrap(),
            limits: self.limits.clone(),
        }
    }

    fn pools(&self, center: &Center) -> (Arc<KernelPool>, Arc<ReplayPool>) {
        let (base, staging) = (self.base(), &center.staging);
        let sieve = KernelPool::start(self.sieve_config(), base.clone(), staging.clone()).unwrap();
        let official = ReplayPool::start(self.replay_config(), base, staging).unwrap();
        (Arc::new(sieve), Arc::new(official))
    }
}

fn reviewer(center: &Center, sieve: &Arc<KernelPool>, official: &Arc<ReplayPool>) -> FinalReviewer {
    // The counterexamples have no frozen statements to compare them with.
    FinalReviewer::with_kernels(
        center.config(),
        Box::new(Gate::Open),
        Box::new(Pools {
            secondary: Some(sieve.clone()),
            official: official.clone(),
        }),
        center.staging.clone(),
        Box::new(center.alert()),
    )
}

fn official_only_reviewer(center: &Center, official: &Arc<ReplayPool>) -> FinalReviewer {
    FinalReviewer::with_kernels(
        center.config(),
        Box::new(Gate::Open),
        Box::new(Pools {
            secondary: None,
            official: official.clone(),
        }),
        center.staging.clone(),
        Box::new(center.alert()),
    )
}

#[test]
fn official_only_mode_signs_passes_and_preserves_confirmation_and_lock_guards() {
    use FailureClass::{Environment, ProofRejected, ResourceLimit, Timeout};
    use KernelFailureKind as Kind;

    let center = Center::new();

    // 1. Valid proof passes guard + lock + official replay -> signed Passed receipt.
    let reviewer = center.scripted_official_only(Gate::Open, official_accepts());
    let review = reviewer.review(&center.goal(CONTROL));
    assert!(review.passed(), "{:?}", review.refusal());
    assert_eq!(review.foreign_inductives(), ["Gap.T"]);
    let receipt = center.receipt(&review);
    assert_eq!(receipt.outcome, Outcome::Passed);
    assert!(receipt.trusted);
    assert!(is_staging_empty(&center));

    // 2. Official replay refusals preserve D22/D33/D40/D41 semantics:
    //    ProofRejected / NotAllowed -> Basis::Kernels + needs_confirmation + certificate_is_invalid;
    //    MissingDependency / NotChecked / Timeout / Memory -> Basis::Inconclusive;
    //    Unavailable -> Basis::Infrastructure.
    for (replay, basis, class) in [
        (
            official_refuses(Kind::ProofRejected),
            Basis::Kernels,
            ProofRejected,
        ),
        (
            official_refuses(Kind::NotAllowed),
            Basis::Kernels,
            ProofRejected,
        ),
        (
            official_refuses(Kind::MissingDependency),
            Basis::Inconclusive,
            Environment,
        ),
        (
            official_refuses(Kind::NotChecked),
            Basis::Inconclusive,
            Environment,
        ),
        (official_fails(Kind::Timeout), Basis::Inconclusive, Timeout),
        (
            official_fails(Kind::Memory),
            Basis::Inconclusive,
            ResourceLimit,
        ),
        (
            official_fails(Kind::Unavailable),
            Basis::Infrastructure,
            Environment,
        ),
    ] {
        let review = center
            .scripted_official_only(Gate::Open, replay)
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
        if class == ProofRejected {
            assert!(matches!(
                review.sign(&center.signer, &lease("edge-1"), CANONICAL),
                Err(SignError::NeedsConfirmation)
            ));
        }
    }

    // 3. Mismatched official digest or roots is refused as Infrastructure.
    let bad_digest = "2".repeat(64);
    let review = center
        .scripted_official_only(
            Gate::Open,
            Box::new(move |_, roots| Ok(ReplayAccepted::for_test(&bad_digest, roots))),
        )
        .review(&center.goal(CONTROL));
    assert_eq!(review.refusal().unwrap().basis, Basis::Infrastructure);

    // 4. Statement lock refusal still blocks before official replay is ever called.
    let review = center
        .scripted_official_only(
            Gate::Fails(LockError::Refused("wrong theorem".into())),
            Box::new(|_, _| panic!("official replay must not run when lock fails")),
        )
        .review(&center.goal(CONTROL));
    assert_eq!(review.refusal().unwrap().basis, Basis::Statement);
    assert!(review.certificate_is_invalid());
    assert!(center.alerts.lock().unwrap().is_empty());

    // 5. Real ReplayPool + FakeKernel in official-only mode accepts CONTROL and refuses GAP!
    let toolchain = tempfile::tempdir().unwrap();
    let library = toolchain.path().join("lib").join("lean");
    fs::create_dir_all(&library).unwrap();
    fs::write(library.join("Init.olean"), "Init").unwrap();
    let replay = FakeKernel::new();
    let installation = Installation {
        sieve: PathBuf::new(),
        sieve_sha256: String::new(),
        replay: replay.program.clone(),
        replay_sha256: replay.sha256.clone(),
        toolchain: toolchain.path().into(),
        limits: limits(),
    };
    let official = Arc::new(
        ReplayPool::start(
            installation.replay_config(),
            installation.base(),
            &center.staging,
        )
        .unwrap(),
    );
    let pool_reviewer = official_only_reviewer(&center, &official);
    let ok_review = pool_reviewer.review(&center.goal(CONTROL));
    assert_eq!(center.receipt(&ok_review).outcome, Outcome::Passed);
    let gap_review = pool_reviewer.review(&center.goal(GAP));
    assert!(!gap_review.passed());
    assert_eq!(gap_review.refusal().unwrap().basis, Basis::Kernels);
    assert!(gap_review.needs_confirmation());
}

/// The fake kernels answer the counterexample of D25 like the real ones.
#[test]
fn the_known_gap_of_the_fast_kernel_is_not_signed() {
    let toolchain = tempfile::tempdir().unwrap();
    let library = toolchain.path().join("lib").join("lean");
    fs::create_dir_all(&library).unwrap();
    fs::write(library.join("Init.olean"), "Init").unwrap();
    let (sieve, replay) = (FakeKernel::new(), FakeKernel::new());
    let installation = Installation {
        sieve: sieve.program.clone(),
        sieve_sha256: sieve.sha256.clone(),
        replay: replay.program.clone(),
        replay_sha256: replay.sha256.clone(),
        toolchain: toolchain.path().into(),
        limits: limits(),
    };
    let center = Center::new();
    let (sieve, official) = installation.pools(&center);
    let reviewer = reviewer(&center, &sieve, &official);
    let review = reviewer.review(&center.goal(CONTROL));
    assert_eq!(center.receipt(&review).outcome, Outcome::Passed);
    center.assert_disagreement(&reviewer.review(&center.goal(GAP)), GAP);
}

#[test]
fn parallel_dual_kernel_overlaps_and_never_swallows_disagreements_either_direction() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Barrier;

    // 1. Proofs <= PARALLEL_DUAL_KERNEL_MAX_BYTES MUST execute `sieve` and `official`
    //    concurrently (verified deterministically with a 2-thread `Barrier`: serial execution
    //    would deadlock!).
    let barrier = Arc::new(Barrier::new(2));
    let b_sieve = Arc::clone(&barrier);
    let b_official = Arc::clone(&barrier);
    let center = Center::new();
    let reviewer = center.scripted(
        Gate::Open,
        Box::new(move |proof, roots| {
            b_sieve.wait();
            Ok(KernelAccepted::for_test(proof.sha256(), roots))
        }),
        Box::new(move |proof, roots| {
            b_official.wait();
            Ok(ReplayAccepted::for_test(proof.sha256(), roots))
        }),
    );
    let review = reviewer.review(&center.goal(CONTROL));
    assert!(review.passed(), "{:?}", review.refusal());

    // 2. Both disagreement directions MUST wait for both kernels, record Basis::Disagreement,
    //    fire the alert callback, and save the sample (zero short-circuiting!).
    for (sieve, replay) in [
        (
            sieve_accepts(),
            official_refuses(KernelFailureKind::ProofRejected),
        ),
        (
            sieve_fails(KernelFailureKind::ProofRejected),
            official_accepts(),
        ),
    ] {
        let c = Center::new();
        let rev = c.scripted(Gate::Open, sieve, replay);
        let res = rev.review(&c.goal(GAP));
        c.assert_disagreement(&res, GAP);
    }

    // 3. Oversized proof (> PARALLEL_DUAL_KERNEL_MAX_BYTES) MUST screen serially through `sieve`
    //    first so a non-refuting DoS timeout does NOT consume an official replay slot.
    let official_calls = Arc::new(AtomicUsize::new(0));
    let official_calls_clone = Arc::clone(&official_calls);
    let c_big = Center::new();
    let rev_big = c_big.scripted(
        Gate::Open,
        sieve_fails(KernelFailureKind::Timeout),
        Box::new(move |proof, roots| {
            official_calls_clone.fetch_add(1, Ordering::SeqCst);
            Ok(ReplayAccepted::for_test(proof.sha256(), roots))
        }),
    );
    let mut oversized = CONTROL.to_vec();
    oversized.resize(PARALLEL_DUAL_KERNEL_MAX_BYTES + 1, 0);
    let big_res = rev_big.review(&c_big.goal(&oversized));
    assert_eq!(big_res.refusal().unwrap().basis, Basis::Inconclusive);
    assert_eq!(
        official_calls.load(Ordering::SeqCst),
        0,
        "oversized proof that timed out in sieve must not invoke official replay"
    );
}
