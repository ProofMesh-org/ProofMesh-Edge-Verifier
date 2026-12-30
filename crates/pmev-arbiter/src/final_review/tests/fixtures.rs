const CONTROL: &[u8] =
    include_bytes!("../../official_replay/samples/nested_index_control.kproof.bin");
/// Accepted by the pinned fast kernel, refused by Lean (D25).
const GAP: &[u8] = include_bytes!("../../official_replay/samples/nested_index_full.kproof.bin");
/// The pair of D27. An early replay tool accepted the second after the first.
const UNLISTED_RECURSOR: &[u8] =
    include_bytes!("../../official_replay/samples/unlisted_recursor.kproof.bin");
const FAKE_RECURSOR: &[u8] =
    include_bytes!("../../official_replay/samples/fake_recursor.kproof.bin");

const ENVIRONMENT: &str = "lean436-mathlib";
const CANONICAL: &str = "canonical-worker";

fn payload(name: &str, statement: &str) -> LeanPayload {
    let source = format!("theorem {name} : {statement} := by decide\n");
    LeanPayload {
        request: Request {
            schema_version: 1,
            request_id: "pmjob-0123456789abcdef0123456789abcdef".into(),
            project_id: "goldbach".into(),
            bench_id: "lean4-proof".into(),
            manifest_version: "0.1.0".into(),
            work_id: "n42".into(),
            work_version: 3,
            delivery_id: "vj_0123456789abcdef0123456789abcdef".into(),
            capability: "lean4:l1".into(),
            environment_id: ENVIRONMENT.into(),
            content_sha256: hex::encode(Sha256::digest(source.as_bytes())),
        },
        source,
        signatures: vec![format!("theorem {name} : {statement}")],
        allowed_imports: None,
        required_modules: BTreeSet::new(),
        target_module: None,
        allow_sorry: false,
        submitter_member_id: None,
    }
}

fn lease(worker_id: &str) -> ExecutionLease {
    ExecutionLease {
        lease_id: format_lease_id(7),
        request_id: "pmjob-0123456789abcdef0123456789abcdef".into(),
        worker_id: worker_id.into(),
        epoch: 1,
        attempt: 1,
        acquired_at: 1,
        expires_at: 2,
    }
}

/// Stands for the statement lock, which has its own tests.
enum Gate {
    /// Vouches for the proof as it is.
    Open,
    Foreign,
    Uncovered,
    Fails(LockError),
}

impl StatementGate for Gate {
    fn lock(
        &self,
        _: &LeanPayload,
        frozen: &FrozenStatement,
        proof: &KProof,
        _: &VerifiedLocks,
    ) -> Result<Candidate, LockError> {
        let targets = frozen.targets.iter().map(|target| target.constant.clone());
        let (mut source, mut roots) = (proof.sha256().to_owned(), targets.collect());
        match self {
            Self::Open => {}
            Self::Foreign => source = "0".repeat(64),
            Self::Uncovered => roots = vec!["Other.goal".into()],
            Self::Fails(failure) => return Err(failure.clone()),
        }
        Ok(Candidate::uncached(Arc::new(LockedInput {
            source_sha256: source,
            kernel: proof.clone(),
            roots,
            foreign_inductives: Arc::new(["Gap.T".into()]),
        })))
    }
}

type Answer<T> = Box<dyn Fn(&StagedProof, &[String]) -> T + Send + Sync>;
type Checks = Answer<Result<KernelAccepted, KernelFailure>>;
type Replays = Answer<Result<ReplayAccepted, ReplayFailure>>;

struct Scripted {
    check: Option<Checks>,
    replay: Replays,
}

impl Kernels for Scripted {
    fn has_secondary(&self) -> bool {
        self.check.is_some()
    }

    fn check(
        &self,
        proof: &StagedProof,
        roots: &[String],
        _: &[String],
    ) -> Option<Result<KernelAccepted, KernelFailure>> {
        self.check.as_ref().map(|check| check(proof, roots))
    }

    fn replay(
        &self,
        proof: &StagedProof,
        roots: &[String],
        _: &[String],
    ) -> Result<ReplayAccepted, ReplayFailure> {
        (self.replay)(proof, roots)
    }
}

fn sieve_accepts() -> Checks {
    Box::new(|proof, roots| Ok(KernelAccepted::for_test(proof.sha256(), roots)))
}

fn sieve_fails(kind: KernelFailureKind) -> Checks {
    Box::new(move |_, _| Err(KernelFailure::new(kind, "from sieve")))
}

fn official_accepts() -> Replays {
    Box::new(|proof, roots| Ok(ReplayAccepted::for_test(proof.sha256(), roots)))
}

fn official_refuses(kind: KernelFailureKind) -> Replays {
    Box::new(move |_, _| {
        Err(ReplayFailure::Refused(KernelFailure::new(
            kind,
            "from lean",
        )))
    })
}

fn official_fails(kind: KernelFailureKind) -> Replays {
    Box::new(move |_, _| {
        Err(ReplayFailure::NotChecked(KernelFailure::new(
            kind,
            "from lean",
        )))
    })
}

/// The parts around a reviewer, all in one temporary directory.
struct Center {
    dir: tempfile::TempDir,
    staging: Arc<Staging>,
    signer: ReceiptSigner,
    alerts: Arc<Mutex<Vec<Disagreement>>>,
}

impl Center {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        for name in ["staging", "samples", "receipts", "inbox"] {
            fs::create_dir(dir.path().join(name)).unwrap();
        }
        let key = ReceiptKey::new("0123456789abcdef0123456789abcdef", None).unwrap();
        Self {
            staging: Staging::open(&dir.path().join("staging")).unwrap(),
            signer: ReceiptSigner::new(&dir.path().join("receipts"), key, Vec::new()).unwrap(),
            alerts: Arc::default(),
            dir,
        }
    }

    fn config(&self) -> ReviewerConfig {
        ReviewerConfig {
            environment_id: ENVIRONMENT.into(),
            samples: self.dir.path().join("samples"),
        }
    }

    fn alert(&self) -> impl Fn(&Disagreement) + Send + Sync + 'static {
        let alerts = self.alerts.clone();
        move |report| alerts.lock().unwrap().push(report.clone())
    }

    fn scripted(
        &self,
        gate: impl StatementGate + 'static,
        check: Checks,
        replay: Replays,
    ) -> FinalReviewer {
        FinalReviewer::with_kernels(
            self.config(),
            Box::new(gate),
            Box::new(Scripted {
                check: Some(check),
                replay,
            }),
            self.staging.clone(),
            Box::new(self.alert()),
        )
    }

    fn scripted_official_only(
        &self,
        gate: impl StatementGate + 'static,
        replay: Replays,
    ) -> FinalReviewer {
        FinalReviewer::with_kernels(
            self.config(),
            Box::new(gate),
            Box::new(Scripted {
                check: None,
                replay,
            }),
            self.staging.clone(),
            Box::new(self.alert()),
        )
    }

    fn job(&self, worker_id: &str, bytes: &[u8], payload: LeanPayload) -> ReviewJob {
        let sha256 = hex::encode(Sha256::digest(bytes));
        let kproof_path = self.dir.path().join("inbox").join(&sha256);
        fs::write(&kproof_path, bytes).unwrap();
        ReviewJob {
            payload,
            worker_id: worker_id.into(),
            kproof_path,
            kproof_sha256: sha256,
        }
    }

    fn goal(&self, bytes: &[u8]) -> ReviewJob {
        self.job("edge-1", bytes, payload("Gap.goal", "1 = 1"))
    }

    fn receipt(&self, review: &Review) -> Receipt {
        let signed = review
            .sign(&self.signer, &lease(review.worker_id()), CANONICAL)
            .unwrap();
        assert!(self.signer.verify(&signed));
        let receipt: Receipt = serde_json::from_str(&signed.payload).unwrap();
        receipt.validate().unwrap();
        receipt
    }

    /// The disagreement ends in a signed `infra_fault`, a saved sample and one alert.
    #[track_caller]
    fn assert_disagreement(&self, review: &Review, bytes: &[u8]) {
        assert!(!review.passed(), "{review:?}");
        let refusal = review.refusal().unwrap();
        assert_eq!(refusal.basis, Basis::Disagreement, "{refusal:?}");
        assert!(review.kernels_disagree() && !review.certificate_is_invalid());
        let receipt = self.receipt(review);
        assert_eq!(receipt.outcome, Outcome::InfraFault);
        assert_eq!(receipt.failure_class, Some(FailureClass::Environment));
        assert!(!receipt.trusted);
        let alerts = self.alerts.lock().unwrap();
        let [alert] = alerts.as_slice() else {
            panic!("{alerts:?}");
        };
        assert_eq!(alert.worker_id, review.worker_id());
        assert_eq!(fs::read(alert.sample.as_ref().unwrap()).unwrap(), bytes);
        assert!(alert
            .sample
            .as_ref()
            .unwrap()
            .with_extension("json")
            .exists());
    }
}

fn is_staging_empty(center: &Center) -> bool {
    fs::read_dir(center.staging.dir()).unwrap().count() == 0
}
