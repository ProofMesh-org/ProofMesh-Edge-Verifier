// Include only inside the upstream mathlib test module in a disposable checkout.
// Compile trusted pilot examples only. This test has no sandbox or network listener.
#[test]
#[ignore]
fn single_problem_fixture() {
    use crate::kernel_pool::hash_file;
    let replay = variable("PMEV_REPLAY");
    let installation = Installation {
        sieve: PathBuf::new(),
        sieve_sha256: String::new(),
        replay_sha256: hash_file(&replay, u64::MAX).unwrap(),
        replay,
        toolchain: variable("PMEV_TOOLCHAIN"),
        limits: PoolLimits {
            workers: 1,
            startup_timeout: Duration::from_secs(300),
            memory_limit_bytes: 4 << 30,
            ..limits()
        },
    };
    let center = Center::new();
    let official = Arc::new(ReplayPool::start(
        installation.replay_config(), installation.base(), &center.staging,
    ).unwrap());
    assert!(official.wait_ready(Duration::from_secs(300)));
    let compiler = Arc::new(Lean { dir: tempfile::tempdir().unwrap() });
    let reviewer = FinalReviewer::new_official_only(
        center.config(), compiler.clone(), official, center.staging.clone(), center.alert(),
    );
    let dir = variable("FIXTURE_DIR");
    for i in 0..4 {
        let input = dir.join(format!("job-{i}.json"));
        let start = Instant::now();
        while !input.exists() {
            assert!(start.elapsed() < Duration::from_secs(90));
            std::thread::sleep(Duration::from_millis(100));
        }
        let job: LeanPayload = serde_json::from_slice(&fs::read(input).unwrap()).unwrap();
        job.validate().unwrap();
        let guarded = guard(&GuardInput::from_payload(&job)).unwrap();
        let proof = compiler.compile(&guarded.assembled);
        let mut execution = lease("edge-1");
        execution.request_id = job.request.request_id.clone();
        execution.lease_id = format_lease_id(i as u64 + 1);
        let review = reviewer.review(&center.job("edge-1", &proof, job));
        assert!(review.passed(), "{:?}", review.refusal());
        let signed = review.sign(&center.signer, &execution, CANONICAL).unwrap();
        fs::write(dir.join("signed.tmp"), serde_json::to_vec(&signed).unwrap()).unwrap();
        fs::rename(dir.join("signed.tmp"), dir.join(format!("{i}.json"))).unwrap();
    }
}
