struct Rebuild;
impl StatementCompiler for Rebuild {
    fn compile(&self, env: &str, module: &str, frozen: &FrozenStatement) -> Result<KProof, String> {
        Compiler(Ok(STATEMENTS)).compile(env, module, frozen)
    }

    fn compile_submission(&self, env: &str, source: &GuardedSource) -> Result<KProof, String> {
        assert_eq!(env, ENVIRONMENT);
        assert!(source.assembled.contains("submitted"));
        if source.assembled.contains("unknown_proof") {
            return Err("private diagnostics".to_owned());
        }
        let bytes = if source.assembled.contains("another_export") {
            WEAKER
        } else {
            SUBMISSION
        };
        KProof::from_bytes(bytes.to_vec()).map_err(|e| e.to_string())
    }
}

#[test]
fn statement_only_compiler_cannot_sign_a_restricted_job() {
    let center = Center::new();
    let reviewer = center.scripted(
        CompiledStatements(Arc::new(Compiler(Ok(STATEMENTS)))),
        sieve_accepts(),
        official_accepts(),
    );
    let job = center.job("edge-1", SUBMISSION, node_payload());
    assert!(reviewer.review(&job).passed());
    let result = reviewer.review_submission(&job, true);
    assert_eq!(result.refusal().unwrap().basis, Basis::Infrastructure);
}

#[test]
fn restricted_review_requires_a_fresh_export_of_the_original_proof() {
    let center = Center::new();
    let reviewer = Arc::new(center.scripted(
        CompiledStatements(Arc::new(Rebuild)),
        sieve_accepts(),
        official_accepts(),
    ));
    let (send, receive) = channel();
    let service = ReviewService::start(reviewer, 1, 2, move |_, review| {
        send.send(review).unwrap();
    })
    .unwrap();
    let next = || receive.recv_timeout(Duration::from_secs(20)).unwrap();
    for body in ["decide", "exact unknown_proof", "decide -- another_export"] {
        let mut payload = node_payload();
        payload.source = payload.source.replace("decide", body);
        payload.request.content_sha256 = hex::encode(Sha256::digest(payload.source.as_bytes()));
        let job = center.job("edge-1", SUBMISSION, payload);
        // A single valid certificate matches the statement of all three jobs.
        service.submit(job.clone()).unwrap();
        assert!(next().passed());
        service.submit_with_source_check(job).unwrap();
        let result = next();
        if body == "decide" {
            assert!(result.passed());
        } else {
            let refusal = result.refusal().unwrap();
            assert_eq!(refusal.basis, Basis::Infrastructure);
            assert_eq!(refusal.class, FailureClass::Environment);
            assert!(!refusal.detail.contains("private diagnostics"));
        }
    }
}
