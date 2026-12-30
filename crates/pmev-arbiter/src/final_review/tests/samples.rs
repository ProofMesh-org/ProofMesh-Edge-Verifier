#[test]
fn samples_do_not_fill_the_disk() {
    let center = Center::new();
    for index in 0..MAX_SAVED_SAMPLES {
        fs::write(center.config().samples.join(format!("{index}.kproof")), "").unwrap();
    }
    let reviewer = center.scripted(
        Gate::Open,
        sieve_accepts(),
        official_refuses(KernelFailureKind::ProofRejected),
    );
    assert!(!reviewer.review(&center.goal(CONTROL)).passed());
    let alerts = center.alerts.lock().unwrap();
    assert_eq!(alerts[0].sample, Err("the sample directory is full".into()));
}

#[cfg(unix)]
#[test]
fn disagreement_samples_never_follow_existing_links() {
    for extension in ["partial", "json", "kproof"] {
        let center = Center::new();
        let reviewer = center.scripted(
            Gate::Open,
            sieve_accepts(),
            official_refuses(KernelFailureKind::ProofRejected),
        );
        let job = center.goal(CONTROL);
        let path = center
            .config()
            .samples
            .join(&job.kproof_sha256)
            .with_extension(extension);
        let target = center.dir.path().join("untouched");
        fs::write(&target, b"original").unwrap();
        std::os::unix::fs::symlink(&target, &path).unwrap();
        assert!(reviewer.review(&job).kernels_disagree());
        assert!(center.alerts.lock().unwrap()[0].sample.is_err());
        assert_eq!(fs::read(&target).unwrap(), b"original");
        assert_eq!(fs::read_dir(center.config().samples).unwrap().count(), 1);
    }
}
