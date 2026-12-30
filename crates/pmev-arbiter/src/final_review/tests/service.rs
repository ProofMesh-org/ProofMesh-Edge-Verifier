#[test]
fn the_service_reports_every_job_and_survives_a_panic() {
    let center = Center::new();
    let check: Answer<_> = Box::new(|proof: &StagedProof, roots: &[String]| {
        assert_eq!(proof.sha256().len(), 64);
        if fs::metadata(proof.path()).unwrap().len() == GAP.len() as u64 {
            panic!("a bug");
        }
        Ok(KernelAccepted::for_test(proof.sha256(), roots))
    });
    let reviewer = Arc::new(center.scripted(Gate::Open, check, official_accepts()));
    let (sender, results) = channel();
    let service = ReviewService::start(reviewer, 1, 4, move |job, review| {
        sender.send((job.worker_id, review)).unwrap();
        panic!("a bug in the callback");
    })
    .unwrap();
    for (worker, bytes) in [("edge-1", GAP), ("edge-2", CONTROL)] {
        let job = center.job(worker, bytes, payload("Gap.goal", "1 = 1"));
        service.submit(job).unwrap();
    }
    let next = || results.recv_timeout(Duration::from_secs(60)).unwrap();
    let (worker, review) = next();
    assert_eq!(worker, "edge-1");
    assert_eq!(review.refusal().unwrap().detail, "the review panicked");
    assert!(review.is_inconclusive());
    assert_eq!(review.refusal().unwrap().class, FailureClass::Environment);
    let (worker, review) = next();
    assert_eq!(worker, "edge-2");
    assert!(review.passed());
    assert!(is_staging_empty(&center));
}

#[test]
fn a_full_service_gives_the_job_back() {
    let center = Center::new();
    let (release, wait) = channel::<()>();
    let wait = Mutex::new(wait);
    let check: Answer<_> = Box::new(move |_: &StagedProof, _: &[String]| {
        let _ = wait.lock().unwrap().recv();
        Err(KernelFailure::new(KernelFailureKind::Timeout, "x"))
    });
    let reviewer = Arc::new(center.scripted(Gate::Open, check, official_accepts()));
    let (sender, results) = channel();
    let service = ReviewService::start(reviewer, 1, 1, move |_, review| {
        let _ = sender.send(review);
    })
    .unwrap();
    // One runs and one waits; the thread may still have to fetch the first.
    service.submit(center.goal(CONTROL)).unwrap();
    eventually("the first job is running", || !is_staging_empty(&center));
    service.submit(center.goal(CONTROL)).unwrap();
    let returned = service.submit(center.goal(CONTROL)).unwrap_err();
    assert_eq!(returned.worker_id, "edge-1");
    drop(release);
    for _ in 0..2 {
        let review = results.recv_timeout(Duration::from_secs(60)).unwrap();
        assert_eq!(review.refusal().unwrap().class, FailureClass::Timeout);
    }
}
