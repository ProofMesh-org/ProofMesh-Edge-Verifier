use super::*;

#[test]
fn a_worthless_file_bars_its_member_and_never_fails_the_job() {
    let mut center = Center::new();
    center.attach();
    center.enqueue("job");
    // The file of the center proves nothing, and the other is no certificate at all.
    for (name, file) in [("a", STATEMENTS), ("b", b"junk".as_slice())] {
        assert!(center.deliver(name, "job", file));
        center.until("it is refused", |c| c.state("job") == QUEUED);
        let member = format!("member-{name}");
        assert_eq!(center.store.invalid_certificates(&member, 0), Ok(1));
        assert!(!center.deliver(name, "job", PROOF));
    }
    assert_eq!((center.sieve.checks(), center.official.checks()), (0, 0));
    assert!(center.deliver("c", "job", PROOF));
    center.until("an honest member passes", |c| c.state("job") == COMPLETED);
    assert_eq!(center.receipt("job").outcome, Outcome::Passed);
}

#[test]
fn kernels_that_disagree_sign_nothing_and_bar_nobody_for_good() {
    let mut center = Center::new();
    center.official.refuse();
    center.attach();
    center.enqueue("job");
    assert!(center.deliver("a", "job", PROOF));
    center.until("the job is queued again", |c| c.state("job") == QUEUED);
    assert!(center.count("pmev_kernel_disagreements_total 1"));
    assert!(center.count("pmev_central_reviews_total{result=\"disagreement\"} 1"));
    assert_eq!(center.store.invalid_certificates("member-a", 0), Ok(0));
    let faults = center.store.member_faults("member-a", 0).unwrap();
    assert_eq!(faults.faults, 1);
    let samples = center.dir.path().join("central-1").join("samples");
    assert_eq!(fs::read_dir(samples).unwrap().count(), 2);
}

#[test]
fn trouble_of_the_center_costs_neither_the_job_nor_its_member() {
    let mut center = Center::new();
    center.compiler.broken.store(true, Ordering::Relaxed);
    center.attach();
    center.enqueue("job");
    assert!(center.deliver("a", "job", PROOF));
    // More often than a certificate may be tried.
    let unfinished = "pmev_central_reviews_total{result=\"unfinished\"} 8";
    center.until("it was tried again and again", |c| c.count(unfinished));
    assert_eq!(center.state("job"), WAITING);
    center.compiler.broken.store(false, Ordering::Relaxed);
    center.until("the center works again", |c| c.state("job") == COMPLETED);
    assert_eq!(center.receipt("job").outcome, Outcome::Passed);
    assert_eq!(center.store.member_faults("member-a", 0).unwrap().faults, 0);
}

#[test]
fn a_certificate_with_an_unknown_constant_does_not_end_the_job() {
    let mut center = Center::new();
    center.sieve.miss(true);
    center.official.miss(true);
    center.attach();
    center.enqueue("job");
    assert!(center.deliver("a", "job", PROOF));
    center.until("another member is wanted", |c| c.state("job") == QUEUED);
    assert_eq!(center.sieve.checks(), 2);
    assert_eq!(center.store.invalid_certificates("member-a", 0), Ok(0));
    assert_eq!(center.store.member_faults("member-a", 0).unwrap().faults, 1);

    center.sieve.miss(false);
    center.official.miss(false);
    assert!(center.deliver("b", "job", PROOF));
    center.until("an honest member passes", |c| c.state("job") == COMPLETED);
    let receipt = center.receipt("job");
    assert_eq!((receipt.outcome, receipt.trusted), (Outcome::Passed, true));
    assert_eq!(receipt.worker_id, "worker-b");
}

#[test]
fn two_members_without_a_verdict_end_the_job_as_a_fault() {
    let mut center = Center::new();
    center.sieve.miss(true);
    center.official.miss(true);
    center.attach();
    center.enqueue("job");
    assert!(center.deliver("a", "job", PROOF));
    center.until("another member is wanted", |c| c.state("job") == QUEUED);
    assert!(center.deliver("b", "job", PROOF));
    center.until("the second had its two reviews", |c| {
        c.count("pmev_central_reviews_total{result=\"unfinished\"} 4")
    });
    center.settle();
    let receipt = center.receipt("job");
    assert_eq!(
        (receipt.outcome, receipt.trusted),
        (Outcome::InfraFault, false)
    );
    assert_eq!(receipt.failure_class, Some(FailureClass::Environment));
}

#[test]
fn a_certificate_that_stops_the_center_goes_to_another_member() {
    let mut center = Center::new();
    center.enqueue("job");
    assert!(center.deliver("a", "job", PROOF));
    // The center ended during each of these reviews.
    let lease = center.store.pending_verifications(None, 10).unwrap()[0]
        .lease
        .clone();
    for number in 1.. {
        let begun = center
            .store
            .begin_verification(&lease.lease_ref(), &lease.worker_id, now_ms());
        match begun.unwrap() {
            CentralAttempt::Begun { number: counted } => assert_eq!(counted, number),
            CentralAttempt::GaveUp => break,
        }
    }
    center.restart();
    center.attach();
    center.until("another member is wanted", |c| c.state("job") == QUEUED);
    assert!(center.count("pmev_central_reviews_total{result=\"gave_up\"} 1"));
    assert!(center.deliver("b", "job", PROOF));
    center.until("an honest member passes", |c| c.state("job") == COMPLETED);
    assert_eq!(center.receipt("job").worker_id, "worker-b");
}

#[test]
fn no_module_of_a_dag_is_reviewed_or_signed() {
    let mut center = Center::new();
    center.attach();
    center.enqueue_as("lean4:dag-module", "module");
    center.enqueue("leaf");
    assert!(center.deliver("a", "module", PROOF));
    assert!(center.deliver("a", "leaf", PROOF));
    center.until("the leaf passes", |c| c.state("leaf") == COMPLETED);
    for _ in 0..5 {
        std::thread::sleep(PAUSES[0]);
        center.review.pass().unwrap();
    }
    assert_eq!(center.state("module"), WAITING);
    assert_eq!(center.sieve.checks(), 1);
}

#[test]
fn a_result_that_cannot_be_stored_is_kept_and_not_reviewed_again() {
    let mut center = Center::new();
    center.attach();
    let receipts = center
        .dir
        .path()
        .join("lanes")
        .join("L1")
        .join("signed_receipts");
    fs::create_dir_all(receipts.parent().unwrap()).unwrap();
    fs::write(&receipts, "in the way").unwrap();
    center.enqueue("job");
    assert!(center.deliver("a", "job", PROOF));
    center.until("the review ended", |c| {
        !lock(&c.review.state).results.is_empty()
    });
    assert_eq!(center.state("job"), WAITING);
    fs::remove_file(&receipts).unwrap();
    center.until("it is recorded", |c| c.state("job") == COMPLETED);
    assert_eq!(center.receipt("job").outcome, Outcome::Passed);
    assert_eq!(center.sieve.checks(), 1);
}

#[test]
fn a_damaged_payload_ends_as_a_fault_of_the_center() {
    let mut center = Center::new();
    center.attach();
    center.enqueue("job");
    assert!(center.deliver("a", "job", PROOF));
    fn damage(dir: &Path) {
        for entry in fs::read_dir(dir).unwrap().map(Result::unwrap) {
            if entry.file_type().unwrap().is_dir() {
                damage(&entry.path());
            } else if entry.metadata().unwrap().len() > 0 {
                let mut bytes = fs::read(entry.path()).unwrap();
                bytes.truncate(bytes.len() / 2);
                fs::write(entry.path(), bytes).unwrap();
            }
        }
    }
    damage(
        &center
            .dir
            .path()
            .join("store")
            .join("blobs")
            .join("payloads"),
    );
    let gave_up = "pmev_central_reviews_total{result=\"gave_up\"} 1";
    center.until("the center gives up", |c| c.count(gave_up));
    center.settle();
    assert_eq!(center.receipt("job").outcome, Outcome::InfraFault);
    assert_eq!(center.sieve.checks(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn running_reviews_are_recorded_before_the_end() {
    let mut center = Center::new();
    center.attach();
    let (stop, stopping) = watch::channel(false);
    let task = tokio::spawn(center.review.clone().run(stopping));
    center.enqueue("job");
    assert!(center.deliver("a", "job", PROOF));
    center.review.notify();
    while center.state("job") != COMPLETED {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    stop.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(60), task)
        .await
        .unwrap()
        .unwrap();
    // Too late for new kernels.
    assert!(lock(&center.review.attached).is_none());
}
