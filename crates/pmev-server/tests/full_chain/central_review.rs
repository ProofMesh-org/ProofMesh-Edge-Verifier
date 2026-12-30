/// Whatever a node claims, only the central review may turn it into a pass.
#[tokio::test(flavor = "multi_thread")]
async fn a_claimed_pass_for_a_false_statement_is_never_believed() {
    let dir = tempfile::tempdir().unwrap();
    let origin = identity_host().await;
    let server = Process::server(&edge_vars(dir.path(), &origin, &unused_pack()));
    let host = Host::new(server.address("L1"), SUBMIT);
    let wrong = wrong_job();
    assert_eq!(host.enqueue(&wrong).await.0, 200);
    Node::new(&server, WORKER_TOKEN).claim_success().await;
    // Longer than one round of the task that settles jobs without a kernel.
    assert_waits_for_review(&host, &wrong, Duration::from_secs(8)).await;
}

/// A node cannot end a job by reporting a fault. The next members carry it to a verdict.
#[tokio::test(flavor = "multi_thread")]
async fn other_members_finish_what_the_first_one_could_not() {
    let dir = tempfile::tempdir().unwrap();
    let origin = identity_host().await;
    let server = Process::server(&edge_vars(dir.path(), &origin, &unused_pack()));
    let host = Host::new(server.address("L1"), SUBMIT);
    let wrong = wrong_job();
    assert_eq!(host.enqueue(&wrong).await.0, 200);

    let first = Node::new(&server, WORKER_TOKEN);
    first.claim_fault().await;
    let status = judged(&host, &wrong).await;
    assert!(
        matches!(&status, TrustedJobStatus::Pending { state } if state == "queued"),
        "{status:?}"
    );
    // The job waits, but not for the member that just failed on it.
    assert_eq!(first.claim(2).await.0, 204);

    Node::new(&server, OTHER_TOKEN).claim_failure().await;
    let status = judged(&host, &wrong).await;
    assert!(
        matches!(status, TrustedJobStatus::Pending { .. }),
        "{status:?}"
    );
    Node::new(&server, THIRD_TOKEN).claim_failure().await;
    let end = Instant::now() + Duration::from_secs(10);
    let status = loop {
        let status = judged(&host, &wrong).await;
        if !matches!(status, TrustedJobStatus::Pending { .. }) {
            break status;
        }
        assert!(Instant::now() < end, "{}", server.log());
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert!(
        matches!(&status, TrustedJobStatus::Completed { outcome, .. } if outcome == "failed"),
        "{status:?}"
    );
}

// ------------------------------------------------------- crashes of the center

/// What an hour of downtime does to the leases of the stopped server. No lease of a
/// node lasts that long, and one that never ends stays that way.
fn outlast_all_leases(state: &Path) {
    let database = rusqlite::Connection::open(state.join("store").join(DATABASE)).unwrap();
    let changed = database
        .execute(
            "UPDATE job_leases SET expires_at_ms = expires_at_ms - 3600000
             WHERE released_at_ms IS NULL",
            [],
        )
        .unwrap();
    assert_eq!(changed, 1);
}

fn contains_file(dir: &Path, content: &[u8]) -> bool {
    std::fs::read_dir(dir).unwrap().any(|entry| {
        let path = entry.unwrap().path();
        if path.is_dir() {
            contains_file(&path, content)
        } else {
            std::fs::read(path).unwrap() == content
        }
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn a_delivered_certificate_survives_a_long_downtime() {
    let dir = tempfile::tempdir().unwrap();
    let origin = identity_host().await;
    let vars = edge_vars(dir.path(), &origin, &unused_pack());
    let wrong = wrong_job();

    let server = Process::server(&vars);
    let host = Host::new(server.address("L1"), SUBMIT);
    assert_eq!(host.enqueue(&wrong).await.0, 200);
    let certificate = Node::new(&server, WORKER_TOKEN).claim_success().await;
    let before = host.status("wrong").await;
    drop(server);
    outlast_all_leases(dir.path());

    let server = Process::server(&vars);
    let host = Host::new(server.address("L1"), SUBMIT);
    // The result is there, so nobody is asked to do the work again.
    let other = Node::new(&server, OTHER_TOKEN);
    let given = other.claim(3).await.0;
    assert_eq!(given, 204, "{}", server.log());
    assert_waits_for_review(&host, &wrong, Duration::from_secs(5)).await;
    // Same state and, above all, the same number of attempts.
    assert_eq!(host.status("wrong").await, before);
    let attachments = dir.path().join("edge").join("attachments");
    assert!(contains_file(&attachments, &certificate));
}

/// Kills the server once before the receipt reaches the disk and once between that and
/// the commit in the database.
#[tokio::test(flavor = "multi_thread")]
async fn a_verdict_is_signed_once_whenever_the_center_crashes() {
    let dir = tempfile::tempdir().unwrap();
    let origin = identity_host().await;
    let vars = edge_vars(dir.path(), &origin, &unused_pack());
    let wrong = wrong_job();
    let store = dir.path().join("store");
    let unsigned = dir.path().join("unsigned");
    let receipts = dir.path().join("lanes").join("L1").join("signed_receipts");
    let receipt = receipts.join(pmev_contract::pm_v1::plan_file_name("wrong"));

    // A directory in place of the receipt stops the server right before it is stored.
    std::fs::create_dir_all(&receipt).unwrap();
    let server = Process::server(&vars);
    let host = Host::new(server.address("L1"), SUBMIT);
    assert_eq!(host.enqueue(&wrong).await.0, 200);
    Node::new(&server, WORKER_TOKEN).claim_failure().await;
    Node::new(&server, OTHER_TOKEN).claim_failure().await;
    let end = Instant::now() + Duration::from_secs(10);
    while !server.log().contains("cannot settle a job") {
        assert!(Instant::now() < end, "{}", server.log());
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let status = judged(&host, &wrong).await;
    assert!(
        matches!(status, TrustedJobStatus::Pending { .. }),
        "{status:?}"
    );
    drop(server);
    std::fs::remove_dir(&receipt).unwrap();
    outlast_all_leases(dir.path());
    copy_tree(&store, &unsigned);

    let mut signed = Vec::new();
    for round in ["not stored", "stored but not committed"] {
        let server = Process::server(&vars);
        let host = Host::new(server.address("L1"), SUBMIT);
        // Recovery is over before the edge listener opens.
        server.address("edge");
        let status = judged(&host, &wrong).await;
        assert!(
            matches!(&status, TrustedJobStatus::Completed { outcome, .. } if outcome == "failed"),
            "{round}: {status:?}\n{}",
            server.log()
        );
        signed.push(host.status("wrong").await);
        drop(server);
        assert!(receipt.is_file());
        // Back to the database from before the commit; the receipt stays.
        std::fs::remove_dir_all(&store).unwrap();
        copy_tree(&unsigned, &store);
    }
    assert_eq!(signed[0], signed[1]);
}
