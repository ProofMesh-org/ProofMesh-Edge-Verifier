fn payload_files(rig: &Rig) -> Vec<PathBuf> {
    let dir = rig.dir.path().join("store").join("blobs").join("payloads");
    let files = std::fs::read_dir(dir).unwrap();
    files.map(|entry| entry.unwrap().path()).collect()
}

/// Make opening the file fail although it is there. Returns how to undo it.
#[cfg(windows)]
fn obstruct(path: &std::path::Path) -> impl FnOnce() {
    use std::os::windows::fs::OpenOptionsExt;
    let mut options = std::fs::OpenOptions::new();
    let lock = options.read(true).share_mode(0).open(path).unwrap();
    move || drop(lock)
}

#[cfg(unix)]
fn obstruct(path: &std::path::Path) -> impl FnOnce() {
    let (path, aside) = (path.to_owned(), path.with_extension("aside"));
    std::fs::rename(&path, &aside).unwrap();
    // The store does not follow links.
    std::os::unix::fs::symlink(&aside, &path).unwrap();
    move || std::fs::rename(&aside, &path).unwrap()
}

#[tokio::test]
async fn a_disk_error_costs_a_job_nothing() {
    let rig = rig().await;
    let node = rig.node(1).await;
    rig.enqueue("r1");
    let files = payload_files(&rig);
    let [file] = &files[..] else {
        panic!("{files:?}")
    };
    let undo = obstruct(file);
    let answer = node.claim_for(1, "lean4:l1").await;
    assert_eq!(answer.0, 503, "{:?}", code(&answer));
    rig.until("r1", InternalJobState::Queued).await;
    assert!(rig
        .store
        .job_status("L1", "r1")
        .unwrap()
        .unwrap()
        .view
        .signed
        .is_none());
    undo();
    // After the pause the same node gets it, and no attempt was counted.
    let assignment = node.claim().await;
    let lease = lease_of(&assignment);
    assert_eq!(rig.behind(&lease).0, "r1");
    let real = rig
        .store
        .find_lease(&lease.lease_id)
        .unwrap()
        .unwrap()
        .lease;
    assert_eq!(real.attempt, 1);
    let history = rig.store.lease_history("L1", "r1").unwrap();
    assert!(history
        .iter()
        .any(|record| record.state == LeaseState::Declined));
    // The node sees nothing of the earlier leases.
    assert!(real.epoch > 1);
    assert_eq!((lease.epoch, lease.attempt), (1, 1));
}

#[tokio::test]
async fn a_job_that_stays_unreadable_is_isolated_and_not_ended() {
    let rig = rig().await;
    let node = rig.node(1).await;
    rig.enqueue("r1");
    let undo = obstruct(&payload_files(&rig)[0]);
    for _ in 0..2 {
        assert_eq!(node.claim_for(10, "lean4:l1").await.0, 503);
    }
    rig.eventually("isolation", |rig| rig.store.isolated_count().unwrap() == 1)
        .await;
    undo();
    // Longer than the pause: the job is out of dispatch, not merely resting.
    assert_eq!(node.claim_for(7, "lean4:l1").await.0, 204);
    assert_eq!(rig.state("r1"), InternalJobState::Queued);
    assert!(rig
        .store
        .job_status("L1", "r1")
        .unwrap()
        .unwrap()
        .view
        .signed
        .is_none());
    assert!(rig.store.release_isolated("L1", "r1", now_ms()).unwrap());
    let lease = lease_of(&node.claim().await);
    let real = rig
        .store
        .find_lease(&lease.lease_id)
        .unwrap()
        .unwrap()
        .lease;
    assert_eq!((real.request_id.as_str(), real.attempt), ("r1", 1));
}

#[tokio::test]
async fn a_damaged_payload_ends_its_job() {
    let rig = rig().await;
    let node = rig.node(1).await;
    rig.enqueue("r1");
    std::fs::write(&payload_files(&rig)[0], b"not what was stored").unwrap();
    assert_eq!(node.claim_for(1, "lean4:l1").await.0, 204);
    rig.eventually("a receipt", |rig| {
        rig.store
            .job_status("L1", "r1")
            .unwrap()
            .unwrap()
            .view
            .signed
            .is_some()
    })
    .await;
    let view = rig.store.job_status("L1", "r1").unwrap().unwrap().view;
    let receipt: Value = serde_json::from_str(&view.signed.unwrap().payload).unwrap();
    assert_eq!(receipt["outcome"], "infra_fault");
    assert_eq!(receipt["detail"], "payload_unusable");
}
