#[test]
fn pruning_is_explicit_and_keeps_shared_payloads() {
    let f = Fixture::new();
    f.enqueue("r");
    let mut twin = job("r", FORMAL);
    twin.lane_id = "l2".into();
    f.store.enqueue(twin, T0).unwrap();
    let lease = f.run("a", T0);
    f.submit(&lease, kproof(), T0).unwrap();
    f.settle(&lease, Outcome::Passed, None, T0).unwrap();
    assert_eq!(f.store.prune_settled(T0, 10).unwrap(), []);
    let pruned = f.store.prune_settled(T0 + 1, 10).unwrap();
    assert_eq!(pruned, [(LANE.to_owned(), "r".to_owned())]);
    assert_eq!(f.store.job_status(LANE, "r").unwrap(), None);
    f.store.load_payload("l2", "r").unwrap();
    f.store.integrity_check().unwrap();

    fs::write(
        f.dir
            .path()
            .join("blobs/payloads")
            .join(format!("{}.zst", sha("x"))),
        b"x",
    )
    .unwrap();
    assert_eq!(f.store.sweep_payloads().unwrap(), 1);
    f.store.load_payload("l2", "r").unwrap();
}

#[test]
fn striped_prune_and_sweep_handle_many_files_and_optimize() {
    let f = Fixture::new();
    f.enqueue("live");
    // Limit 0 and idle windows must be no-ops.
    assert_eq!(f.store.prune_settled(T0 + 10, 0).unwrap(), []);
    assert_eq!(f.store.prune_settled(T0 + 10, 128).unwrap(), []);

    // Create 40 orphan blobs spanning all 16 payload lock stripes and multiple chunks.
    let blobs_dir = f.dir.path().join("blobs/payloads");
    for i in 0..40u32 {
        fs::write(
            blobs_dir.join(format!("{}.zst", sha(&format!("orphan-{i}")))),
            b"x",
        )
        .unwrap();
    }
    assert_eq!(f.store.sweep_payloads().unwrap(), 40);
    f.store.load_payload(LANE, "live").unwrap();
    f.store.optimize().unwrap();
    f.store.integrity_check().unwrap();
}

#[test]
fn payloads_of_another_encoding_are_compared_by_content() {
    let f = Fixture::new();
    f.enqueue("r");
    // As if an older version had stored the same payload in another encoding.
    let old = serde_json::to_vec_pretty(&payload("r", FORMAL)).unwrap();
    let digest = sha(std::str::from_utf8(&old).unwrap());
    let path = f
        .dir
        .path()
        .join("blobs/payloads")
        .join(format!("{digest}.zst"));
    fs::write(path, zstd::bulk::compress(&old, 3).unwrap()).unwrap();
    let sql = f.sql();
    sql.execute_batch("DROP TRIGGER jobs_binding_is_immutable")
        .unwrap();
    sql.execute(
        "UPDATE jobs SET payload_format = 0, payload_sha256 = ?1",
        [digest],
    )
    .unwrap();
    f.store.enqueue(job("r", FORMAL), T0).unwrap();
    let mut other = job("r", FORMAL);
    other.payload.submitter_member_id = None;
    assert_eq!(f.store.enqueue(other, T0), Err(StoreError::RequestConflict));
}

#[test]
fn canonical_payload_encoding_is_pinned() {
    // If this fails, equal requests stored by released versions no longer match by
    // digest: raise PAYLOAD_FORMAT together with the new value.
    let f = Fixture::new();
    f.enqueue("pinned");
    assert_eq!(PAYLOAD_FORMAT, 1);
    assert_eq!(
        f.store.job(LANE, "pinned").unwrap().unwrap().payload_sha256,
        "a77bd953b8a26c281cdc39bbd5ee8fdae8a218dffe16c0c4281bf9606c2e2e86"
    );
}
