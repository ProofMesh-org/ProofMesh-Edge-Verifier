#[test]
fn version_seven_leases_without_claim_snapshots_are_not_evidence() {
    let f = confirmed();
    f.sql()
        .execute_batch(
            "DROP INDEX idx_jobs_claim_resource_history;
             ALTER TABLE job_leases DROP COLUMN claim_resource_profile;",
        )
        .unwrap();
    let f = f.reopen();
    let now = T0 + 6;
    f.store.enqueue(same("repeat"), now).unwrap();
    assert!(eligible(&f, "repeat", trusted("c"), now));
    assert_eq!(f.run_trusted("c", now).request_id, "repeat");
}

#[test]
fn version_eight_and_intervening_dev_leases_keep_both_confirmations() {
    let mut f = confirmed();
    let now = T0 + 6;
    f.store.enqueue(same("repeat"), now).unwrap();
    let receipt = f.store.job_status(LANE, "initial").unwrap().unwrap();
    let history = f.store.lease_history(LANE, "initial").unwrap();
    for original in [true, false] {
        // First reproduce the original 008 layout. Then simulate a rollback to
        // that build, with one claim from each binary in the same database.
        let db = f.sql();
        db.execute_batch(include_str!("../../../src/008_resource_backoff.sql"))
            .unwrap();
        if original {
            db.execute_batch(
                "UPDATE job_leases SET resource_profile = claim_resource_profile;
                 ALTER TABLE job_leases DROP COLUMN claim_resource_profile;
                 DROP INDEX idx_jobs_claim_resource_history;",
            )
            .unwrap();
        } else {
            db.execute_batch(
                "UPDATE job_leases SET resource_profile = claim_resource_profile,
                     claim_resource_profile = NULL WHERE worker_id = 'b'",
            )
            .unwrap();
        }
        db.pragma_update(None, "user_version", 8).unwrap();
        drop(db);
        f = f.reopen();
        f.store.integrity_check().unwrap();
        let version: i64 = f
            .sql()
            .pragma_query_value(None, "user_version", |r| r.get(0))
            .unwrap();
        assert_eq!(version, 7);
        assert_eq!(
            f.store.job_status(LANE, "initial").unwrap().unwrap(),
            receipt
        );
        assert_eq!(f.store.lease_history(LANE, "initial").unwrap(), history);
        assert!(!eligible(&f, "repeat", trusted("c"), now));
        assert!(eligible(&f, "repeat", trusted("c"), now + WINDOW));
    }
}
