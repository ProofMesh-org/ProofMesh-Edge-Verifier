#[test]
fn rollback_commits_a_streak_break_once_and_prunes_only_its_own_marker() {
    let f = confirmed();
    let markers = |f: &Fixture| {
        f.sql().query_row(
            "SELECT (SELECT count(*) FROM meta WHERE key GLOB 'resource_streak:*'),
                    (SELECT count(*) FROM meta WHERE key GLOB 'resource_reset:*')",
            [], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)),
        ).unwrap()
    };
    assert_eq!(markers(&f), (1, 0));

    // A larger timeout can get a definitive verdict on the same content.
    let mut next = same("verified");
    next.schedule.timeout_secs += 1;
    f.store.enqueue(next, T0).unwrap();
    let lease = f.run("c", T0);
    f.submit(&lease, kproof(), T0 + 1).unwrap();
    let signed = receipt(&f.store, &lease, Outcome::Passed, None);
    let result = f.store.complete_with_sidecar(
        &lease.lease_ref(),
        "c",
        Verdict::Signed(signed),
        T0 + 2,
        |_| Err(StoreError::Io("sidecar failed".into())),
    );
    assert_eq!(result, Err(StoreError::Io("sidecar failed".into())));
    assert_eq!(markers(&f), (1, 0));
    assert_eq!(
        f.settle(&lease, Outcome::Passed, None, T0 + 3),
        Ok(CompletionStatus::Completed)
    );
    assert_eq!(markers(&f), (1, 1));

    let f = f.reopen();
    assert_eq!(
        f.settle(&lease, Outcome::Passed, None, T0 + 6),
        Ok(CompletionStatus::Replayed)
    );
    assert_eq!(markers(&f), (1, 1));
    let pruned = f.store.prune_settled(T0 + 5, 10).unwrap();
    assert_eq!(pruned, [(LANE.to_owned(), "verified".to_owned())]);
    assert_eq!(markers(&f), (1, 1));
    f.store.enqueue(same("repeat"), T0 + 6).unwrap();
    assert!(eligible(&f, "repeat", trusted("a"), T0 + 6));
    f.store.prune_settled(T0 + 7, 10).unwrap();
    assert_eq!(markers(&f), (0, 0));
}

#[test]
fn an_unrelated_settlement_does_not_activate_future_legacy_limits() {
    let f = confirmed();
    // Emulate a pre-upgrade database with both trusted leases intact.
    f.sql()
        .execute_batch(
            "DELETE FROM meta WHERE key GLOB 'resource_streak:*'",
        )
        .unwrap();
    let f = f.reopen();
    f.enqueue("unrelated");
    let lease = f.run("d", T0);
    f.submit(&lease, kproof(), T0 + 1).unwrap();
    f.store.enqueue(same("repeat"), T0 + 4).unwrap();
    assert!(eligible(&f, "repeat", trusted("c"), T0 + 4));
    f.settle(&lease, Outcome::Passed, None, T0 + 8).unwrap();

    // The old receipt is usable exactly when UTC catches up with it.
    assert!(eligible(&f, "repeat", trusted("c"), T0 + 4));
    assert!(!eligible(&f, "repeat", trusted("c"), T0 + 5));
    assert_eq!(f.run_trusted("c", T0 + 4).request_id, "repeat");
}

#[test]
fn intervening_legacy_writer_reverts_to_utc_order_without_losing_receipts() {
    let f = confirmed();
    let mut j = same("verified");
    j.schedule.timeout_secs += 1;
    f.store.enqueue(j, T0 + 6).unwrap();
    let verified = f.run("d", T0 + 6);
    f.submit(&verified, kproof(), T0 + 7).unwrap();
    f.settle(&verified, Outcome::Passed, None, T0 + 8).unwrap();
    let signed = f.store.job_status(LANE, "verified").unwrap().unwrap();
    // An older binary reserves a block without touching either streak key.
    let count = |f: &Fixture| f.sql().query_row(
        "SELECT count(*) FROM meta WHERE key GLOB 'resource_streak:*' OR key GLOB 'resource_reset:*'",
        [], |r| r.get::<_, i64>(0),
    ).unwrap();
    assert_eq!(count(&f), 2);
    f.sql().execute("UPDATE meta SET value = value + 1 WHERE key = 'lease_seq_reserved'", []).unwrap();
    let f = f.reopen();
    assert_eq!(count(&f), 0);
    f.store.enqueue(same("repeat"), T0 + 10).unwrap();
    assert_eq!(f.run_trusted("a", T0 + 10).request_id, "repeat");
    assert_eq!(f.store.job_status(LANE, "verified").unwrap().unwrap(), signed);
}
