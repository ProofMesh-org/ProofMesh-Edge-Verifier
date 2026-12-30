#[test]
fn a_sweep_reports_only_the_final_disposition_of_each_job() {
    let f = Fixture::new();
    let mut draft = job("draft", DRAFT);
    draft.schedule.run_budget_ms = Some(TTL);
    f.store.enqueue(draft, T0).unwrap();
    f.run("a", T0);
    f.enqueue("retry");
    f.run("b", T0);
    assert_eq!(
        f.store.reap_expired(T0 + TTL, 2).unwrap(),
        ReapSummary {
            requeued: vec![(LANE.into(), "retry".into())],
            timed_out: vec![(LANE.into(), "draft".into())],
            exhausted: vec![],
        }
    );
    assert_eq!(
        f.store.reap_expired(T0 + TTL, 2).unwrap(),
        ReapSummary::default()
    );
}

#[test]
fn the_deadline_batch_limit_is_shared_by_both_timeout_classes() {
    let f = Fixture::new();
    let end = T0 + StoreOptions::default().job_limit_ms;
    f.enqueue("formal");
    f.submit(&f.run("a", T0), fault(), T0).unwrap();
    let mut draft = job("draft", DRAFT);
    draft.schedule.run_budget_ms = Some(TTL);
    draft.schedule.priority = 100;
    f.store.enqueue(draft, end - TTL).unwrap();
    let lease = f.run("b", end - TTL);
    assert_eq!(lease.request_id, "draft");
    f.submit(&lease, fault(), end - TTL).unwrap();
    for id in ["formal", "draft"] {
        assert_eq!(
            f.store.reap_expired(end, 1).unwrap().timed_out,
            [(LANE.to_owned(), id.to_owned())]
        );
    }
    let pending = f.store.pending_verifications(None, 2).unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].lease.expires_at_ms, i64::MAX as u64);
    assert_eq!(
        f.store.reap_expired(i64::MAX as u64, 1),
        Ok(ReapSummary::default())
    );
    assert_eq!(f.store.pending_verifications(None, 2).unwrap(), pending);
}

#[test]
fn a_clock_set_back_does_no_harm() {
    let f = Fixture::new();
    f.enqueue("r");
    let first = f.run("a", T0);
    f.submit(&first, fault(), T0).unwrap();
    let second = f.run("b", 5);
    assert_eq!((second.epoch, second.attempt), (2, 2));
    f.submit(&second, kproof(), 1).unwrap();
    f.settle(&second, Outcome::Passed, None, 0).unwrap();
    f.store.reap_expired(0, 10).unwrap();
    f.store
        .job_status(LANE, "r")
        .unwrap()
        .unwrap()
        .view
        .validate()
        .unwrap();
}

#[test]
fn extreme_numbers_are_errors_not_panics() {
    let f = Fixture::new();
    f.enqueue("r");
    let invalid = |ok: bool| assert!(ok);
    for now in [u64::MAX, i64::MAX as u64 + 1] {
        invalid(matches!(
            f.store.enqueue(job("x", FORMAL), now),
            Err(StoreError::Invalid(_))
        ));
        invalid(matches!(
            f.store.claim(filter("a"), now),
            Err(StoreError::Invalid(_))
        ));
        invalid(matches!(
            f.store.reap_expired(now, 1),
            Err(StoreError::Invalid(_))
        ));
        invalid(matches!(
            f.store.lane_stats(LANE, now),
            Err(StoreError::Invalid(_))
        ));
    }
    let lease = f.claim("a", T0).lease_ref();
    let edge = i64::MAX as u64;
    invalid(matches!(
        f.store.start(&lease, "a", TTL, edge),
        Err(StoreError::Invalid(_))
    ));
    for ttl in [0, u64::MAX] {
        invalid(matches!(
            f.store.start(&lease, "a", ttl, T0),
            Err(StoreError::Invalid(_))
        ));
    }
    let mut huge = job("huge", FORMAL);
    huge.payload.request.work_version = u64::MAX;
    huge.schedule.minhash = [u64::MAX, 1 << 63, 0];
    f.store.enqueue(huge, T0).unwrap();
    let stored = f.store.job(LANE, "huge").unwrap().unwrap();
    assert_eq!(stored.request.work_version, u64::MAX);
    assert_eq!(stored.schedule.minhash, [u64::MAX, 1 << 63, 0]);
}
