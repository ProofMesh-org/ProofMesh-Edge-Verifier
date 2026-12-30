#[test]
fn inserts_reject_duplicates_and_plain_jobs() {
    let f = Fixture::new();
    insert(&f, "c");
    assert_eq!(f.store.insert_canary(canary("c"), T0), Ok(false));
    // Another ID, but the content or the request ID is known already.
    let mut same_content = canary("c");
    same_content.canary_id = "c2".into();
    same_content.job.payload.request.request_id = "req-c2".into();
    assert_eq!(f.store.insert_canary(same_content, T0), Ok(false));
    f.enqueue("r");
    let mut same_request = canary("c3");
    same_request.job.payload.request.request_id = "r".into();
    assert_eq!(f.store.insert_canary(same_request, T0), Ok(false));
    let mut real_content = canary("c4");
    let real = payload("r", FORMAL);
    real_content.job.payload.source = real.source;
    real_content.job.payload.request.content_sha256 = real.request.content_sha256;
    assert_eq!(f.store.insert_canary(real_content, T0), Ok(false));
    assert_eq!(ready(&f), ["c"]);

    let mut plain = canary("c5");
    plain.job.schedule.canary_kind = None;
    assert!(matches!(
        f.store.insert_canary(plain, T0),
        Err(StoreError::Invalid(_))
    ));
    assert!(matches!(
        f.store.enqueue(canary("c6").job, T0),
        Err(StoreError::Invalid(_))
    ));
    for (id, record) in [("bad id", "x"), ("c7", "")] {
        let mut bad = canary("c7");
        bad.canary_id = id.into();
        bad.record = record.into();
        assert!(matches!(
            f.store.insert_canary(bad, T0),
            Err(StoreError::Invalid(_))
        ));
    }
}

#[test]
fn only_one_worker_ever_gets_a_canary() {
    let f = Fixture::new();
    insert(&f, "c");
    assert_eq!(claim(&f, "c", "a", T0), None, "not assigned yet");
    let wins: Vec<bool> = std::thread::scope(|scope| {
        let threads: Vec<_> = ["a", "b", "c", "d"]
            .map(|worker| {
                let store = &f.store;
                scope.spawn(move || store.assign_canary("c", worker, T0).unwrap())
            })
            .into();
        threads.into_iter().map(|t| t.join().unwrap()).collect()
    });
    assert_eq!(wins.iter().filter(|won| **won).count(), 1, "{wins:?}");
    assert_eq!(ready(&f), [""; 0]);
    let owner = ["a", "b", "c", "d"][wins.iter().position(|won| *won).unwrap()];
    for worker in ["a", "b", "c", "d"] {
        assert_eq!(outstanding(&f, worker).is_some(), worker == owner);
        if worker != owner {
            assert_eq!(claim(&f, "c", worker, T0), None);
        }
    }
    assert!(claim(&f, "c", owner, T0).is_some());
    // The database itself refuses to move it.
    let moved = f
        .sql()
        .execute("UPDATE canaries SET worker_id = 'other'", []);
    assert!(moved.is_err());
}

#[test]
fn assigning_checks_budget_and_tier_before_consuming_single_use_stock() {
    let f = Fixture::new();
    insert(&f, "small");
    let mut large = canary("large");
    large.job.schedule.min_memory_tier = MemoryTier::T2_32G;
    assert!(f.store.insert_canary(large, T0).unwrap());
    let assign = |id, mb| f.store.assign_canary_if_fits(id, "a", mb, T0).unwrap();
    assert!(!assign("small", 4_095));
    assert!(!assign("large", 16_384));
    assert_eq!(outstanding(&f, "a"), None);
    assert_eq!(ready(&f), ["large", "small"]);
    assert!(assign("small", 4_096));
    assert_eq!(ready(&f), ["large"]);
    assert!(claim(&f, "small", "a", T0).is_some());
}

#[test]
fn submitter_is_excluded_even_when_only_the_canary_remains() {
    let f = Fixture::new();
    let mut sample = canary("retained");
    sample.job.payload.submitter_member_id = Some("Member-A".into());
    assert!(f.store.insert_canary(sample, T0).unwrap());
    assert!(!f.store.assign_canary("retained", "a", T0).unwrap());
    assert!(f.store.assign_canary("retained", "b", T0).unwrap());
    let lease = run(&f, "retained", "b", T0);
    let payload = f.store.leased_payload(&lease.lease_ref(), "b", T0).unwrap();
    assert!(payload.submitter_member_id.is_none());
}

#[test]
fn parallel_claims_of_one_worker_only_take_one_sample_per_scope() {
    let f = Fixture::new();
    insert(&f, "one");
    insert(&f, "two");
    let wins = std::thread::scope(|scope| {
        let workers = ["one", "two"].map(|id| {
            let store = &f.store;
            scope.spawn(move || store.assign_canary(id, "a", T0).unwrap())
        });
        workers.map(|worker| worker.join().unwrap())
    });
    assert_ne!(wins[0], wins[1]);
    let assigned = outstanding(&f, "a").unwrap().canary_id;
    let spare = ready(&f);
    assert_eq!(spare.len(), 1);
    assert_ne!(assigned, spare[0]);
    assert!(f.store.conclude_canary(&assigned, T0).unwrap());
    assert!(f.store.assign_canary(&spare[0], "a", T0).unwrap());
}

#[test]
fn faults_and_lost_leases_return_the_canary_to_the_same_worker() {
    let f = Fixture::new();
    give(&f, "c", "a");
    let first = run(&f, "c", "a", T0);
    assert!(matches!(
        f.submit(&first, fault(), T0),
        Ok(SubmitOutcome::Requeued { .. })
    ));
    let mut now = T0 + 10 * TTL;
    assert_eq!(claim(&f, "c", "b", now), None);
    let second = run(&f, "c", "a", now);
    assert!(second.epoch > first.epoch);
    now += TTL;
    f.store.reap_expired(now, 10).unwrap();
    stale(f.submit(&second, kproof(), now));
    let waiting = outstanding(&f, "a").unwrap();
    assert_eq!(waiting.state, InternalJobState::Queued);
    assert_eq!(ready(&f), [""; 0], "still taken");
    let trust = f.store.worker("a").unwrap().unwrap();
    assert_eq!((trust.canary_passed, trust.canary_failed), (0, 0));
    assert!(trust.canary_due);
}

#[test]
fn a_canary_its_worker_cannot_run_is_withdrawn() {
    let f = Fixture::new();
    give(&f, "c", "a");
    let lease = run(&f, "c", "a", T0);
    f.submit(&lease, oom(Some(MemoryTier::T2_32G)), T0).unwrap();
    assert_eq!(outstanding(&f, "a"), None);
    assert_eq!(f.store.reported_canaries(10).unwrap(), []);
    assert_eq!(claim(&f, "c", "a", T0 + 10 * TTL), None);
}

#[test]
fn canary_substitution_shares_the_worker_slot_ceiling() {
    let f = Fixture::new();
    f.enqueue("real");
    let lease = f.run("a", T0);
    give(&f, "probe", "a");
    let mut named = filter("a");
    named.request_id = Some("req-probe".into());
    assert_eq!(f.store.claim_with_slots(named.clone(), 1, T0), Ok(None));
    // A submitted certificate can still be pending review without using a slot.
    f.submit(&lease, kproof(), T0).unwrap();
    assert!(f.store.claim_with_slots(named, 1, T0).unwrap().is_some());
    f.enqueue("next");
    assert_eq!(f.store.claim_with_slots(filter("a"), 1, T0), Ok(None));
}
