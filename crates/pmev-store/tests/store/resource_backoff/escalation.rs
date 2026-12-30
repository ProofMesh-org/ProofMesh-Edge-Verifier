#[test]
fn first_center_resource_fault_at_t4_decides_without_an_identical_retry() {
    let f = Fixture::new();
    f.store
        .register_worker(profile("a", MemoryTier::T4_128G), T0)
        .unwrap();
    for (i, report) in [limited(), oom(Some(MemoryTier::T1_16G))]
        .into_iter()
        .enumerate()
    {
        let id = format!("top-{i}");
        f.enqueue(&id);
        let mut offer = trusted("a");
        offer.memory_cap_mb = 12_288;
        let lease = f
            .store
            .claim_and_start(offer, TTL, T0)
            .unwrap()
            .unwrap()
            .lease;
        assert_eq!(lease.request_id, id);
        assert_eq!(f.submit(&lease, report, T0 + 1).unwrap(), END);
        settle_limit(&f, &lease, T0 + 2);
        assert_eq!(f.attempts(&id), 1);
        assert_eq!(f.store.lease_history(LANE, &id).unwrap().len(), 1);
    }
}

#[test]
fn a_true_promotion_takes_precedence_over_prior_flat_failures() {
    let f = Fixture::new();
    f.store.enqueue(same("promote"), T0).unwrap();
    let a = f.run_trusted("a", T0);
    f.submit(&a, limited(), T0 + 1).unwrap();
    let b = f.run_trusted("b", T0 + 2);
    let tier = MemoryTier::T2_32G;
    assert_eq!(
        f.submit(&b, oom(Some(tier)), T0 + 3).unwrap(),
        SubmitOutcome::Escalated { tier }
    );
    let job = f.store.job(LANE, "promote").unwrap().unwrap();
    assert_eq!((job.attempts, job.oom_escalations), (1, 1));
}

#[test]
fn single_attempt_jobs_need_two_independent_settlements_and_an_active_job_can_finish() {
    let f = Fixture::new();
    f.store.enqueue(same("active"), T0).unwrap();
    let running = f.run("d", T0);
    for (i, id) in ["first", "second"].into_iter().enumerate() {
        let now = T0 + 10 * i as u64;
        let mut j = same(id);
        j.schedule.max_attempts = 1;
        f.store.enqueue(j, now).unwrap();
        let l = f.run_trusted("a", now);
        assert_eq!(f.submit(&l, limited(), now + 1).unwrap(), END);
        settle_limit(&f, &l, now + 2);
    }
    f.store.enqueue(same("third"), T0 + 20).unwrap();
    assert!(!eligible(&f, "third", filter("d"), T0 + 20));
    f.submit(&running, limited(), T0 + 21).unwrap();
    assert_eq!(f.run_trusted("a", T0 + 22).request_id, "active");
}
