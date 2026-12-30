/// The module itself would be easy to verify. Its receipt must wait for the whole lane.
#[test]
fn no_receipt_is_accepted_for_a_module() {
    let f = Fixture::new();
    let mut wants = filter("a");
    wants.capabilities = vec!["lean4:dag-module".into()];
    let rejected = Some(FailureClass::ProofRejected);
    let broken = Some(FailureClass::Environment);
    for (id, report, outcome, class) in [
        ("passed", kproof(), Outcome::Passed, None),
        ("failed", failed_alone(), Outcome::Failed, rejected),
        ("faulty", kproof(), Outcome::InfraFault, broken),
    ] {
        let mut new = job(id, "lean4:dag-module");
        new.payload.target_module = Some("Main".into());
        f.store.enqueue(new, T0).unwrap();
        let lease = f.store.claim(wants.clone(), T0).unwrap().unwrap().lease;
        f.store.start(&lease.lease_ref(), "a", TTL, T0).unwrap();
        f.submit(&lease, report, T0).unwrap();
        assert_eq!(
            f.settle(&lease, outcome, class, T0),
            Err(StoreError::VerdictNotPermitted(
                "modules of a dag are not signed yet"
            )),
            "{id}"
        );
        let job = f.store.job(LANE, id).unwrap().unwrap();
        assert_eq!(job.state, InternalJobState::VerifyingCentral);
        // `lean4:dag-module` is internal and hidden from Host `/v1/status` (D30).
        assert_eq!(f.store.job_status(LANE, id).unwrap(), None);
        let receipt_json: Option<String> = f
            .sql()
            .query_row(
                "SELECT signed_payload FROM jobs WHERE lane_id = ?1 AND request_id = ?2",
                [LANE, id],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(receipt_json, None);
    }
}

fn failed_alone() -> WorkerReport {
    WorkerReport::Failed {
        detail: "error: no".into(),
        confirmations: 1,
    }
}

fn dag_module_job(id: &str) -> NewJob {
    let mut new = job(id, "lean4:dag-module");
    new.payload.target_module = Some("Big.Mod".into());
    new
}

#[test]
fn draft_verdict_is_also_refused_for_dag_module() {
    let f = Fixture::new();
    f.store.enqueue(dag_module_job("dm-draft"), T0).unwrap();
    let mut wants = filter("a");
    wants.capabilities = vec!["lean4:dag-module".into()];
    let lease = f.store.claim(wants, T0).unwrap().unwrap().lease;
    f.store.start(&lease.lease_ref(), "a", TTL, T0).unwrap();
    assert_eq!(
        f.submit(&lease, WorkerReport::DraftPassed { detail: None }, T0 + 1),
        Err(StoreError::VerdictNotPermitted("job is not a draft"))
    );
}

#[test]
fn conclude_dag_module_retires_every_state_idempotently_and_rejects_other_jobs() {
    let options = StoreOptions {
        max_transient_failures: 2,
        ..StoreOptions::default()
    };
    let f = Fixture::with(options);
    let mut wants = filter("a");
    wants.capabilities = vec!["lean4:dag-module".into()];

    // 1. Queued module job.
    f.store.enqueue(dag_module_job("dm-queued"), T0).unwrap();
    assert_eq!(
        f.store.conclude_dag_module(LANE, "dm-queued", T0 + 1),
        Ok(true)
    );
    assert_eq!(
        f.store.conclude_dag_module(LANE, "dm-queued", T0 + 2),
        Ok(false)
    );
    assert_eq!(
        f.store.job(LANE, "dm-queued").unwrap().unwrap().state,
        InternalJobState::Exhausted
    );
    assert_eq!(f.store.job_status(LANE, "dm-queued").unwrap(), None);
    let receipt_json: Option<String> = f
        .sql()
        .query_row(
            "SELECT signed_payload FROM jobs WHERE lane_id = ?1 AND request_id = ?2",
            [LANE, "dm-queued"],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(receipt_json, None);

    // 2. Claimed (unstarted) module job.
    f.store.enqueue(dag_module_job("dm-claimed"), T0).unwrap();
    let claimed = f.store.claim(wants.clone(), T0).unwrap().unwrap().lease;
    assert_eq!(f.store.active_leases("a", T0).unwrap(), 1);
    assert_eq!(
        f.store.conclude_dag_module(LANE, "dm-claimed", T0 + 1),
        Ok(true)
    );
    assert_eq!(f.store.active_leases("a", T0 + 1).unwrap(), 0);
    stale(f.store.start(&claimed.lease_ref(), "a", TTL, T0 + 2));
    let hist = f.store.lease_history(LANE, "dm-claimed").unwrap();
    assert_eq!(hist.len(), 1);
    assert_eq!(
        (hist[0].state, hist[0].active),
        (LeaseState::Revoked, false)
    );

    // 3. Started module job.
    f.store.enqueue(dag_module_job("dm-started"), T0).unwrap();
    let started = f.store.claim(wants.clone(), T0).unwrap().unwrap().lease;
    f.store.start(&started.lease_ref(), "a", TTL, T0).unwrap();
    assert_eq!(
        f.store.conclude_dag_module(LANE, "dm-started", T0 + 1),
        Ok(true)
    );
    stale(f.submit(&started, kproof(), T0 + 2));

    // 4. VerifyingCentral (submitted kproof) module job.
    f.store.enqueue(dag_module_job("dm-submitted"), T0).unwrap();
    let submitted = f.store.claim(wants.clone(), T0).unwrap().unwrap().lease;
    f.store.start(&submitted.lease_ref(), "a", TTL, T0).unwrap();
    f.submit(&submitted, kproof(), T0).unwrap();
    assert_eq!(f.store.pending_verifications(None, 10).unwrap().len(), 1);
    assert_eq!(
        f.store.conclude_dag_module(LANE, "dm-submitted", T0 + 1),
        Ok(true)
    );
    assert!(f.store.pending_verifications(None, 10).unwrap().is_empty());
    assert_eq!(
        f.settle(&submitted, Outcome::Passed, None, T0 + 2),
        Err(StoreError::VerdictNotPermitted(
            "modules of a dag are not signed yet"
        ))
    );

    // 5. Isolated module job (must clear isolated=0 to satisfy schema CHECK).
    f.store.enqueue(dag_module_job("dm-isolated"), T0).unwrap();
    for step in 0..2u64 {
        let now = T0 + step * 10;
        let lease = f.store.claim(wants.clone(), now).unwrap().unwrap().lease;
        f.store.postpone(&lease.lease_ref(), "a", 1, now).unwrap();
    }
    assert_eq!(f.store.isolated_count().unwrap(), 1);
    assert_eq!(
        f.store.conclude_dag_module(LANE, "dm-isolated", T0 + 100),
        Ok(true)
    );
    assert_eq!(f.store.isolated_count().unwrap(), 0);

    // 6. Refuses non-dag-module jobs and unknown jobs.
    f.enqueue("formal-1");
    f.store.enqueue(job("draft-1", DRAFT), T0).unwrap();
    f.store.enqueue_dag(dag("dag-1", &["A"]), T0).unwrap();
    for non_module in ["formal-1", "draft-1", "dag-1"] {
        assert!(
            matches!(
                f.store.conclude_dag_module(LANE, non_module, T0 + 1),
                Err(StoreError::Invalid(_))
            ),
            "{non_module}"
        );
    }
    assert_eq!(
        f.store.conclude_dag_module(LANE, "missing", T0 + 1),
        Err(StoreError::UnknownJob)
    );

    // 7. Survives reopen, passes integrity check, and frees unsettled capacity.
    let f = f.reopen();
    f.store.integrity_check().unwrap();
    assert_eq!(
        f.store.conclude_dag_module(LANE, "dm-submitted", T0 + 200),
        Ok(false)
    );

    let tight = StoreOptions {
        max_unsettled_jobs: 1,
        ..StoreOptions::default()
    };
    let cap = Fixture::with(tight);
    cap.store.enqueue(dag_module_job("dm-cap-1"), T0).unwrap();
    assert_eq!(
        cap.store.enqueue(dag_module_job("dm-cap-2"), T0),
        Err(StoreError::CapacityExceeded)
    );
    assert_eq!(
        cap.store.conclude_dag_module(LANE, "dm-cap-1", T0 + 1),
        Ok(true)
    );
    cap.store
        .enqueue(dag_module_job("dm-cap-2"), T0 + 2)
        .unwrap();
}

#[test]
fn dag_module_jobs_are_hidden_from_host_status_and_lane_stats() {
    let f = Fixture::new();
    f.store.enqueue(dag_module_job("dm-hidden"), T0).unwrap();

    // Hidden from `/v1/status` and `/v1/stats` while queued (D30).
    assert_eq!(f.store.job_status(LANE, "dm-hidden").unwrap(), None);
    let stats = f.store.lane_stats(LANE, T0).unwrap();
    assert_eq!(stats.formal.queued, 0);
    assert_eq!(stats.formal.leased, 0);
    assert!(stats.active_by_worker.is_empty());

    // Still hidden while leased.
    let claim = f
        .store
        .claim(
            ClaimFilter {
                capabilities: vec!["lean4:dag-module".into()],
                ..filter("a")
            },
            T0,
        )
        .unwrap()
        .unwrap();
    assert_eq!(claim.lease.request_id, "dm-hidden");
    assert_eq!(f.store.job_status(LANE, "dm-hidden").unwrap(), None);
    let stats = f.store.lane_stats(LANE, T0 + 1).unwrap();
    assert_eq!(stats.formal.queued, 0);
    assert_eq!(stats.formal.leased, 0);
    assert!(stats.active_by_worker.is_empty());

    // Still hidden after retirement via `conclude_dag_module`.
    assert_eq!(
        f.store.conclude_dag_module(LANE, "dm-hidden", T0 + 2),
        Ok(true)
    );
    assert_eq!(f.store.job_status(LANE, "dm-hidden").unwrap(), None);
}
