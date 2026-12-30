#[test]
fn canaries_look_like_real_jobs_to_the_worker_and_do_not_exist_for_the_host() {
    let f = Fixture::new();
    give(&f, "c", "b");
    f.enqueue("r");
    let real = f.run("a", T0);
    assert_eq!(real.request_id, "r", "claims never hand out a canary");
    assert_eq!(f.try_claim("b", T0), None);
    let fake = run(&f, "c", "b", T0);
    let number = |l: &JobLease| u64::from_str_radix(&l.lease_id[6..], 16).unwrap();
    assert_eq!(number(&fake), number(&real) + 1, "one shared sequence");
    assert_eq!((fake.attempt, fake.epoch), (real.attempt, real.epoch));

    assert_eq!(f.store.job_status(LANE, "req-c").unwrap(), None);
    let formal = f.store.lane_stats(LANE, T0).unwrap().formal;
    let one = QueueCounts {
        queued: 0,
        leased: 1,
    };
    assert_eq!(formal, one);
    for (lease, is_canary) in [(&real, false), (&fake, true)] {
        let found = f.store.find_lease(&lease.lease_id).unwrap().unwrap();
        assert_eq!((found.lane_id.as_str(), found.canary), (LANE, is_canary));
        assert_eq!(found.lease.lease_ref(), lease.lease_ref());
    }

    // The same report gets the same answer.
    let answer = f.submit(&real, kproof(), T0).unwrap();
    assert_eq!(f.submit(&fake, kproof(), T0), Ok(answer));
    let pending = f.store.pending_verifications(None, 10).unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].lease.lease_id, real.lease_id);
}

#[test]
fn a_failed_canary_answers_like_a_failed_job() {
    let f = Fixture::new();
    give(&f, "c", "b");
    f.enqueue("r");
    let real = f.run("a", T0);
    let fake = run(&f, "c", "b", T0);
    let answer = f.submit(&real, failed(), T0).unwrap();
    assert_eq!(f.submit(&fake, failed(), T0), Ok(answer.clone()));
    assert_eq!(f.submit(&fake, failed(), T0), Ok(answer), "resent");
    let reported = f.store.reported_canaries(10).unwrap();
    assert_eq!(reported.len(), 1);
    assert_eq!(reported[0].outcome, Outcome::Failed);
}

#[test]
fn a_canary_is_never_signed() {
    let f = Fixture::new();
    give(&f, "c", "b");
    let lease = run(&f, "c", "b", T0);
    f.submit(&lease, kproof(), T0).unwrap();
    // The job is hidden from `job`, so borrow the fields of the receipt.
    let request = canary("c").job.payload.request;
    let receipt = pmev_contract::pm_v1::Receipt::from_request_and_lease(
        &request,
        &lease.execution_lease(),
        Outcome::Passed,
        None,
        true,
        None,
    );
    let fields: std::collections::BTreeMap<String, serde_json::Value> =
        serde_json::from_str(&serde_json::to_string(&receipt).unwrap()).unwrap();
    let signed = pmev_contract::pm_v1::SignedReceipt {
        payload: serde_json::to_string(&fields).unwrap(),
        mac: sha("mac"),
        kid: None,
    };
    let result = f
        .store
        .complete(&lease.lease_ref(), "b", Verdict::Signed(signed), T0);
    assert!(
        matches!(result, Err(StoreError::VerdictNotPermitted(_))),
        "{result:?}"
    );
    let signed: i64 = f
        .sql()
        .query_row(
            "SELECT count(*) FROM jobs WHERE signed_payload IS NOT NULL",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(signed, 0);
}
