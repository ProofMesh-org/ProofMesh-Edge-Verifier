#[test]
fn fresh_ids_wait_without_leases_or_receipts_and_do_not_block_other_work() {
    let f = confirmed().reopen();
    let now = T0 + 6;
    for id in ["repeat", "also-repeat"] {
        f.store.enqueue(same(id), now).unwrap();
        assert!(!eligible(&f, id, filter("c"), now));
        assert!(!eligible(&f, id, trusted("a"), now));
        let view = f.store.job_status(LANE, id).unwrap().unwrap().view;
        assert_eq!((view.attempts, view.signed), (0, None));
    }
    assert!(f.store.claim(trusted("c"), now).unwrap().is_none());
    assert!(f
        .store
        .claim_and_start(filter("d"), TTL, now)
        .unwrap()
        .is_none());
    let actual: u32 = f
        .sql()
        .query_row("SELECT count(*) FROM job_leases", [], |r| r.get(0))
        .unwrap();
    assert_eq!(actual, 2);
    f.store.enqueue(job("unrelated", FORMAL), now).unwrap();
    let mut page = f.store.waiting_jobs(LANE, None, 20, now).unwrap();
    f.store
        .mark_resource_backoffs(&mut page, &[("a", 4096), ("b", 4096), ("c", 8192)], now)
        .unwrap();
    assert_eq!(page[0].backing_off, ["a", "b"]);
    assert_eq!(page[1].backing_off, ["a", "b"]);
    assert!(page[2].backing_off.is_empty());
    assert_eq!(f.claim("c", now).request_id, "unrelated");
    assert!(!eligible(&f, "repeat", trusted("a"), T0 + WINDOW));
    // The earlier of the two trusted observations has aged out.
    let next = f.run_trusted("a", T0 + WINDOW + 1);
    assert_eq!((&*next.request_id, next.attempt), ("repeat", 1));
    f.submit(&next, kproof(), T0 + WINDOW + 2).unwrap();
    f.settle(&next, Outcome::Passed, None, T0 + WINDOW + 3)
        .unwrap();
    let signed = |id| {
        f.store
            .job_status(LANE, id)
            .unwrap()
            .unwrap()
            .view
            .signed
            .unwrap()
            .payload
    };
    assert!(signed("repeat").contains("passed"));
    assert!(signed("initial").contains("resource_limit"));
    assert_ne!(signed("initial"), signed("repeat"));
}

#[test]
fn only_comparable_execution_budgets_and_environments_wait() {
    let f = confirmed();
    let now = T0 + 10;
    let mut tight = same("tight");
    tight.schedule.est_peak_ram_mb = 2048;
    tight.schedule.timeout_secs -= 1;
    f.store.enqueue(tight, now).unwrap();
    let mut offer = trusted("c");
    offer.memory_cap_mb = 2048;
    assert!(!eligible(&f, "tight", offer.clone(), now));
    offer.memory_cap_mb = 4097;
    assert!(eligible(&f, "tight", offer, now));
    f.store
        .register_worker(profile("d", MemoryTier::T2_32G), now)
        .unwrap();
    assert!(eligible(&f, "tight", trusted("d"), now));

    let mut longer = same("longer");
    longer.schedule.timeout_secs += 1;
    let mut env = same("env");
    env.payload.request.environment_id = "lean437".into();
    let mut closure = same("closure");
    closure.schedule.required_closure_id = sha("new imports");
    let mut manifest = same("manifest");
    manifest.payload.request.manifest_version = "2".into();
    let mut draft = same("draft");
    draft.payload.request.capability = DRAFT.into();
    for j in [longer, env, closure, manifest, draft] {
        let id = j.payload.request.request_id.clone();
        let mut offer = trusted("a");
        offer.environment_ids.push("lean437".into());
        f.store.enqueue(j, now).unwrap();
        assert!(eligible(&f, &id, offer, now), "{id}");
    }
}

#[test]
fn upgrades_are_compared_to_the_claim_snapshot_and_success_breaks_the_streak() {
    let f = confirmed();
    let now = T0 + 10;
    f.store.enqueue(same("new"), now).unwrap();
    f.store
        .touch_worker_with_version("a", Some("0.4.1"), now, 0)
        .unwrap();
    f.store
        .touch_worker_with_version("b", Some("0.4.1"), now, 0)
        .unwrap();
    assert!(!eligible(&f, "new", trusted("c"), now));
    let a = f.run_trusted("a", now);
    f.submit(&a, kproof(), now + 1).unwrap();
    f.settle(&a, Outcome::Passed, None, now + 2).unwrap();
    f.store.enqueue(same("another"), now + 3).unwrap();
    assert!(eligible(&f, "another", trusted("c"), now + 3));
}

#[test]
fn operator_bypass_and_toolchain_replacement_allow_immediate_new_leases() {
    for options in [
        StoreOptions {
            resource_backoff_ms: 0,
            ..StoreOptions::default()
        },
        StoreOptions {
            resource_runtime: [7; 32],
            ..StoreOptions::default()
        },
    ] {
        let Fixture { store, dir } = confirmed();
        store.enqueue(same("retry"), T0 + 10).unwrap();
        drop(store);
        let store = Store::open(dir.path(), options).unwrap();
        let run = store
            .claim_and_start(trusted("a"), TTL, T0 + 11)
            .unwrap()
            .unwrap();
        assert_eq!(run.lease.request_id, "retry");
    }
}
