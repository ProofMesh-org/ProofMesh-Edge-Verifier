#[test]
fn members_are_matched_with_work_they_touched() {
    let f = Fixture::new();
    let saw = |member: &str, work: &str| f.store.member_saw_work(member, "project", work).unwrap();
    f.enqueue("r");
    assert!(saw("AUTHOR", "work"), "submitted it");
    assert!(!saw("member-a", "work"));
    f.claim("a", T0);
    assert!(saw("Member-A", "work"), "claimed it");
    assert!(!saw("member-b", "work"));
    insert(&f, "c");
    assert!(!saw("member-b", "work-c"));
    f.store.assign_canary("c", "b", T0).unwrap();
    assert!(saw("member-b", "work-c"), "was given it");
    assert!(!f
        .store
        .member_saw_work("member-b", "elsewhere", "work-c")
        .unwrap());
}

#[test]
fn origins_are_passed_real_jobs_with_a_payload() {
    let f = Fixture::new();
    let origins = |limit| {
        let found = f
            .store
            .canary_origins(LANE, FORMAL, "lean436", limit)
            .unwrap();
        let ids = found.into_iter().map(|p| p.request.request_id);
        ids.collect::<Vec<_>>()
    };
    give(&f, "c", "a");
    let fake = run(&f, "c", "a", T0);
    f.submit(&fake, kproof(), T0).unwrap();
    f.store.settle_canary("c", T0, |_| None).unwrap();
    for (id, at) in [("old", T0), ("new", T0 + 1)] {
        f.enqueue(id);
        let lease = f.run("b", at);
        f.submit(&lease, kproof(), at).unwrap();
        f.settle(&lease, Outcome::Passed, None, at).unwrap();
    }
    let mut last = job("faulty", FORMAL);
    last.schedule.max_attempts = 1;
    f.store.enqueue(last, T0).unwrap();
    let lease = f.run_trusted("b", T0 + 2);
    f.submit(&lease, fault(), T0 + 2).unwrap();
    let class = Some(FailureClass::Environment);
    f.settle(&lease, Outcome::InfraFault, class, T0 + 2)
        .unwrap();
    f.enqueue("waiting");
    assert_eq!(origins(10), ["new", "old"]);
    assert_eq!(origins(1), ["new"]);
}

#[test]
fn origin_inventory_separates_unsigned_drafts_empty_scopes_and_damaged_payloads() {
    let f = Fixture::new();
    f.store.enqueue(job("draft", DRAFT), T0).unwrap();
    let pass = WorkerReport::DraftPassed { detail: None };
    f.submit(&f.run("a", T0), pass, T0).unwrap();
    let origins = |cap, env| f.store.canary_origin_batch(LANE, cap, env, 10).unwrap();
    assert_eq!(origins(DRAFT, "lean436"), (Vec::new(), 0));
    assert_eq!(origins(FORMAL, "lean436"), (Vec::new(), 0));

    f.enqueue("real");
    let lease = f.run("a", T0);
    f.submit(&lease, kproof(), T0).unwrap();
    f.settle(&lease, Outcome::Passed, None, T0).unwrap();
    assert_eq!(origins(FORMAL, "other"), (Vec::new(), 0));
    assert_eq!(origins("lean4:l1-glue", "lean436"), (Vec::new(), 0));
    assert_eq!(
        origins(FORMAL, "lean436"),
        (vec![payload("real", FORMAL)], 0)
    );
    let real = f.store.job(LANE, "real").unwrap().unwrap();
    assert!(f
        .store
        .canary_content_in_use(&real.request.content_sha256)
        .unwrap());
    assert!(!f.store.canary_content_in_use(&sha("unused")).unwrap());
    let file = f
        .dir
        .path()
        .join("blobs/payloads")
        .join(format!("{}.zst", real.payload_sha256));
    std::fs::write(file, b"damaged").unwrap();
    assert_eq!(origins(FORMAL, "lean436"), (Vec::new(), 1));
}
