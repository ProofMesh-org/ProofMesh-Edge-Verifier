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

fn signed_source(f: &Fixture, id: &str, worker: &str, author: &str, ram: u32) {
    let mut source = job(id, FORMAL);
    source.payload.request.work_id = format!("work-{id}");
    source.payload.submitter_member_id = Some(author.into());
    source.schedule.est_peak_ram_mb = ram;
    f.store.enqueue(source, T0).unwrap();
    let lease = f.run(worker, T0);
    f.submit(&lease, kproof(), T0).unwrap();
    f.settle(&lease, Outcome::Passed, None, T0).unwrap();
}

#[test]
fn formal_sources_filter_before_limiting_by_member_work_and_resources() {
    let f = Fixture::new();
    let mut sibling = profile("sibling", MemoryTier::T1_16G);
    sibling.member_id = "MEMBER-A".into();
    f.store.register_worker(sibling, T0).unwrap();
    signed_source(&f, "independent", "b", "Author", 2048);
    signed_source(&f, "executed", "sibling", "Author", 2048);
    signed_source(&f, "authored", "b", "mEmber-a", 2048);
    signed_source(&f, "heavy", "b", "Author", 4096);
    signed_source(&f, "seen", "c", "Author", 2048);
    give(&f, "seen", "sibling");
    let sources = |capability, environment| {
        f.store
            .canary_origins_for_worker(LANE, capability, environment, 1, ("a", 2048), &mut None)
            .unwrap()
            .0
    };
    assert!(sources(DRAFT, "lean436").is_empty());
    assert!(sources(FORMAL, "other").is_empty());
    assert!(sources("lean4:l1-glue", "lean436").is_empty());
    assert_eq!(
        sources(FORMAL, "lean436")[0].request.request_id,
        "independent"
    );
    f.store.update_trust("a", |t| t.canary_due = false).unwrap();
    assert!(sources(FORMAL, "lean436").is_empty());
    f.store.update_trust("a", |t| t.canary_due = true).unwrap();
    let mut small = canary("small");
    small.job.schedule.est_peak_ram_mb = 2048;
    assert!(f.store.insert_canary(small, T0).unwrap());
    assert!(sources(FORMAL, "lean436").is_empty(), "already covered");
    assert!(f.store.assign_canary("small", "a", T0).unwrap());
    assert!(sources(FORMAL, "lean436").is_empty(), "already assigned");
}

#[test]
fn formal_replacement_is_atomic_and_never_withdraws_a_concurrent_assignment() {
    let f = Fixture::new();
    signed_source(&f, "fresh", "b", "Author", 4096);
    insert(&f, "old");
    let replace = |origin: &str, sample, old: &str| {
        f.store
            .stock_formal_canary(sample, origin, Some(old), T0)
            .unwrap()
    };
    assert!(!replace("missing", canary("fresh"), "old"));
    assert!(!replace("fresh", canary("different"), "old"));
    let mut wrong = canary("fresh");
    wrong.job.payload.request.environment_id = "other".into();
    assert!(!replace("fresh", wrong, "old"));
    assert_eq!(ready(&f), ["old"]);
    assert!(f.store.assign_canary("old", "d", T0).unwrap());
    assert!(!replace("fresh", canary("fresh"), "old"));
    assert_eq!(outstanding(&f, "d").unwrap().canary_id, "old");
    insert(&f, "unused");
    assert!(replace("fresh", canary("fresh"), "unused"));
    assert_eq!(ready(&f), ["fresh"]);
    assert!(
        !f.store.assign_canary("fresh", "b", T0).unwrap(),
        "saw the original"
    );
    assert!(f.store.assign_canary("fresh", "a", T0).unwrap());
}

#[test]
fn two_devices_of_one_member_cannot_take_variants_of_the_same_formal_work() {
    let f = Fixture::new();
    let mut sibling = profile("sibling", MemoryTier::T1_16G);
    sibling.member_id = "MEMBER-A".into();
    f.store.register_worker(sibling, T0).unwrap();
    insert(&f, "first");
    let mut second = canary("second");
    second.job.payload.request.work_id = "work-first".into();
    assert!(f.store.insert_canary(second, T0).unwrap());
    let wins = std::thread::scope(|scope| {
        let first = scope.spawn(|| f.store.assign_canary("first", "a", T0).unwrap());
        let second = scope.spawn(|| f.store.assign_canary("second", "sibling", T0).unwrap());
        [first.join().unwrap(), second.join().unwrap()]
    });
    assert_ne!(wins[0], wins[1]);
    assert_eq!(ready(&f).len(), 1);
}

#[test]
fn rotation_preserves_another_waiting_members_only_usable_sample() {
    let f = Fixture::new();
    let sample = |id: &str, submitter: &str, ram| {
        let mut item = canary(id);
        item.record = format!(r#"{{"origin_request_id":"{id}"}}"#);
        item.job.payload.submitter_member_id = Some(submitter.into());
        item.job.schedule.est_peak_ram_mb = ram;
        assert!(f.store.stock_formal_canary(item, id, None, T0).unwrap());
    };
    // A has seen every job. B can take only the oldest. C can take the
    // other two. Each sample covers exactly one member, so merely counting
    // eligible members would throw away B's only option.
    signed_source(&f, "small", "a", "Member-C", 2048);
    signed_source(&f, "large", "d", "Member-A", 4096);
    signed_source(&f, "larger", "d", "Member-A", 4096);
    sample("small", "Member-C", 2048);
    sample("large", "Member-A", 4096);
    sample("larger", "Member-A", 4096);
    let waiting = vec![
        ("a".to_owned(), 4096),
        ("b".to_owned(), 2048),
        ("c".to_owned(), 4096),
    ];
    let rotate = || {
        f.store
            .formal_canary_to_rotate(LANE, FORMAL, "lean436", &waiting)
            .unwrap()
    };
    assert_eq!(rotate().as_deref(), Some("large"));
    assert!(f.store.assign_canary("large", "c", T0).unwrap());
    assert_eq!(rotate(), None, "each remaining question is a sole choice");
}

#[test]
fn retired_formal_origins_cannot_lose_the_member_exclusion() {
    let f = Fixture::new();
    signed_source(&f, "retired", "b", "Author", 4096);
    let mut sample = canary("retired");
    sample.record = r#"{"origin_request_id":"retired"}"#.into();
    assert!(f
        .store
        .stock_formal_canary(sample, "retired", None, T0)
        .unwrap());
    let present = || f.store.formal_canary_source_present("retired").unwrap();
    assert!(present());
    let reserve = |worker| {
        f.store
            .assign_formal_canary_if_fits("retired", worker, 4096, T0)
            .unwrap()
    };
    assert!(!reserve("b"));
    assert_eq!(f.store.prune_settled(T0 + 1, 10).unwrap().len(), 1);
    assert!(!present());
    assert!(!reserve("b"));
    assert!(!reserve("a"));
    signed_source(&f, "retired", "c", "Author", 4096);
    assert!(
        !present(),
        "reusing the identifier cannot restore an old sample"
    );
    assert!(!reserve("b"));
    f.store.withdraw_unused_canary("retired", T0).unwrap();
    assert!(ready(&f).is_empty());
}
