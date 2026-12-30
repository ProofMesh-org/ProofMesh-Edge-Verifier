#[test]
fn waiting_jobs_page_in_dispatch_order_without_canaries() {
    let f = Fixture::new();
    let mut expected = Vec::new();
    // Equal priorities and times included, on several capabilities and tiers.
    for (id, priority, at, capability, tier) in [
        ("p9-late", 9, 5, DRAFT, T3),
        ("p9-later", 9, 5, FORMAL, T1),
        ("p255", 255, 9, FORMAL, T1),
        ("p0-first", 0, 0, FORMAL, T2),
        ("p0-second", 0, 0, DRAFT, T1),
        ("p9-early", 9, 1, FORMAL, T2),
    ] {
        let mut new = job(id, capability);
        new.schedule.priority = priority;
        new.schedule.min_memory_tier = tier;
        f.store.enqueue(new, T0 + at).unwrap();
        expected.push((std::cmp::Reverse(priority), at, expected.len(), id));
    }
    let mut other = job("other-lane", FORMAL);
    other.lane_id = "l2".into();
    f.store.enqueue(other, T0).unwrap();
    let mut hidden = job("hidden", FORMAL);
    hidden.schedule.canary_kind = Some("false_statement".into());
    let hidden = NewCanary {
        canary_id: "c".into(),
        record: "record".into(),
        job: hidden,
    };
    assert_eq!(f.store.insert_canary(hidden, T0), Ok(true));
    expected.sort();
    for page in 1..=7 {
        let mut seen = Vec::new();
        let mut after = None;
        loop {
            let jobs = f.store.waiting_jobs(LANE, after, page, T0 + 9).unwrap();
            assert_eq!(jobs.len(), (page as usize).min(expected.len() - seen.len()));
            let Some(last) = jobs.last() else { break };
            after = Some(last.cursor);
            seen.extend(jobs.into_iter().map(|j| j.request_id));
        }
        let ids: Vec<_> = expected.iter().map(|e| e.3).collect();
        assert_eq!(seen, ids, "page size {page}");
    }
}

#[test]
fn waiting_jobs_say_who_may_not_run_them() {
    let f = Fixture::new();
    f.enqueue("r");
    let lease = f.run("a", T0);
    assert_eq!(waiting(&f, T0), [], "leased");
    f.submit(&lease, failed(), T0).unwrap();
    let lease = f.run("b", T0);
    f.submit(&lease, fault(), T0).unwrap();
    let lease = f.run("c", T0);
    f.submit(&lease, report(T1, false, true, "s"), T0).unwrap();
    let jobs = waiting(&f, T0);
    assert_eq!(jobs.len(), 1);
    let job = &jobs[0];
    assert_eq!(job.submitter_member_id.as_deref(), Some("Author"));
    assert_eq!(job.excluded_members, ["member-c"]);
    let mut spent = job.spent_members.clone();
    spent.sort();
    assert_eq!(spent, ["member-a", "member-b"], "b may come back later");
    assert_eq!(job.backing_off, ["c"]);
    let job = &waiting(&f, T0 + 10 * TTL)[0];
    assert_eq!(job.spent_members, ["member-a"]);
    assert!(job.backing_off.is_empty());
}

#[test]
fn waiting_history_stays_with_each_job_across_cursor_ranges() {
    let f = Fixture::with(StoreOptions {
        retry_backoff_ms: 10,
        member_backoff_ms: 10,
        max_transient_failures: 1,
        ..StoreOptions::default()
    });
    // Deliberately put the lowest priority first in job_id order.
    for (id, priority, at) in [
        ("low", 0, 0),
        ("head", 255, 1),
        ("isolated", 255, 1),
        ("tied", 255, 1),
        ("later", 255, 2),
    ] {
        let mut new = job(id, FORMAL);
        new.schedule.priority = priority;
        f.store.enqueue(new, T0 + at).unwrap();
    }
    let now = T0 + 2;
    let first = f.store.waiting_jobs(LANE, None, 1, now).unwrap();
    assert_eq!(first[0].request_id, "head");
    let after = Some(first[0].cursor);
    assert_eq!(f.store.waiting_jobs(LANE, after, 0, now), Ok(vec![]));

    // The cursor remains valid even if another worker takes that job.
    assert_eq!(f.claim("d", now).request_id, "head");
    let isolated = f.claim("b", now);
    assert_eq!(isolated.request_id, "isolated");
    assert_eq!(
        f.store.postpone(&isolated.lease_ref(), "b", 1, now),
        Ok(Postponed::Isolated)
    );
    let submit = |worker: &str, id: &str, report| {
        let mut wants = filter(worker);
        wants.request_id = Some(id.into());
        let lease = f.store.claim(wants, now).unwrap().unwrap().lease;
        f.store.start(&lease.lease_ref(), worker, TTL, now).unwrap();
        f.submit(&lease, report, now).unwrap();
    };
    for id in ["low", "tied"] {
        submit("a", id, report(T1, false, true, "s"));
    }
    submit("b", "later", fault());
    submit("c", "tied", failed());

    for elapsed in [9, 10] {
        let page = f.store.waiting_jobs(LANE, after, 3, now + elapsed).unwrap();
        let ids: Vec<_> = page.iter().map(|j| j.request_id.as_str()).collect();
        assert_eq!(ids, ["tied", "later", "low"]);
        for job in [&page[0], &page[2]] {
            assert_eq!(job.excluded_members, ["member-a"]);
            if elapsed < 10 {
                assert_eq!(job.backing_off, ["a"]);
            } else {
                assert!(job.backing_off.is_empty());
            }
        }
        assert_eq!(page[0].spent_members, ["member-c"]);
        assert!(page[2].spent_members.is_empty());
        assert!(page[1].excluded_members.is_empty());
        assert!(page[1].backing_off.is_empty());
        if elapsed < 10 {
            assert_eq!(page[1].spent_members, ["member-b"]);
        } else {
            assert!(page[1].spent_members.is_empty());
        }
    }
}

#[test]
fn scheduler_snapshot_uses_live_allocations_and_schema_seven() {
    let f = Fixture::new();
    let mut short = job("short", FORMAL);
    short.schedule.timeout_secs = 30;
    f.store.enqueue(short, T0).unwrap();
    let page = waiting(&f, T0);
    assert_eq!(page[0].timeout_secs, 30);
    let cursor = page[0].cursor;
    assert_eq!(f.store.waiting_reserved(LANE, &[cursor], T0).unwrap(), page);
    assert!(f
        .store
        .waiting_reserved("other", &[cursor], T0)
        .unwrap()
        .is_empty());
    let lease = f.run("a", T0 + 100);
    assert!(f
        .store
        .waiting_reserved(LANE, &[cursor], T0 + 101)
        .unwrap()
        .is_empty());
    f.enqueue("long");
    let long = f.claim("b", T0 + 200);
    let active = f.store.active_allocations(T0 + 201).unwrap();
    assert_eq!(active.len(), 2);
    assert_eq!(
        active[0],
        ActiveAllocation {
            worker_id: "a".into(),
            memory_cap_mb: 4096,
            release_ms: lease.expires_at_ms,
            submitter_member_id: Some("Author".into()),
            canary: false,
        }
    );
    assert_eq!(active[1].release_ms, long.acquired_at_ms + 180_000);
    assert!(active[1].release_ms > long.expires_at_ms);
    f.store
        .give_back(&long.lease_ref(), "b", 0, T0 + 300)
        .unwrap();
    assert_eq!(f.store.active_allocations(T0 + 301).unwrap().len(), 1);
    assert!(f
        .store
        .active_allocations(lease.expires_at_ms)
        .unwrap()
        .is_empty());
    let version: i64 = f
        .sql()
        .pragma_query_value(None, "user_version", |r| r.get(0))
        .unwrap();
    assert_eq!(version, 7);
}
