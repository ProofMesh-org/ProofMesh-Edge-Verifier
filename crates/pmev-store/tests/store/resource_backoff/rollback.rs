#[test]
fn rollback_preserves_both_trusted_runs_until_the_fresh_jobs_wait_expires() {
    let f = confirmed();
    let initial = f.store.job_status(LANE, "initial").unwrap().unwrap();
    let history = f.store.lease_history(LANE, "initial").unwrap();
    assert!(initial.view.signed.is_some());
    assert_eq!(history.len(), 2);

    // Even at the repeat's queue-age limit, both original releases and the
    // settlement are still in the future according to the rolled-back clock.
    let now = T0 - WINDOW - 1;
    f.store.enqueue(same("repeat"), now).unwrap();
    let check_wait = |f: &Fixture, at| {
        let mut page = f.store.waiting_jobs(LANE, None, 10, at).unwrap();
        f.store
            .mark_resource_backoffs(&mut page, &[("c", 4096), ("d", 4096)], at)
            .unwrap();
        assert_eq!(page.len(), 1);
        assert_eq!(page[0].backing_off, ["c", "d"]);
        assert!(!eligible(f, "repeat", trusted("a"), at));
        assert!(f.try_claim("d", at).is_none());
        let mut named = filter("c");
        named.request_id = Some("repeat".into());
        assert!(f.store.claim_with_slots(named, 1, at).unwrap().is_none());
        assert!(f
            .store
            .claim_and_start(trusted("b"), TTL, at)
            .unwrap()
            .is_none());

        let view = f.store.job_status(LANE, "repeat").unwrap().unwrap().view;
        assert_eq!((view.attempts, view.signed), (0, None));
        assert!(f.store.lease_history(LANE, "repeat").unwrap().is_empty());
        assert_eq!(f.store.job_status(LANE, "initial").unwrap().unwrap(), initial);
        assert_eq!(f.store.lease_history(LANE, "initial").unwrap(), history);
    };
    check_wait(&f, now);
    let f = f.reopen();
    check_wait(&f, now + 1);
    f.store.enqueue(job("unrelated", FORMAL), now + 2).unwrap();
    let other = f.claim("c", now + 2);
    assert_eq!(other.request_id, "unrelated");
    assert_eq!(other.acquired_at_ms, now + 2);

    let release = now + WINDOW;
    check_wait(&f, release - 1);
    let next = f.run_trusted("a", release);
    assert_eq!((&*next.request_id, next.attempt), ("repeat", 1));
    assert_eq!(next.acquired_at_ms, release);
}

#[test]
fn rollback_preview_shares_only_the_same_fresh_scope_and_budget() {
    let f = confirmed();
    let now = T0 - 100;
    let mut longer = same("longer");
    longer.schedule.timeout_secs += 1;
    let mut manifest = same("manifest");
    manifest.payload.request.manifest_version = "2".into();
    f.store.enqueue(same("aged"), now - WINDOW).unwrap();
    for j in [same("first"), longer, manifest, same("second")] {
        f.store.enqueue(j, now).unwrap();
    }
    let mut page = f.store.waiting_jobs(LANE, None, 10, now).unwrap();
    assert_eq!(page.len(), 5);
    for job in &mut page {
        job.backing_off.push(job.request_id.clone());
    }
    f.store.mark_resource_backoffs(&mut page, &[("c", 4096), ("d", 4097)], now).unwrap();
    for job in page {
        let id = job.request_id.as_str();
        let blocked = matches!(id, "first" | "second");
        assert_eq!(job.backing_off[0], id);
        assert_eq!(&job.backing_off[1..], if blocked { &["c"][..] } else { &[] });
        assert_eq!(eligible(&f, id, trusted("c"), now), !blocked, "{id}");
    }
}
