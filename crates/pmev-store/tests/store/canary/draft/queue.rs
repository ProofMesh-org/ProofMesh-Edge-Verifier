use super::*;

mod member_block;

fn named_probe(id: &str, worker: &str) -> ClaimFilter {
    ClaimFilter {
        request_id: Some(format!("req-{id}")),
        capabilities: vec![DRAFT.into()],
        environment_ids: vec!["lean436".into(), "other".into()],
        ..filter(worker)
    }
}

#[test]
fn misconfigured_attempt_limit_cannot_block_another_probe() {
    let f = Fixture::new();
    let mut invalid = probe("invalid");
    invalid.job.schedule.max_attempts = 3;
    assert!(f.store.insert_canary(invalid, T0).unwrap());
    assert!(!reserve(&f, "invalid", "a", T0));
    give_probe(&f, "valid", "a");
}

#[test]
fn legacy_cross_environment_reservations_can_drain_oldest_first() {
    let f = Fixture::new();
    give_probe(&f, "first", "a");
    let mut next = probe("later");
    next.job.payload.request.environment_id = "other".into();
    assert!(f.store.insert_canary(next, T0).unwrap());
    f.sql()
        .execute(
            "UPDATE canaries SET worker_id = 'a' WHERE canary_id = 'later'",
            [],
        )
        .unwrap();
    let take = |id| {
        f.store
            .claim_draft_probe(named_probe(id, "a"), &DraftProgress::default(), T0)
            .unwrap()
    };
    assert!(take("later").is_none());
    let lease = take("first").unwrap().lease;
    assert!(take("later").is_none());
    f.store.give_back(&lease.lease_ref(), "a", 0, T0).unwrap();
    assert!(f.store.withdraw_queued_probe("first", T0).unwrap());
    assert!(take("later").is_some());
}

#[test]
fn explicit_center_delay_and_worker_decline_still_gate_draft_retries() {
    let f = Fixture::new();
    give_probe(&f, "held", "a");
    let take = |now| claim(&f, "held", "a", now);
    let first = take(T0).unwrap();
    f.store
        .give_back(&first.lease_ref(), "a", 5_000, T0)
        .unwrap();
    assert_eq!(f.store.draft_progress("a"), Ok(DraftProgress::default()));
    let due = T0 + 5_000;
    assert!(take(due - 1).is_none());
    let second = take(due).unwrap();
    f.store
        .decline(&second.lease_ref(), "a", Some(0), due)
        .unwrap();
    assert_eq!(
        f.store.draft_progress("a").unwrap().cooldown_until_ms,
        due + 30_000
    );
    assert!(take(due + 29_999).is_none());
    assert!(take(due + 30_000).is_some());
}

#[test]
fn zero_delay_exemption_does_not_extend_to_other_draft_canaries() {
    let f = Fixture::new();
    let mut other = probe("other");
    other.job.schedule.canary_kind = Some("other".into());
    assert!(f.store.insert_canary(other, T0).unwrap());
    assert!(f.store.assign_canary("other", "a", T0).unwrap());
    let take = |now| claim(&f, "other", "a", now);
    let first = take(T0).unwrap();
    f.store
        .give_back(&first.lease_ref(), "a", 0, T0 + 2_000)
        .unwrap();
    assert!(take(T0 + 1_000).is_none());
    assert!(take(T0 + 2_000).is_some());
}

#[test]
fn draft_reservation_and_lease_are_atomic_across_environments() {
    let f = Fixture::new();
    let mut other = probe("other");
    other.job.payload.request.environment_id = "other".into();
    assert!(f.store.insert_canary(other, T0).unwrap());
    assert!(f.store.insert_canary(probe("one"), T0).unwrap());
    let stale_progress = DraftProgress {
        positive: 1,
        ..DraftProgress::default()
    };
    assert_eq!(
        f.store
            .claim_draft_probe(named_probe("one", "a"), &stale_progress, T0),
        Ok(None)
    );
    assert!(f.store.outstanding_draft_probe("a").unwrap().is_none());
    let expected = DraftProgress::default();
    let take = |id: &str| {
        f.store
            .claim_draft_probe(named_probe(id, "a"), &expected, T0)
            .unwrap()
    };
    let wins = std::thread::scope(|scope| {
        let a = scope.spawn(|| take("one"));
        let b = scope.spawn(|| take("other"));
        [a.join().unwrap(), b.join().unwrap()]
    });
    assert_eq!(wins.iter().flatten().count(), 1);
    let lease = wins.into_iter().flatten().next().unwrap().lease;
    let winner = f.store.outstanding_draft_probe("a").unwrap().unwrap();
    assert_eq!(winner.request_id, lease.request_id);
    assert!(f.store.has_pending_draft_probe("a").unwrap());
    let spare = if winner.canary_id == "one" {
        "other"
    } else {
        "one"
    };
    assert!(!reserve(&f, spare, "a", T0));
    assert!(!f
        .store
        .withdraw_queued_probe(&winner.canary_id, T0)
        .unwrap());
    // A center return with no delay stays immediately retryable after a rollback.
    f.store
        .give_back(&lease.lease_ref(), "a", 0, T0 + 2_000)
        .unwrap();
    assert!(!f.store.has_pending_draft_probe("a").unwrap());
    assert!(take(spare).is_none());
    let retry = take(&winner.canary_id).unwrap().lease;
    assert_eq!(retry.epoch, lease.epoch + 1);
    assert_eq!(retry.attempt, lease.attempt);
    assert_eq!(retry.acquired_at_ms, T0);
    stale(f.store.start(&lease.lease_ref(), "a", TTL, T0));
    f.store.start(&retry.lease_ref(), "a", TTL, T0).unwrap();
    assert!(f.store.has_pending_draft_probe("a").unwrap());
    f.submit(&retry, passed(), T0).unwrap();
    assert!(f.store.has_pending_draft_probe("a").unwrap());
    assert!(!f
        .store
        .withdraw_queued_probe(&winner.canary_id, T0)
        .unwrap());
    assert!(take(spare).is_none());
    assert!(f
        .store
        .settle_draft_probe(&winner.canary_id, T0, |p, _| p.positive += 1)
        .unwrap());
    assert!(!f.store.has_pending_draft_probe("a").unwrap());
    assert!(take(spare).is_none(), "stale progress snapshot");
    assert!(reserve(&f, spare, "a", T0));
    assert!(f.store.withdraw_queued_probe(spare, T0).unwrap());
    assert!(!f.store.withdraw_queued_probe(spare, T0).unwrap());
}

#[test]
fn named_claims_recheck_legacy_reservations_after_promotion_block_or_cooldown() {
    let f = Fixture::new();
    for worker in ["a", "b", "c"] {
        let first = format!("first-{worker}");
        give_probe(&f, &first, worker);
        f.submit(&run(&f, &first, worker, T0), passed(), T0)
            .unwrap();
        let mut other = probe(worker);
        other.job.payload.request.environment_id = "other".into();
        assert!(f.store.insert_canary(other, T0).unwrap());
        assert!(!reserve(&f, worker, worker, T0));
        // Older centers could have reserved a second probe in another environment.
        f.sql()
            .execute(
                "UPDATE canaries SET worker_id = ?1 WHERE canary_id = ?1",
                [worker],
            )
            .unwrap();
        f.store
            .settle_draft_probe(&first, T0, move |p, _| match worker {
                "a" => p.blocked = true,
                "b" => p.defer(T0),
                _ => (),
            })
            .unwrap();
        if worker == "c" {
            f.store
                .update_trust(worker, |trust| trust.state = TrustState::Active)
                .unwrap();
        }
        let filter = named_probe(worker, worker);
        let progress = f.store.draft_progress(worker).unwrap();
        assert_eq!(
            f.store.claim_draft_probe(filter.clone(), &progress, T0 + 1),
            Ok(None)
        );
        assert_eq!(f.store.claim(filter.clone(), T0 + 1), Ok(None));
        assert_eq!(
            f.store.claim_and_start(filter.clone(), TTL, T0 + 1),
            Ok(None)
        );
        assert_eq!(
            f.store.claim(filter, T0 + 30_000).unwrap().is_some(),
            worker == "b"
        );
    }
}

#[test]
fn unavailable_checkers_do_not_fill_the_judgement_page() {
    let f = Fixture::new();
    for i in 0..256 {
        let id = format!("old-{i}");
        f.store
            .register_worker(profile(&id, MemoryTier::T1_16G), T0)
            .unwrap();
        give(&f, &id, &id);
        let lease = run(&f, &id, &id, T0);
        f.submit(&lease, failed(), T0).unwrap();
    }
    let mut new = probe("new");
    new.job.payload.request.environment_id = "other".into();
    assert!(f.store.insert_canary(new, T0).unwrap());
    assert!(reserve(&f, "new", "a", T0));
    let mut named = filter("a");
    named.environment_ids = vec!["other".into()];
    named.request_id = Some("req-new".into());
    let lease = f
        .store
        .claim_and_start(named, TTL, T0)
        .unwrap()
        .unwrap()
        .lease;
    f.submit(&lease, passed(), T0 + 1).unwrap();
    let f = f.reopen();
    assert!(f
        .store
        .reported_canaries_for(&[], 256, 0)
        .unwrap()
        .is_empty());
    let reports = f
        .store
        .reported_canaries_for(&["other".into()], 256, 0)
        .unwrap();
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].canary_id, "new");
    assert_eq!(reports[0].environment_id, "other");
    assert!(reports[0].is_draft_probe);
    assert_eq!(reports[0].submitted_at_ms, T0 + 1);
    assert_eq!(reports[0].lease_issued_at_ms, T0);
    assert_eq!(
        f.store.pending_canary_counts().unwrap(),
        [("lean436".into(), 256), ("other".into(), 1)]
    );
    let both = ["other".into(), "lean436".into()];
    assert_eq!(
        f.store.reported_canaries_for(&both, 2, 0).unwrap()[1],
        reports[0]
    );
    assert!(f
        .store
        .settle_draft_probe("new", T0 + 2, |p, _| p.positive += 1)
        .unwrap());
    let f = f.reopen();
    let old = f.store.reported_canaries_for(&both, 256, 0).unwrap();
    assert_eq!(old.len(), 256);
    for report in old {
        assert!(!report.is_draft_probe);
        assert!(f
            .store
            .settle_canary(&report.canary_id, T0 + 3, |t| {
                t.canary_passed += 1;
                None
            })
            .unwrap());
        assert_eq!(
            f.store
                .settle_canary(&report.canary_id, T0 + 3, |_| panic!()),
            Ok(false)
        );
    }
    assert!(f.store.reported_canaries(1).unwrap().is_empty());
    assert!(f.store.pending_canary_counts().unwrap().is_empty());
    assert_eq!(f.store.draft_progress("a").unwrap().positive, 1);
}

#[test]
fn pages_interleave_assessments_and_rotate_stuck_reports_without_duplicates() {
    let f = Fixture::new();
    for (worker, delay) in [("a", 1), ("b", 0), ("c", 1)] {
        give(&f, worker, worker);
        f.submit(&run(&f, worker, worker, T0), failed(), T0 + delay)
            .unwrap();
    }
    give_probe(&f, "d", "d");
    f.submit(&run(&f, "d", "d", T0), passed(), T0 + 2).unwrap();
    let page = |limit, cursor| {
        f.store
            .reported_canaries_for(&["lean436".into()], limit, cursor)
            .unwrap()
            .into_iter()
            .map(|r| r.canary_id)
            .collect::<Vec<_>>()
    };
    assert_eq!(page(2, 0), ["b", "d"]);
    assert_eq!(page(2, 2), ["a", "c"]);
    assert_eq!(page(10, 7), ["c", "b", "d", "a"]);
    assert!(page(0, 0).is_empty());
}

#[test]
fn draft_stock_filters_polarity_and_budget_before_the_limit() {
    let f = Fixture::new();
    let add = |id: &str, record: &str, memory_mb| {
        let mut sample = probe(id);
        sample.record = record.into();
        sample.job.schedule.est_peak_ram_mb = memory_mb;
        assert!(f.store.insert_canary(sample, T0).unwrap());
    };
    let positive = r#"{"rejection":null}"#;
    add("control", positive, 2_048);
    for i in 0..8 {
        add(&format!("negative-{i}"), r#"{"rejection":{}}"#, 2_048);
    }
    add("broken", "not JSON", 2_048);
    add("other", "{}", 2_048);
    add("large", positive, 4_096);
    let stock = |neg| {
        f.store
            .ready_draft_probes(LANE, "lean436", 2_048, neg, 1)
            .unwrap()
    };
    assert_eq!(stock(false)[0].canary_id, "control");
    assert_eq!(stock(true)[0].canary_id, "negative-7");
    assert!(reserve(&f, "control", "a", T0));
    assert!(stock(false).is_empty());
}
