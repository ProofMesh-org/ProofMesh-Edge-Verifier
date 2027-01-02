use super::*;

#[test]
fn center_returns_postponements_and_withdrawals_never_count_as_worker_faults() {
    let f = Fixture::with(StoreOptions {
        max_transient_failures: 2,
        ..StoreOptions::default()
    });
    for worker in ["a", "b", "c", "d"] {
        give_probe(&f, worker, worker);
    }

    let returned = claim(&f, "a", "a", T0).unwrap().lease_ref();
    f.store.give_back(&returned, "a", 0, T0).unwrap();
    f.store.give_back(&returned, "a", 0, T0).unwrap();

    let postponed = claim(&f, "b", "b", T0).unwrap().lease_ref();
    for _ in 0..2 {
        assert_eq!(
            f.store.postpone(&postponed, "b", 10, T0),
            Ok(Postponed::Again { count: 1 })
        );
    }
    assert!(claim(&f, "b", "b", T0 + 9).is_none());
    let last = claim(&f, "b", "b", T0 + 10).unwrap().lease_ref();
    for _ in 0..2 {
        assert_eq!(
            f.store.postpone(&last, "b", 10, T0 + 10),
            Ok(Postponed::Isolated)
        );
    }
    assert_eq!(f.store.isolated_count(), Ok(0));

    let bad = claim(&f, "c", "c", T0).unwrap().lease_ref();
    let withdraw = || {
        f.store
            .abandon(&bad, "c", FailureClass::Environment, "bad sample", T0)
    };
    assert_eq!(withdraw(), Ok(SubmitOutcome::DraftCompleted));
    assert!(withdraw().is_err());
    let faulty = run(&f, "d", "d", T0);
    f.submit(&faulty, fault(), T0).unwrap();
    let f = f.reopen();
    // The job is now terminal and the new center uses a different limit.
    // Both old leases must return their own original postponement.
    assert_eq!(
        f.store.postpone(&postponed, "b", 10, T0 + TTL),
        Ok(Postponed::Again { count: 1 })
    );
    assert_eq!(
        f.store.postpone(&last, "b", 10, T0 + TTL),
        Ok(Postponed::Isolated)
    );
    for worker in ["a", "b", "c"] {
        assert_eq!(f.store.draft_progress(worker), Ok(DraftProgress::default()));
        assert_eq!(f.attempts(&format!("req-{worker}")), 0);
    }
    for lease in [returned, postponed, last, bad] {
        let neutral: bool = f
            .sql()
            .query_row(
                "SELECT given_back AND NOT fault AND NOT hoarded AND started_at_ms IS NULL
             FROM job_leases WHERE lease_id = ?1",
                [&lease.lease_id],
                |r| r.get(0),
            )
            .unwrap();
        assert!(neutral);
    }
    assert!(claim(&f, "a", "a", T0 + TTL).is_some());
    for worker in ["b", "c"] {
        assert!(claim(&f, worker, worker, T0 + TTL).is_none());
        give_probe(&f, &format!("fresh-{worker}"), worker);
    }
    assert!(
        f.store
            .submit(submission(&faulty, fault()), T0 + TTL)
            .unwrap()
            .replayed
    );
    let p = f.store.draft_progress("d").unwrap();
    assert_eq!(
        (p.consecutive_failures, p.cooldown_until_ms),
        (1, T0 + 30_000)
    );
}

#[test]
fn center_discard_of_an_invalid_started_sample_is_neutral_but_cannot_erase_a_report() {
    let f = Fixture::new();
    for worker in ["a", "b"] {
        give_probe(&f, worker, worker);
        let lease = run(&f, worker, worker, T0);
        if worker == "b" {
            f.submit(&lease, passed(), T0).unwrap();
        }
        let result = f.store.abandon(
            &lease.lease_ref(),
            worker,
            FailureClass::Environment,
            "invalid sample",
            T0 + 1,
        );
        if worker == "a" {
            assert_eq!(result, Ok(SubmitOutcome::DraftCompleted));
            stale(f.submit(&lease, fault(), T0 + 2));
            assert!(f.store.outstanding_draft_probe(worker).unwrap().is_none());
            assert!(!f.store.has_pending_draft_probe(worker).unwrap());
        } else {
            assert!(matches!(result, Err(StoreError::VerdictNotPermitted(_))));
            assert!(f.store.has_pending_draft_probe(worker).unwrap());
        }
        assert_eq!(f.store.draft_progress(worker), Ok(DraftProgress::default()));
    }
}

#[test]
fn decline_expiry_and_lost_replies_recover_once_across_restarts() {
    let f = Fixture::new();
    give_probe(&f, "retry", "a");
    let first = claim(&f, "retry", "a", T0).unwrap().lease_ref();
    f.store.decline(&first, "a", Some(TTL), T0).unwrap();
    let f = f.reopen();
    f.store.decline(&first, "a", Some(TTL), T0 + 1).unwrap();
    let p = f.store.draft_progress("a").unwrap();
    assert_eq!(
        (p.consecutive_failures, p.cooldown_until_ms),
        (1, T0 + 30_000)
    );
    assert!(claim(&f, "retry", "a", T0 + TTL - 1).is_none());
    let second = claim(&f, "retry", "a", T0 + TTL).unwrap();
    assert_eq!(second.epoch, first.epoch + 1);
    let expired = second.expires_at_ms;
    stale(f.store.start(&second.lease_ref(), "a", TTL, expired));
    f.store.reap_expired(expired, 10).unwrap();
    let f = f.reopen();
    f.store.reap_expired(expired + 1, 10).unwrap();
    let p = f.store.draft_progress("a").unwrap();
    assert_eq!(
        (p.consecutive_failures, p.cooldown_until_ms),
        (2, expired + 60_000)
    );
    let resume = expired + StoreOptions::default().member_backoff_ms;
    assert!(claim(&f, "retry", "a", resume - 1).is_none());
    assert!(claim(&f, "retry", "b", resume).is_none());
    let third = run(&f, "retry", "a", resume);
    assert_eq!((third.epoch, third.attempt), (second.epoch + 1, 1));

    let lost = resume + TTL;
    stale(f.submit(&third, passed(), lost));
    f.store.reap_expired(lost, 10).unwrap();
    let f = f.reopen();
    f.store.reap_expired(lost + 1, 10).unwrap();
    stale(f.submit(&third, passed(), lost + 1));
    assert!(claim(&f, "retry", "a", lost + 600_000).is_none());
    let p = f.store.draft_progress("a").unwrap();
    let next = lost + 120_000;
    assert_eq!((p.consecutive_failures, p.cooldown_until_ms), (3, next));
    assert!(f.store.insert_canary(probe("new"), lost).unwrap());
    assert!(!reserve(&f, "new", "a", next - 1));
    assert!(reserve(&f, "new", "a", next));
    let lease = run(&f, "new", "a", next);
    let original = f.store.submit(submission(&lease, passed()), next).unwrap();
    assert!(!original.replayed);
    let f = f.reopen();
    f.store.reap_expired(next + TTL, 10).unwrap();
    let reply = f
        .store
        .submit(submission(&lease, passed()), next + TTL)
        .unwrap();
    assert!(reply.replayed);
    assert_eq!(reply.outcome, original.outcome);
    stale(f.submit(&lease, failed(), next + TTL));
    assert_eq!(
        f.store.reported_canaries(1).unwrap()[0].submitted_at_ms,
        next
    );
    assert!(f
        .store
        .settle_draft_probe("new", next + TTL, |p, _| {
            p.positive += 1;
            p.clear_cooldown();
        })
        .unwrap());
    let f = f.reopen();
    assert_eq!(
        f.store
            .settle_draft_probe("new", next + TTL, |_, _| panic!()),
        Ok(false)
    );
    assert!(
        f.store
            .submit(submission(&lease, passed()), next + TTL)
            .unwrap()
            .replayed
    );
    let p = f.store.draft_progress("a").unwrap();
    assert_eq!(
        (p.positive, p.consecutive_failures, p.cooldown_until_ms),
        (1, 0, 0)
    );
}

#[test]
fn a_formal_quarantine_does_not_erase_an_existing_cooldown() {
    let f = Fixture::new();
    give_probe(&f, "fault", "a");
    f.submit(&run(&f, "fault", "a", T0), fault(), T0).unwrap();
    f.store.quarantine_worker(order("a"), T0 + 1).unwrap();
    f.store.release_quarantine("a").unwrap();
    let f = f.reopen();
    let p = f.store.draft_progress("a").unwrap();
    assert_eq!(
        (p.consecutive_failures, p.cooldown_until_ms),
        (1, T0 + 30_000)
    );
    assert!(f.store.insert_canary(probe("after"), T0 + 1).unwrap());
    assert!(!reserve(&f, "after", "a", T0 + 29_999));
    assert!(reserve(&f, "after", "a", T0 + 30_000));
}
