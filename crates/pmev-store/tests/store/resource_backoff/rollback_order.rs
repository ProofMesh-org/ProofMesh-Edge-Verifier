use super::*;

fn pending_limit(f: &Fixture, worker: &str) -> JobLease {
    let mut j = same(worker);
    j.schedule.max_attempts = 1;
    f.store.enqueue(j, T0).unwrap();
    let lease = f.run_trusted(worker, T0);
    assert_eq!(f.submit(&lease, limited(), T0).unwrap(), END);
    lease
}

fn pending_verdict(f: &Fixture, outcome: Outcome) -> JobLease {
    // A signed verdict counts even on another build with a smaller budget.
    f.store
        .touch_worker_with_version("d", Some("0.4.1"), T0, 0)
        .unwrap();
    let mut j = same("verdict");
    j.schedule.timeout_secs -= 1;
    f.store.enqueue(j, T0).unwrap();
    let report = if outcome == Outcome::Failed {
        let first = f.run("c", T0);
        assert_eq!(
            f.submit(&first, failed(), T0).unwrap(),
            SubmitOutcome::AwaitingConfirmation
        );
        failed()
    } else {
        kproof()
    };
    let lease = f.run("d", T0);
    f.submit(&lease, report, T0).unwrap();
    lease
}

#[test]
fn a_later_verdict_breaks_the_streak_despite_rollback_or_tied_timestamps() {
    for (outcome, class, at) in [
        (Outcome::Passed, None, T0 + 10),
        (Outcome::Failed, Some(FailureClass::ProofRejected), T0 + 10),
        (Outcome::Passed, None, T0 + 30),
    ] {
        let f = Fixture::new();
        let verdict = pending_verdict(&f, outcome);
        let a = pending_limit(&f, "a");
        let b = pending_limit(&f, "b");
        let c = pending_limit(&f, "c");
        f.store.enqueue(same("repeat"), T0).unwrap();
        settle_limit(&f, &b, T0 + 30);
        settle_limit(&f, &a, T0 + 30);
        assert!(!eligible(&f, "repeat", trusted("a"), T0 + 30));

        f.settle(&verdict, outcome, class, at).unwrap();
        assert!(eligible(&f, "repeat", trusted("a"), at));
        // The verdict ages out first after a rollback. Never let the old
        // limits reappear, even for a new job without a queue-age exemption.
        let boundary = at + WINDOW;
        f.store.enqueue(same("fresh"), boundary - 1).unwrap();
        for t in [boundary - 1, boundary, boundary + 1] {
            assert!(eligible(&f, "fresh", trusted("a"), t));
        }
        // Only one limit is newer, even once the clock catches up.
        settle_limit(&f, &c, at);
        assert_eq!(f.claim("a", T0 + 31).request_id, "repeat");
    }
}

#[test]
fn two_later_limits_still_count_despite_rollback_or_tied_timestamps() {
    for at in [T0 + 10, T0 + 30] {
        let f = Fixture::new();
        let a = pending_limit(&f, "a");
        let b = pending_limit(&f, "b");
        let verdict = pending_verdict(&f, Outcome::Passed);
        f.settle(&verdict, Outcome::Passed, None, T0 + 30).unwrap();
        settle_limit(&f, &b, at);
        settle_limit(&f, &a, at);
        f.store.enqueue(same("repeat"), at).unwrap();
        assert!(!eligible(&f, "repeat", trusted("c"), at));
        assert!(f.try_claim("c", T0 + 31).is_none());
    }
}
