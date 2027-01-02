use super::*;

mod leases;
mod member_block;
mod queue;

const SCOPE: &str = "lean436:environment-1";

fn probe(id: &str) -> NewCanary {
    let mut probe = canary(id);
    probe.job.payload.request.capability = DRAFT.into();
    probe.job.schedule.canary_kind = Some("draft_probe".into());
    probe.job.schedule.max_attempts = 1;
    probe
}

fn give_probe(f: &Fixture, id: &str, worker: &str) {
    assert_eq!(f.store.insert_canary(probe(id), T0), Ok(true));
    assert!(reserve(f, id, worker, T0));
}

fn reserve(f: &Fixture, id: &str, worker: &str, now: u64) -> bool {
    let expected = f.store.draft_progress(worker).unwrap();
    f.store
        .assign_draft_probe_if_fits(id, worker, 4_096, now, Some(&expected))
        .unwrap()
}

fn passed() -> WorkerReport {
    WorkerReport::DraftPassed { detail: None }
}

#[test]
fn draft_answers_wait_for_the_judge_and_never_touch_formal_trust() {
    let mut f = Fixture::new();
    assert_eq!(f.store.draft_progress("a"), Ok(DraftProgress::default()));
    assert!(!f.sql().table_exists(None, "draft_progress").unwrap());
    assert!(!f.sql().table_exists(None, "draft_restrictions").unwrap());
    let before = f.store.worker("a").unwrap();
    for (id, report, expected) in [
        ("positive", passed(), Outcome::Passed),
        ("negative", failed(), Outcome::Failed),
    ] {
        give_probe(&f, id, "a");
        let lease = run(&f, id, "a", T0);
        assert!(matches!(
            f.store.settle_draft_probe(id, T0, |_, _| panic!()),
            Err(StoreError::VerdictNotPermitted(_))
        ));
        assert_eq!(
            f.submit(&lease, report.clone(), T0),
            Ok(SubmitOutcome::DraftCompleted)
        );
        f = f.reopen();
        let reports = f.store.reported_canaries(10).unwrap();
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].lease, lease.lease_ref());
        assert_eq!(reports[0].outcome, expected);
        assert!(f.store.pending_verifications(None, 10).unwrap().is_empty());
        assert!(matches!(
            f.store.settle_canary(id, T0, |_| panic!("wrong ledger")),
            Err(StoreError::VerdictNotPermitted(_))
        ));
        let evaluate = move |progress: &mut DraftProgress, trust: &WorkerTrust| {
            assert_eq!(trust.state, TrustState::Probation);
            progress.scope = SCOPE.to_owned();
            if expected == Outcome::Passed {
                progress.positive += 1;
            } else {
                progress.passed += 1;
            }
        };
        let results = std::thread::scope(|threads| {
            let judge = || f.store.settle_draft_probe(id, T0 + 1, evaluate).unwrap();
            let a = threads.spawn(judge);
            let b = threads.spawn(judge);
            (a.join().unwrap(), b.join().unwrap())
        });
        assert_ne!(results.0, results.1);
        assert!(
            f.store
                .submit(submission(&lease, report), T0 + 2)
                .unwrap()
                .replayed
        );
        assert!(f.store.reported_canaries(10).unwrap().is_empty());
        assert_eq!(f.store.worker("a").unwrap(), before);
        assert!(f
            .store
            .due_quarantine_reports(T0 + 1, 10)
            .unwrap()
            .is_empty());
        assert_eq!(f.store.job_status(LANE, &lease.request_id).unwrap(), None);
        let unsigned: bool = f
            .sql()
            .query_row(
                "SELECT signed_payload IS NULL AND signed_mac IS NULL
                 FROM jobs WHERE request_id = ?1",
                [&lease.request_id],
                |r| r.get(0),
            )
            .unwrap();
        assert!(unsigned);
    }
    assert_eq!(
        f.store.draft_progress("a").unwrap(),
        DraftProgress {
            scope: SCOPE.into(),
            passed: 1,
            positive: 1,
            updated_ms: T0 + 1,
            ..DraftProgress::default()
        }
    );
}

#[test]
fn wrong_capability_kind_and_panicking_judges_cannot_award_credit() {
    let f = Fixture::new();
    give(&f, "formal", "a");
    f.submit(&run(&f, "formal", "a", T0), failed(), T0).unwrap();
    let mut other = probe("other");
    other.job.schedule.canary_kind = Some("other".into());
    f.store.insert_canary(other, T0).unwrap();
    assert!(f.store.assign_canary("other", "b", T0).unwrap());
    f.submit(&run(&f, "other", "b", T0), passed(), T0).unwrap();
    for id in ["formal", "other"] {
        assert!(matches!(
            f.store.settle_draft_probe(id, T0, |_, _| panic!()),
            Err(StoreError::VerdictNotPermitted(_))
        ));
    }
    give_probe(&f, "draft", "a");
    f.submit(&run(&f, "draft", "a", T0), passed(), T0).unwrap();
    let panicked = f.store.settle_draft_probe("draft", T0, |progress, _| {
        progress.ready = true;
        panic!("aborted judge");
    });
    assert_eq!(panicked, Err(StoreError::Panicked));
    assert_eq!(f.store.draft_progress("a"), Ok(DraftProgress::default()));
    assert_eq!(f.store.reported_canaries(10).unwrap().len(), 3);
    assert!(f.store.settle_draft_probe("draft", T0, |_, _| {}).unwrap());
}

fn mark_ready(f: &Fixture, worker: &str, blocked: bool) {
    give_probe(f, worker, worker);
    f.submit(&run(f, worker, worker, T0), passed(), T0).unwrap();
    assert!(f
        .store
        .settle_draft_probe(worker, T0, move |progress, _| {
            progress.scope = SCOPE.into();
            progress.ready = true;
            progress.blocked = blocked;
        })
        .unwrap());
}

#[test]
fn quarantine_resets_scoped_evidence_and_preserves_independent_blocks() {
    let f = Fixture::new();
    for worker in ["a", "b", "c"] {
        mark_ready(&f, worker, worker == "c");
    }
    let f = f.reopen();
    let ready = f.store.draft_progress("a").unwrap();
    assert!(ready.ready && !ready.blocked);
    assert_eq!(ready.scope, SCOPE);
    let blocked = f.store.draft_progress("c").unwrap();
    assert!(blocked.blocked && !blocked.ready);
    assert_eq!(blocked.scope, SCOPE);
    f.store.quarantine_worker(order("a"), T0 + 1).unwrap();
    assert_eq!(f.store.draft_progress("a"), Ok(DraftProgress::default()));
    f.store.release_quarantine("a").unwrap();
    assert_eq!(f.store.draft_progress("a"), Ok(DraftProgress::default()));
    assert!(f.store.draft_progress("b").unwrap().ready);
    f.store.quarantine_worker(order("c"), T0 + 2).unwrap();
    f.store.release_quarantine("c").unwrap();
    let f = f.reopen();
    let restricted = f.store.draft_progress("c").unwrap();
    assert!(restricted.blocked && !restricted.ready);
    assert!(restricted.scope.is_empty());
    let cause: String = f
        .sql()
        .query_row(
            "SELECT blocked_by FROM draft_restrictions WHERE worker_id = 'c'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(cause, "c");
    assert!(f.store.insert_canary(probe("after-block"), T0).unwrap());
    assert!(!reserve(&f, "after-block", "c", T0 + TTL));
}

#[test]
fn quarantine_revokes_an_unjudged_probe() {
    let f = Fixture::new();
    give_probe(&f, "draft", "a");
    f.submit(&run(&f, "draft", "a", T0), failed(), T0).unwrap();
    f.store.quarantine_worker(order("a"), T0 + 1).unwrap();
    assert_eq!(
        f.store.settle_draft_probe("draft", T0 + 2, |_, _| panic!()),
        Ok(false)
    );
    assert_eq!(f.store.draft_progress("a"), Ok(DraftProgress::default()));
}

#[test]
fn cooldown_survives_restart_then_ends_on_a_successful_probe() {
    let mut f = Fixture::new();
    let mut now = T0;
    for (n, delay) in [30, 60, 120, 240, 480, 900, 900].into_iter().enumerate() {
        let id = format!("retry-{n}");
        assert!(f.store.insert_canary(probe(&id), now).unwrap());
        if n > 0 {
            assert!(!reserve(&f, &id, "a", now - 1));
        }
        assert!(reserve(&f, &id, "a", now));
        match n {
            1 => {
                let lease = claim(&f, &id, "a", now).unwrap();
                f.store.decline(&lease.lease_ref(), "a", None, now).unwrap();
                f.store.decline(&lease.lease_ref(), "a", None, now).unwrap();
            }
            2 => {
                run(&f, &id, "a", now);
                now += TTL;
                f.store.reap_expired(now, 10).unwrap();
            }
            3 => {
                let lease = run(&f, &id, "a", now);
                f.submit(&lease, oom(None), now).unwrap();
            }
            4 => {
                let lease = run(&f, &id, "a", now);
                f.submit(&lease, failed(), now).unwrap();
                f.store
                    .settle_draft_probe(&id, now, move |p, _| {
                        p.missed += 1;
                        p.defer(now);
                    })
                    .unwrap();
            }
            _ => {
                let lease = run(&f, &id, "a", now);
                f.submit(&lease, fault(), now).unwrap();
                f.submit(&lease, fault(), now).unwrap();
            }
        }
        assert!(f.store.reported_canaries(10).unwrap().is_empty());
        if n == 0 {
            f = f.reopen();
        }
        let progress = f.store.draft_progress("a").unwrap();
        assert_eq!(progress.consecutive_failures, n as u32 + 1);
        assert_eq!(progress.updated_ms, now);
        assert!(!progress.ready && !progress.blocked);
        now += delay * 1_000;
        assert_eq!(progress.cooldown_until_ms, now);
    }
    assert!(f.store.insert_canary(probe("next"), now).unwrap());
    assert!(reserve(&f, "next", "a", now));
    let lease = run(&f, "next", "a", now);
    f.submit(&lease, passed(), now).unwrap();
    f.store
        .settle_draft_probe("next", now, |p, _| {
            p.positive += 1;
            p.clear_cooldown();
        })
        .unwrap();
    let p = f.store.draft_progress("a").unwrap();
    assert_eq!((p.consecutive_failures, p.cooldown_until_ms), (0, 0));
    assert_eq!((p.positive, p.missed), (1, 1));
}

#[test]
fn stale_or_blocked_draft_reservations_do_not_consume_stock() {
    let f = Fixture::new();
    give_probe(&f, "old", "a");
    let stale = f.store.draft_progress("a").unwrap();
    f.submit(&run(&f, "old", "a", T0), passed(), T0).unwrap();
    f.store
        .settle_draft_probe("old", T0, |p, _| p.positive += 1)
        .unwrap();
    assert!(f.store.insert_canary(probe("next"), T0).unwrap());
    assert!(!f.store.assign_canary("next", "a", T0).unwrap());
    for expected in [None, Some(&stale)] {
        assert!(!f
            .store
            .assign_draft_probe_if_fits("next", "a", 4_096, T0, expected)
            .unwrap());
    }
    mark_ready(&f, "b", true);
    assert!(!reserve(&f, "next", "b", T0));
    for state in [TrustState::Active, TrustState::HighTrust] {
        f.store
            .update_trust("c", move |trust| trust.state = state)
            .unwrap();
        assert!(!reserve(&f, "next", "c", T0));
    }
    f.store.quarantine_worker(order("d"), T0).unwrap();
    assert!(!reserve(&f, "next", "d", T0));
    assert!(reserve(&f, "next", "a", T0));
    insert(&f, "formal");
    assert!(!reserve(&f, "formal", "a", T0));
    assert!(f.store.assign_canary("formal", "a", T0).unwrap());
}

#[test]
fn a_center_giveback_never_delays_the_worker_but_a_decline_does() {
    let f = Fixture::new();
    give_probe(&f, "held", "a");
    let first = claim(&f, "held", "a", T0).unwrap();
    f.store.give_back(&first.lease_ref(), "a", 0, T0).unwrap();
    assert_eq!(f.store.draft_progress("a"), Ok(DraftProgress::default()));
    let second = claim(&f, "held", "a", T0).unwrap();
    f.store
        .decline(&second.lease_ref(), "a", Some(100), T0)
        .unwrap();
    assert!(claim(&f, "held", "a", T0 + 29_999).is_none());
    assert!(claim(&f, "held", "a", T0 + 30_000).is_some());
}

#[test]
fn draft_storage_survives_the_legacy_008_round_trip() {
    let f = Fixture::new();
    mark_ready(&f, "a", false);
    let db = f.sql();
    drop(f.store);
    let version = |db: &rusqlite::Connection| {
        db.pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
            .unwrap()
    };
    assert_eq!(version(&db), 7);
    db.execute_batch(include_str!("../../../src/008_resource_backoff.sql"))
        .unwrap();
    db.pragma_update(None, "user_version", 8).unwrap();
    drop(db);
    let store = Store::open(f.dir.path(), StoreOptions::default()).unwrap();
    let f = Fixture { store, dir: f.dir };
    assert_eq!(version(&f.sql()), 7);
    let p = f.store.draft_progress("a").unwrap();
    assert!(p.ready && !p.blocked);
    assert_eq!(p.scope, SCOPE);
}
