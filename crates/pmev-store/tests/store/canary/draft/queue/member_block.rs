use super::*;

fn sibling(f: &Fixture, worker: &str, now: u64) {
    let mut device = profile(worker, MemoryTier::T1_16G);
    device.member_id = "MEMBER-A".into();
    f.store.register_worker(device, now).unwrap();
}

#[test]
fn only_the_block_is_shared_even_when_a_sibling_is_judged_later() {
    let f = Fixture::new();
    sibling(&f, "slow", T0);
    sibling(&f, "late", T0);
    give_probe(&f, "miss", "slow");
    f.submit(&run(&f, "miss", "slow", T0), failed(), T0)
        .unwrap();
    assert!(f
        .store
        .settle_draft_probe("miss", T0, |p, _| {
            p.missed += 1;
            p.defer(T0);
        })
        .unwrap());
    let slow = f.store.draft_progress("slow").unwrap();
    assert_eq!((slow.missed, slow.cooldown_until_ms), (1, T0 + 30_000));
    assert_eq!(f.store.draft_progress("late"), Ok(DraftProgress::default()));
    give_probe(&f, "pass", "late");
    f.submit(&run(&f, "pass", "late", T0), passed(), T0)
        .unwrap();
    mark_ready(&f, "a", true);

    // The judge must receive local evidence, not a copy of the member block.
    assert!(f
        .store
        .settle_draft_probe("pass", T0 + 1, |p, _| {
            assert_eq!(*p, DraftProgress::default());
            p.scope = SCOPE.into();
            p.positive += 1;
        })
        .unwrap());
    let db = f.sql();
    let copies: i64 = db
        .query_row(
            "SELECT count(*) FROM draft_restrictions
             WHERE worker_id <> 'a' AND (blocked OR blocked_by IS NOT NULL)",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(copies, 0);
    // Older centers may have preserved the block without a sample identifier.
    let changed = db
        .execute(
            "UPDATE draft_restrictions SET blocked_by = NULL
             WHERE worker_id = 'a' AND blocked = 1 AND blocked_by = 'a'",
            [],
        )
        .unwrap();
    assert_eq!(changed, 1);
    drop(db);
    let f = f.reopen();
    assert_eq!(
        f.store.draft_progress("slow"),
        Ok(DraftProgress {
            blocked: true,
            ..slow
        })
    );
    assert_eq!(
        f.store.draft_progress("late"),
        Ok(DraftProgress {
            scope: SCOPE.into(),
            positive: 1,
            updated_ms: T0 + 1,
            blocked: true,
            ..DraftProgress::default()
        })
    );
}

#[test]
fn offline_block_survives_pruning_and_restart_for_new_and_qualified_devices() {
    let f = Fixture::new();
    sibling(&f, "ready", T0);
    mark_ready(&f, "ready", false);
    let qualified = f.store.draft_progress("ready").unwrap();
    assert!(qualified.ready);
    mark_ready(&f, "a", true);
    let now = T0 + 86_400_000;
    let pruned = f.store.prune_settled(now, 10).unwrap();
    assert!(pruned.iter().any(|(_, id)| id == "req-a"));
    let f = f.reopen();
    f.store.touch_worker("ready", now).unwrap();
    sibling(&f, "new", now);
    assert_eq!(f.store.worker("a").unwrap().unwrap().last_seen_at_ms, T0);
    assert!(f.store.insert_canary(probe("stock"), now).unwrap());
    f.store.enqueue(job("draft", DRAFT), now).unwrap();
    for (worker, before) in [("ready", qualified), ("new", DraftProgress::default())] {
        let exam = named_probe("stock", worker);
        assert_eq!(
            f.store.claim_draft_probe(exam.clone(), &before, now),
            Ok(None)
        );
        let current = f.store.draft_progress(worker).unwrap();
        assert_eq!(
            current,
            DraftProgress {
                blocked: true,
                ready: false,
                ..before
            }
        );
        assert!(!reserve(&f, "stock", worker, now));
        assert_eq!(f.store.claim_draft_probe(exam, &current, now), Ok(None));
        for request_id in [None, Some("draft".into())] {
            let offer = ClaimFilter {
                request_id,
                ..filter(worker)
            };
            assert!(f.store.candidates(&offer, now, 1).unwrap().is_empty());
            assert_eq!(f.store.claim(offer.clone(), now), Ok(None));
            assert_eq!(f.store.claim_and_start(offer, TTL, now), Ok(None));
        }
    }
    for (id, offer) in [("formal", filter("ready")), ("trusted", trusted("new"))] {
        f.store.enqueue(job(id, FORMAL), now).unwrap();
        let chosen = f.store.claim_and_start(offer, TTL, now).unwrap().unwrap();
        assert_eq!(chosen.lease.request_id, id);
    }
    assert!(reserve(&f, "stock", "b", now));
    assert_eq!(f.claim("b", now).request_id, "draft");

    let preserved: bool = f
        .sql()
        .query_row(
            "SELECT ready AND NOT blocked AND blocked_by IS NULL
                AND NOT EXISTS (SELECT 1 FROM draft_restrictions WHERE worker_id = 'new')
             FROM draft_progress JOIN draft_restrictions USING (worker_id)
             WHERE worker_id = 'ready'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(preserved);
}
