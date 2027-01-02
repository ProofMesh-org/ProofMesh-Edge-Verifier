use super::*;

fn sibling(f: &Fixture, worker: &str) {
    let mut device = profile(worker, MemoryTier::T1_16G);
    device.member_id = "MEMBER-A".into();
    f.store.register_worker(device, T0).unwrap();
}

#[test]
fn registered_owner_controls_reclamation_and_batch_filtering_even_for_a_stale_lease_member() {
    let f = Fixture::new();
    sibling(&f, "second");
    f.store.enqueue(job("draft", DRAFT), T0).unwrap();
    let sibling_lease = f.run("second", T0);
    f.store.enqueue(job("unrelated", DRAFT), T0).unwrap();
    let unrelated = f.run("b", T0);
    give_probe(&f, "old", "a");
    let probe = run(&f, "old", "a", T0);
    f.submit(&probe, passed(), T0).unwrap();
    assert_eq!(
        f.sql()
            .execute(
                "UPDATE job_leases SET member_id='member-b' WHERE lease_id=?1",
                [&probe.lease_ref().lease_id]
            )
            .unwrap(),
        1
    );
    let saved = f
        .store
        .settle_draft_probe_status("old", T0 + 1, |p, _| p.blocked = true)
        .unwrap()
        .unwrap();
    assert!(saved.blocked && !saved.ready);
    assert_eq!(saved.updated_ms, T0 + 1);
    assert_eq!(saved, f.store.draft_progress("a").unwrap());
    let ids = f
        .store
        .draft_blocked_workers(&["a", "second", "b", "missing"])
        .unwrap();
    assert_eq!(ids, ["a".to_owned(), "second".to_owned()].into());
    stale(f.submit(&sibling_lease, passed(), T0 + 2));
    assert_eq!(
        f.submit(&unrelated, passed(), T0 + 2),
        Ok(SubmitOutcome::DraftCompleted)
    );
}

#[test]
fn generic_canary_reservations_also_honor_the_draft_capability() {
    let f = Fixture::new();
    sibling(&f, "second");
    for id in ["before", "after"] {
        let mut item = probe(id);
        item.job.schedule.canary_kind = Some("other".into());
        assert!(f.store.insert_canary(item, T0).unwrap());
    }
    assert!(f.store.assign_canary("before", "second", T0).unwrap());
    mark_ready(&f, "a", true);
    assert_eq!(
        f.store.job(LANE, "req-before").unwrap().unwrap().state,
        InternalJobState::Exhausted
    );
    assert!(!f.store.assign_canary("after", "second", T0 + 1).unwrap());
    assert!(f.store.assign_canary("after", "b", T0 + 1).unwrap());
    insert(&f, "formal");
    assert!(f.store.assign_canary("formal", "second", T0 + 1).unwrap());
}

#[test]
fn a_block_refunds_the_running_draft_but_leaves_other_work_alone() {
    let f = Fixture::new();
    sibling(&f, "second");
    mark_ready(&f, "second", false);
    let mut draft = job("draft", DRAFT);
    draft.schedule.max_attempts = 1;
    f.store.enqueue(draft, T0).unwrap();
    let old = f.run("second", T0);
    assert_eq!(f.attempts("draft"), 1);
    f.enqueue("formal");
    let formal = f.run_trusted("second", T0);
    f.store.enqueue(job("other", DRAFT), T0).unwrap();
    let other = f.run("b", T0);
    f.store.enqueue(job("offered", DRAFT), T0).unwrap();
    let offered = f.claim("second", T0);

    mark_ready(&f, "a", true);
    stale(f.store.start(&offered.lease_ref(), "second", TTL, T0 + 1));
    stale(f.submit(&old, passed(), T0 + 1));
    stale(f.store.renew(&old.lease_ref(), "second", TTL, T0 + 1));
    assert_eq!(f.attempts("offered"), 0);
    assert_eq!(f.attempts("draft"), 0);
    let replacement = f.run("c", T0 + 1);
    assert_eq!(replacement.request_id, old.request_id);
    assert_eq!((replacement.attempt, replacement.epoch), (1, old.epoch + 1));
    assert_eq!(f.claim("d", T0 + 1).request_id, offered.request_id);
    assert_eq!(
        f.submit(&replacement, passed(), T0 + 2),
        Ok(SubmitOutcome::DraftCompleted)
    );
    assert_eq!(
        f.submit(&other, passed(), T0 + 2),
        Ok(SubmitOutcome::DraftCompleted)
    );
    f.store
        .renew(&formal.lease_ref(), "second", TTL, T0 + 2)
        .unwrap();
}

#[test]
fn a_draft_submitted_before_the_block_still_replays() {
    let f = Fixture::new();
    sibling(&f, "second");
    f.store.enqueue(job("done", DRAFT), T0).unwrap();
    let lease = f.run("second", T0);
    let report = submission(&lease, passed());
    let original = f.store.submit(report.clone(), T0).unwrap();
    assert!(!original.replayed);
    assert_eq!(original.outcome, SubmitOutcome::DraftCompleted);
    let done = f.store.job_status(LANE, "done").unwrap().unwrap();

    mark_ready(&f, "a", true);
    let f = f.reopen();
    let replay = f.store.submit(report, T0 + 1).unwrap();
    assert!(replay.replayed);
    assert_eq!(replay.outcome, original.outcome);
    stale(f.submit(&lease, failed(), T0 + 1));
    assert_eq!(f.store.job_status(LANE, "done").unwrap(), Some(done));
}

#[test]
fn only_unsubmitted_probes_are_withdrawn_and_judgement_uses_local_evidence() {
    let f = Fixture::new();
    for worker in ["reserved", "claimed", "started", "submitted"] {
        sibling(&f, worker);
        give_probe(&f, worker, worker);
    }
    let claimed = claim(&f, "claimed", "claimed", T0).unwrap();
    let started = run(&f, "started", "started", T0);
    let submitted = run(&f, "submitted", "submitted", T0);
    f.submit(&submitted, passed(), T0).unwrap();
    let reports = f.store.reported_canaries(10).unwrap();
    assert_eq!(reports.len(), 1);

    mark_ready(&f, "a", true);
    stale(f.store.start(&claimed.lease_ref(), "claimed", TTL, T0 + 1));
    stale(f.submit(&started, passed(), T0 + 1));
    for worker in ["reserved", "claimed", "started"] {
        assert!(f.store.outstanding_draft_probe(worker).unwrap().is_none());
        assert!(!f.store.has_pending_draft_probe(worker).unwrap());
        let job = f
            .store
            .job(LANE, &format!("req-{worker}"))
            .unwrap()
            .unwrap();
        assert_eq!(job.state, InternalJobState::Exhausted);
    }
    let f = f.reopen();
    assert_eq!(f.store.reported_canaries(10).unwrap(), reports);
    assert!(f
        .store
        .settle_draft_probe("submitted", T0 + 2, |p, _| {
            assert!(!p.blocked);
            p.scope = SCOPE.into();
            p.positive += 1;
            p.ready = true;
        })
        .unwrap());
    let effective = f.store.draft_progress("submitted").unwrap();
    assert!(effective.blocked && !effective.ready);
    assert_eq!(effective.positive, 1);
    let local: bool = f
        .sql()
        .query_row(
            "SELECT NOT blocked AND blocked_by IS NULL AND NOT ready
             FROM draft_restrictions JOIN draft_progress USING (worker_id)
             WHERE worker_id = 'submitted'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(local);
    assert!(
        f.store
            .submit(submission(&submitted, passed()), T0 + 3)
            .unwrap()
            .replayed
    );
}

#[test]
fn reopening_reclaims_a_sibling_lease_left_by_a_legacy_block() {
    let f = Fixture::new();
    sibling(&f, "second");
    mark_ready(&f, "a", false);
    f.store.enqueue(job("old", DRAFT), T0).unwrap();
    let old = f.run("second", T0);
    // Older centers could retain a block without a source ID or scoped progress.
    f.sql()
        .execute_batch(
            "UPDATE draft_restrictions SET blocked = 1 WHERE worker_id = 'a';
             DELETE FROM draft_progress WHERE worker_id = 'a';",
        )
        .unwrap();
    let f = f.reopen();
    stale(f.submit(&old, passed(), T0 + 1));
    assert_eq!(f.attempts("old"), 0);
    let replacement = f.run("b", T0 + 1);
    let f = f.reopen();
    assert_eq!(
        f.submit(&replacement, passed(), T0 + 2),
        Ok(SubmitOutcome::DraftCompleted)
    );
}
