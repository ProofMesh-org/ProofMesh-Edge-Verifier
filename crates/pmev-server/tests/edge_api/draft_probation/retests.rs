use super::*;

#[tokio::test]
async fn a_whole_machine_reservation_cannot_deadlock_a_draft_only_renewal() {
    let rig = fresh().await;
    let node = rig.stranger(1, "draft_verifier");
    qualify(&node).await;
    let report = CapacityReport {
        configured_slots: 2,
        effective_slots: 2,
        available_slots: 2,
        ..capacity()
    };
    advertise(&node, &report).await;
    let split = || {
        let mut request = claim_request(&node.worker_id, 2, DRAFT_CAPABILITY);
        request.free_ram_mb = 6_000;
        node.post(PATH_CLAIM)
            .header("content-type", "application/json")
            .header(HEADER_MEMORY_CLASS, MemoryClass::Split.header())
            .body(request.encode().unwrap())
            .send()
    };
    let queue = |id, mb| {
        rig.enqueue_as(
            lean_payload(id, DRAFT_CAPABILITY, GOOD),
            JobSchedule {
                est_peak_ram_mb: mb,
                ..JobSchedule::default()
            },
        );
    };

    // The split offer fits 3072 MiB. The larger draft must wait for the
    // running lease to drain, while the worker retains its original profile.
    queue("running", 3_072);
    let reply = split().await.unwrap();
    assert_eq!(reply.status(), 200);
    let lease = lease_of(&ClaimAssignment::decode(&reply.bytes().await.unwrap()).unwrap());
    assert_eq!(rig.behind(&lease), ("running".into(), false));
    assert_eq!(node.start(&lease).await.0, 200);
    queue("head", 6_144);
    assert_eq!(split().await.unwrap().status(), 204);
    assert!(rig
        .rendered()
        .contains("pmev_scheduler_backfill_reservations_total 1\n"));
    assert_eq!(node.submit(&lease, pass(), &[]).await.0, 200);
    make_due(&node);

    // Only a successful retest restores business eligibility. A stale
    // reservation for the head would prevent that retest forever.
    retest(&node).await;
    finish_draft(&node, "head").await;
}

fn progress(node: &Node<'_>) -> pmev_store::DraftProgress {
    node.rig.store.draft_progress(&node.worker_id).unwrap()
}

// Advance just this worker's next due time in the temporary database.
// All sample creation, replies and verdicts go through the listener.
fn make_due(node: &Node<'_>) {
    let db = rusqlite::Connection::open_with_flags(
        node.rig.dir.path().join("store/pmev.sqlite3"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE,
    )
    .unwrap();
    let changed = db
        .execute(
            "UPDATE draft_restrictions SET retest_due_ms = 1 WHERE worker_id = ?1",
            [&node.worker_id],
        )
        .unwrap();
    assert_eq!(changed, 1);
}

async fn retest(node: &Node<'_>) {
    let before = progress(node);
    assert!(before.retest_due_ms <= now_ms());
    let (lease, negative) = next(node).await;
    assert!(negative);
    answer(node, &lease, failed("type mismatch")).await;
    let pending = progress(node);
    assert!(!pending.ready && pending.retest_positive_pending && !pending.retest_negative_pending);
    let (lease, negative) = next(node).await;
    assert!(!negative);
    answer(node, &lease, pass()).await;
    let p = progress(node);
    assert!(p.ready && !p.retest_positive_pending && !p.retest_negative_pending);
    assert_eq!(
        (p.passed, p.positive),
        (before.passed + 1, before.positive + 1)
    );
    assert!(p.retest_due_ms > now_ms());
    assert!((1..=10).contains(&p.jobs_remaining));
}

#[tokio::test]
async fn two_idle_renewals_and_business_countdown_do_not_promote_formal_trust() {
    let rig = fresh().await;
    let node = rig.stranger(1, "draft_verifier");
    qualify(&node).await;
    for _ in 0..2 {
        make_due(&node);
        retest(&node).await;
    }
    // Use the actual persisted draw. A duplicate submit must not count twice.
    let count = progress(&node).jobs_remaining;
    for left in (0..count).rev() {
        complete_draft(&node, &format!("draft-{left}")).await;
        assert_eq!(progress(&node).jobs_remaining, left);
    }
    draft(&rig, "held");
    retest(&node).await;
    finish_draft(&node, "held").await;
    assert!(rig
        .rendered()
        .contains("pmev_draft_probes_promoted_total 1\n"));
    let worker = rig.store.worker(&node.worker_id).unwrap().unwrap();
    assert_eq!(worker.trust_state, TrustState::Probation);
    assert!(worker.canary_due && worker.canary_passed == 0);
}

#[tokio::test]
async fn restarting_between_controls_cannot_skip_the_remaining_positive() {
    let rig = fresh().await;
    let dir = rig.dir.clone();
    let node = rig.stranger(1, "draft_verifier");
    qualify(&node).await;
    make_due(&node);
    let (lease, negative) = next(&node).await;
    assert!(negative);
    answer(&node, &lease, failed("type mismatch")).await;
    assert!(progress(&node).retest_positive_pending);
    rig.shutdown().await;

    let rig = rig_in(dir, with_checker(), |c| c.draft_probation = true).await;
    let node = rig.stranger(1, "draft_verifier");
    draft(&rig, "new-job");
    // The profile and exam survived restart. The capacity report did not.
    assert_eq!(node.claim_for(1, DRAFT_CAPABILITY).await.0, 204);
    advertise(&node, &capacity()).await;
    let (lease, negative) = next(&node).await;
    assert!(!negative);
    // A positive control has no rejection record. The sample's original
    // scope must still protect it from being credited or penalized by v2.
    let before = progress(&node);
    let result = failed("rejected a good proof");
    rig.canaries.attach(ENVIRONMENT, Box::new(Checker("v2")));
    let reply = node.submit(&lease, result.clone(), &[]).await;
    assert_eq!(reply.0, 200, "{:?}", code(&reply));
    assert_ne!(judge_peer(&rig, 2).await, before.scope);
    assert_eq!(node.claim_for(1, DRAFT_CAPABILITY).await.0, 204);
    assert_eq!(rig.state("new-job"), InternalJobState::Queued);
    let reports = rig.store.reported_canaries(2).unwrap();
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].lease.lease_id, lease.lease_id);
    assert_eq!(reports[0].outcome, Outcome::Failed);
    assert_eq!(progress(&node), before);
    rig.canaries.attach(ENVIRONMENT, Box::new(Checker("v1")));
    rig.eventually("original checker judged the positive control", |_| {
        progress(&node).missed == 1
    })
    .await;
    assert_eq!(node.submit(&lease, result, &[]).await, reply);
    assert!(rig.store.reported_canaries(2).unwrap().is_empty());
    let p = progress(&node);
    assert_eq!(p.scope, before.scope);
    assert_eq!((p.passed, p.positive, p.missed), (0, 0, 1));
    assert!(!p.ready && !p.blocked && p.cooldown_until_ms > now_ms());
    assert_eq!(node.claim_for(1, DRAFT_CAPABILITY).await.0, 204);
    assert_eq!(rig.state("new-job"), InternalJobState::Queued);
}

#[tokio::test]
async fn disabling_generation_preserves_cooldown_and_judges_pending_false_passes() {
    let rig = fresh().await;
    let dir = rig.dir.clone();
    let bad = rig.stranger(1, "draft_verifier");
    let cooling = rig.stranger(2, "draft_verifier");
    advertise(&bad, &capacity()).await;
    advertise(&cooling, &capacity()).await;
    let first = cooling.claim_for(10, DRAFT_CAPABILITY).await;
    let declined = lease_of(&ClaimAssignment::decode(&first.1).unwrap());
    assert!(rig.behind(&declined).1);
    assert_eq!(cooling.decline(&declined).await.0, 204);
    let until = progress(&cooling).cooldown_until_ms;
    assert!(until > now_ms());
    let (lease, negative) = next(&bad).await;
    assert!(negative);
    rig.shutdown().await;

    // Old assignments still arrive. Without the checker the result must
    // remain pending, including across a second shutdown.
    let rig = rig_in(dir.clone(), EdgeHooks::default(), |_| {}).await;
    let bad = rig.stranger(1, "draft_verifier");
    // The worker has two CPU slots. A single running probe must still
    // prevent bypassing admission through the unused slot during rollback.
    draft(&rig, "queued");
    assert_eq!(bad.claim_for(1, DRAFT_CAPABILITY).await.0, 204);
    let reply = bad.submit(&lease, pass(), &[]).await;
    assert_eq!(reply.0, 200, "{:?}", code(&reply));
    assert_eq!(rig.store.reported_canaries(2).unwrap().len(), 1);
    assert_eq!(bad.claim_for(1, DRAFT_CAPABILITY).await.0, 204);
    assert_eq!(rig.state("queued"), InternalJobState::Queued);
    rig.shutdown().await;

    let rig = rig_in(dir, with_checker(), |_| {}).await;
    let bad = rig.stranger(1, "draft_verifier");
    let cooling = rig.stranger(2, "draft_verifier");
    rig.eventually("pending false pass judged", |_| progress(&bad).blocked)
        .await;
    assert!(rig.store.reported_canaries(2).unwrap().is_empty());
    assert_eq!(bad.submit(&lease, pass(), &[]).await, reply);
    assert_eq!(progress(&bad).failed, 1);
    assert_eq!(progress(&cooling).cooldown_until_ms, until);
    for node in [&bad, &cooling] {
        advertise(node, &capacity()).await;
        assert_eq!(node.claim_for(1, DRAFT_CAPABILITY).await.0, 204);
    }
    assert_eq!(rig.state("queued"), InternalJobState::Queued);
    let other = rig.stranger(3, "draft_verifier");
    assert_eq!(other.heartbeat(true).await.0, 200);
    finish_draft(&other, "queued").await;
    assert!(rig
        .rendered()
        .contains("pmev_draft_probes_assigned_total 0\n"));
}
