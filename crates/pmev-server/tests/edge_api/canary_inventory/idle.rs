//! No business request is queued after seeding these fixtures. The listener,
//! lease store, scheduler and judge are real. Only Host and Lean are fixtures.
use super::*;

async fn idle_rig() -> Rig {
    rig_with(EdgeHooks::default(), |c| c.idle_formal_probation = true).await
}

async fn stock(rig: &Rig, n: usize) {
    for _ in 0..20 {
        rig.canaries.attach(ENVIRONMENT, Box::new(DistinctKernel));
        rig.eventually("signed stock round", |rig| {
            rig.rendered()
                .contains(r#"pmev_canary_stock_status{lane="L1",reason="ready"} 1"#)
        })
        .await;
        if ready(rig).len() >= n {
            return;
        }
    }
    panic!("insufficient confirmed stock");
}

fn ready(rig: &Rig) -> Vec<pmev_store::StoredCanary> {
    rig.store
        .ready_canaries("L1", "lean4:l1", ENVIRONMENT, 64)
        .unwrap()
}

async fn catch(rig: &Rig, node: &Node<'_>, total: u32) -> String {
    let answer = node.claim_for(18, "lean4:l1").await;
    assert_eq!(
        answer.0, 200,
        "idle probation must progress without an order"
    );
    let a = ClaimAssignment::decode(&answer.1).unwrap();
    assert!(!std::str::from_utf8(&answer.1).unwrap().contains("canary"));
    let lease = lease_of(&a);
    let (id, is_canary) = rig.behind(&lease);
    assert!(is_canary);
    assert_eq!(node.start(&lease).await.0, 200);
    assert_eq!(
        node.submit(&lease, failed("error: type mismatch"), &[])
            .await
            .0,
        200
    );
    rig.eventually("independent answer judged", |r| {
        r.store
            .worker(&node.worker_id)
            .unwrap()
            .unwrap()
            .canary_passed
            == total
    })
    .await;
    let w = rig.store.worker(&node.worker_id).unwrap().unwrap();
    assert_eq!(w.canary_failed, 0);
    assert_eq!(
        w.trust_state,
        if total >= 4 {
            TrustState::Active
        } else {
            TrustState::Probation
        }
    );
    assert!(rig
        .store
        .job_status("L1", &id)
        .unwrap()
        .is_none_or(|s| s.view.signed.is_none()));
    rig.store.job("L1", &id).unwrap().unwrap().request.work_id
}

#[tokio::test]
async fn idle_formal_progresses_without_orders_and_stops_at_active() {
    let rig = idle_rig().await;
    let sign = signer(&rig.dir);
    common::register(&rig.store, "independent");
    for n in 41..=48 {
        seed_signed(&rig, &sign, distinct_job(n), "independent");
    }
    stock(&rig, 4).await;
    let node = rig.node(1).await;
    let mut used = std::collections::BTreeSet::new();
    for n in 1..=4 {
        assert!(used.insert(catch(&rig, &node, n).await));
    }
    assert_eq!(node.claim_for(1, "lean4:l1").await.0, 204);
    assert_eq!(rig.metrics.canaries_caught.get(), 4);
}

#[tokio::test]
async fn idle_formal_rotates_full_seen_stock_only_after_new_independent_sources() {
    let rig = idle_rig().await;
    let sign = signer(&rig.dir);
    common::register(&rig.store, "1");
    for n in 1..=40 {
        seed_signed(&rig, &sign, distinct_job(n), "1");
    }
    stock(&rig, 16).await;
    let old = ready(&rig);
    assert_eq!(old.len(), 16);
    let node = rig.node(1).await;
    assert_eq!(node.claim_for(2, "lean4:l1").await.0, 204);
    inventory(&rig, "ready", 16).await;
    assert_eq!(ready(&rig), old);

    common::register(&rig.store, "independent");
    let six = [41, 43, 44, 46, 47, 48];
    for n in six {
        seed_signed(&rig, &sign, distinct_job(n), "independent");
    }
    // No artificial stock poke. The next idle poll requests targeted
    // replenishment and the ordinary business queue remains empty.
    let mut used = std::collections::BTreeSet::new();
    for n in 1..=4 {
        let work = catch(&rig, &node, n).await;
        assert!(six.iter().any(|i| format!("work-{i}") == work));
        assert!(used.insert(work));
        assert!(ready(&rig).len() <= 16);
    }
}

async fn seeded_rig() -> Rig {
    let rig = idle_rig().await;
    common::register(&rig.store, "independent");
    seed_signed(&rig, &signer(&rig.dir), distinct_job(41), "independent");
    stock(&rig, 1).await;
    rig
}

#[tokio::test]
async fn empty_queue_never_grants_formal_access_to_a_draft_member() {
    let rig = seeded_rig().await;
    let draft = rig.stranger(9, "draft_verifier");
    assert_eq!(draft.heartbeat(true).await.0, 200);
    assert_eq!(draft.claim_for(1, DRAFT_CAPABILITY).await.0, 204);
    let response = draft.claim_for(1, "lean4:l1").await;
    assert!(
        matches!(response.0, 204 | 403),
        "unexpected status {}",
        response.0
    );
    assert!(rig.rendered().contains("pmev_idle_formal_leases_total 0\n"));
    assert_eq!(ready(&rig).len(), 1);
}

#[tokio::test]
async fn real_draft_wins_and_an_active_slot_excludes_an_idle_exam() {
    let rig = seeded_rig().await;
    let node = rig.node(1).await;
    let mut request = claim_request(&node.worker_id, 5, "lean4:l1");
    request.capabilities.insert(DRAFT_CAPABILITY.into());
    rig.enqueue_as(
        lean_payload("business", DRAFT_CAPABILITY, GOOD),
        JobSchedule::default(),
    );
    let answer = node.json(PATH_CLAIM, &request).await;
    assert_eq!(answer.0, 200);
    let lease = lease_of(&ClaimAssignment::decode(&answer.1).unwrap());
    assert_eq!(rig.behind(&lease), ("business".into(), false));
    assert_eq!(node.start(&lease).await.0, 200);
    assert_eq!(node.claim_for(2, "lean4:l1").await.0, 204);
    assert!(rig.rendered().contains("pmev_idle_formal_leases_total 0\n"));
    assert_eq!(ready(&rig).len(), 1);
    let pass = EdgeResult::DraftPassed(DraftPassedReport { diagnostics: None });
    assert_eq!(node.submit(&lease, pass, &[]).await.0, 200);
    assert_eq!(catch(&rig, &node, 1).await, "work-41");
}

#[tokio::test]
async fn idle_false_pass_is_quarantined_and_never_becomes_a_receipt() {
    let rig = seeded_rig().await;
    let node = rig.node(1).await;
    let reply = node.claim_for(10, "lean4:l1").await;
    assert_eq!(reply.0, 200);
    let lease = lease_of(&ClaimAssignment::decode(&reply.1).unwrap());
    let (id, is_canary) = rig.behind(&lease);
    assert!(is_canary);
    assert_eq!(node.start(&lease).await.0, 200);
    let plain = kproof(100);
    let pass = uploaded(&plain, &plain, BlobEncoding::Identity);
    let response = node.submit(&lease, pass, &[(PART_KPROOF, &plain)]).await;
    assert_eq!(response.0, 200);
    rig.eventually("idle false pass adjudicated", |r| {
        r.metrics.canaries_false_pass.get() == 1
    })
    .await;
    let record = rig.store.worker(&node.worker_id).unwrap().unwrap();
    assert_eq!(record.trust_state, TrustState::Quarantined);
    assert_eq!((record.canary_passed, record.canary_failed), (0, 1));
    refused(
        &node.claim_for(1, "lean4:l1").await,
        403,
        "worker_quarantined",
    );
    assert!(rig
        .store
        .job_status("L1", &id)
        .unwrap()
        .is_none_or(|r| r.view.signed.is_none()));
}

#[tokio::test]
async fn short_idle_poll_can_use_stock_with_the_draft_timer_disabled() {
    let rig = seeded_rig().await;
    let node = rig.node(1).await;
    let answer = node.claim_for(1, "lean4:l1").await;
    assert_eq!(answer.0, 200);
    let lease = lease_of(&ClaimAssignment::decode(&answer.1).unwrap());
    assert!(rig.behind(&lease).1);
    assert!(rig.rendered().contains("pmev_idle_formal_leases_total 1\n"));
}

#[tokio::test]
async fn draft_timer_cannot_starve_a_waiting_formal_only_poll() {
    let rig = rig_with(EdgeHooks::default(), |c| {
        c.draft_probation = true;
        c.idle_formal_probation = true;
    })
    .await;
    common::register(&rig.store, "independent");
    seed_signed(&rig, &signer(&rig.dir), distinct_job(41), "independent");
    stock(&rig, 1).await;
    let node = rig.node(1).await;
    // A poll can arrive between draft batches. It must remain eligible
    // on the next batch even when it is no longer a fresh business poll.
    let answer = node.claim_for(5, "lean4:l1").await;
    assert_eq!(answer.0, 200, "idle formal poll starved by draft timer");
    let lease = lease_of(&ClaimAssignment::decode(&answer.1).unwrap());
    assert!(rig.behind(&lease).1);
    assert!(rig.rendered().contains("pmev_idle_formal_leases_total 1\n"));
}
