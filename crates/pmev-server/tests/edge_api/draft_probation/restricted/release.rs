use super::progress::{check_memory, send_capacity, BOTH};
use super::*;
use pmev_contract::pm_v1::decision_detail;
use pmev_store::JobLease;
use tokio::time::timeout;

async fn identity(node: &Node<'_>) -> Value {
    let reply = node
        .send("/edge/v2/me", "application/json", b"{}".to_vec())
        .await;
    assert_eq!(reply.0, 200);
    serde_json::from_slice(&reply.1).unwrap()
}

// Stand in for central review and the Host decision. Use the submitted
// lease and certificate, and deliberately send no dispatcher notification.
fn approve(rig: &Rig, lease: &JobLease) {
    let store = &rig.store;
    let digest = sha(&kproof(100));
    let decision = "00000000-0000-4000-8000-000000000001";
    let held = lease.lease_ref();
    let who = &lease.worker_id;
    store.freeze_formal(&held, who, Some(&digest)).unwrap();
    store
        .decide_formal(&held, who, Some(&digest), Some(decision), now_ms())
        .unwrap();
    let job = store.job("L1", &lease.request_id).unwrap().unwrap();
    let receipt = Receipt::from_request_and_lease(
        &job.request,
        &lease.execution_lease(),
        Outcome::Passed,
        None,
        true,
        decision_detail(decision, None),
    );
    let signed = signer(&rig.dir).sign(&receipt).unwrap();
    store
        .complete_certificate(&held, who, &digest, now_ms(), move || Ok(signed))
        .unwrap();
}

enum Poll {
    Mixed,
    FormalOnly,
    ReviewerBusy,
    ReviewerAtStart,
    WorkerBusy,
    LowMemory,
}

async fn release_during_claim(case: Poll) {
    let (rig, granted) = pilot().await;
    let store = &rig.store;
    let node = rig.stranger(1, "draft_verifier");
    let reviewer = rig.stranger(9, "trusted_verifier");
    let permit = qualify_formal(&node).await;
    advertise(&node, &mixed_capacity()).await;
    advertise(&reviewer, &mixed_capacity()).await;
    assert_eq!(node.claim_for(1, "lean4:l1").await.0, 204);
    assert_eq!(identity(&node).await["formal_state"], "ready");
    let draft = store.draft_progress(&node.worker_id).unwrap();

    let id = public_id("release");
    assert!(matches!(
        admit(&rig, &permit, &id, "author"),
        Admission::Accepted(_)
    ));
    let reply = node.json(PATH_CLAIM, &mixed_request(&node)).await;
    assert_eq!(reply.0, 200, "{:?}", code(&reply));
    let assignment = ClaimAssignment::decode(&reply.1).unwrap();
    let lease_id = &assignment.lease.lease_id;
    let binding = store.formal_lease(lease_id).unwrap().unwrap();
    assert_eq!(binding.purpose, FormalPurpose::Work);
    assert_eq!(binding.permit, permit);
    regressions::submit_formal(&node, &assignment, &id).await;
    let lease = store.find_lease(lease_id).unwrap().unwrap().lease;
    assert_eq!(store.active_leases(&node.worker_id, now_ms()), Ok(0));
    assert_eq!(store.formal_eligible(&permit, now_ms()), Ok(false));
    let mut expected = store.formal_progress(&permit).unwrap();
    assert_eq!((expected.positive, expected.negative), (1, 1));
    expected.approved += 1;
    advertise(&node, &mixed_capacity()).await;
    assert_eq!(identity(&node).await["formal_state"], "waiting");

    let busy_report = CapacityReport {
        active_slots: 1,
        available_slots: 0,
        capacity_reason: "slots_busy".into(),
        ..mixed_capacity()
    };
    if matches!(case, Poll::ReviewerAtStart) {
        advertise(&reviewer, &busy_report).await;
        approve(&rig, &lease);
        assert_eq!(store.formal_eligible(&permit, now_ms()), Ok(true));
    }
    let before = registrations(&rig);
    let mut mixed = mixed_request(&node);
    mixed.wait_secs = MAX_CLAIM_WAIT_SECS;
    let only = claim_request(&node.worker_id, MAX_CLAIM_WAIT_SECS, "lean4:l1");
    let started = Instant::now();
    let queued = node.json(PATH_CLAIM, &mixed);
    tokio::pin!(queued);
    tokio::select! {
        reply = &mut queued => panic!("poll ended before registration: {:?}", code(&reply)),
        () = rig.eventually("mixed poll registered", |r| registrations(r) > before) => {}
    }
    let direct = node.json(PATH_CLAIM, &only);
    tokio::pin!(direct);
    let mut poll = if matches!(case, Poll::FormalOnly) {
        // A blocked formal-only poll has no queue entry. Its cancellation
        // of the mixed waiter witnesses arrival. Keep the lease past both
        // early checks so even a fixed three-second empty reply would fail.
        tokio::select! {
            reply = &mut direct => panic!("formal poll ended before review: {:?}", code(&reply)),
            reply = &mut queued => assert_eq!(reply.0, 204),
        }
        assert!(timeout(Duration::from_millis(3600), &mut direct)
            .await
            .is_err());
        direct
    } else {
        queued
    };
    // Any additional permit lookup during the old poll would revoke it.
    granted.store(false, Ordering::SeqCst);
    let busy = match case {
        Poll::ReviewerBusy | Poll::ReviewerAtStart => Some(&reviewer),
        Poll::WorkerBusy | Poll::LowMemory => Some(&node),
        _ => None,
    };
    if matches!(case, Poll::LowMemory) {
        // At 3600 MiB the advertised headroom is 2160 MiB without the
        // worker's 15% reserve, but just 1836 MiB with it. L1 needs 2048.
        let mut low = heartbeat(&node.worker_id, false);
        low.free_ram_mb = 3600;
        send_capacity(&node, &low, &mixed_capacity()).await;
        // The submitted lease still awaits review despite the free slot.
        check_memory(&node, "waiting", "waiting", BOTH, None).await;
    } else if let Some(worker) = busy {
        advertise(worker, &busy_report).await;
    }
    if !matches!(case, Poll::ReviewerAtStart) {
        approve(&rig, &lease);
    }
    assert_eq!(rig.state(&id), InternalJobState::Completed);
    assert_eq!(store.formal_eligible(&permit, now_ms()), Ok(true));
    let view = store.job_status("L1", &id).unwrap().unwrap().view;
    assert!(signer(&rig.dir).verify(view.signed.as_ref().unwrap()));
    let history = store.lease_history("L1", &id).unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].lease.lease_id, *lease_id);
    assert!(!history[0].active);
    if let Some(worker) = busy {
        // Local release alone cannot end the poll while a slot is missing.
        assert!(timeout(Duration::from_millis(1500), &mut poll)
            .await
            .is_err());
        if matches!(case, Poll::LowMemory) {
            // Approval released the lease. The same heartbeat now explains the wait.
            check_memory(
                &node,
                "waiting",
                "waiting",
                BOTH,
                Some(("insufficient_memory", 1836)),
            )
            .await;
        }
        advertise(worker, &mixed_capacity()).await;
    }
    let reply = timeout(Duration::from_secs(5), poll)
        .await
        .expect("old poll slept through formal release");
    assert_eq!(reply, (204, Vec::new()));
    assert!(started.elapsed() >= Duration::from_millis(900));
    assert_eq!(registrations(&rig), before + 1);
    assert_eq!(
        store
            .formal_permit(&node.worker_id, now_ms())
            .unwrap()
            .as_ref(),
        Some(&permit)
    );
    let state = identity(&node).await;
    assert_eq!(state["formal_state"], "waiting");
    assert_eq!(state["formal_exam_passed"], true);
    assert_eq!(store.formal_progress(&permit), Ok(expected));

    granted.store(true, Ordering::SeqCst);
    assert_eq!(node.claim_for(1, "lean4:l1").await.0, 204);
    assert_eq!(identity(&node).await["formal_state"], "ready");
    assert_eq!(store.active_leases(&node.worker_id, now_ms()), Ok(0));
    assert_eq!(store.formal_progress(&permit), Ok(expected));
    assert_eq!(store.draft_progress(&node.worker_id), Ok(draft));
    assert_eq!(store.job_status("L1", &id).unwrap().unwrap().view, view);
    assert_eq!(store.lease_history("L1", &id), Ok(history));
}

#[tokio::test]
async fn release_ends_the_mixed_poll_without_publishing_an_offer() {
    release_during_claim(Poll::Mixed).await;
}

#[tokio::test]
async fn release_ends_the_formal_only_poll_outside_dispatch() {
    release_during_claim(Poll::FormalOnly).await;
}

#[tokio::test]
async fn release_waits_for_the_reviewer_to_recover() {
    release_during_claim(Poll::ReviewerBusy).await;
}

#[tokio::test]
async fn release_recovers_if_only_the_reviewer_was_busy_at_registration() {
    release_during_claim(Poll::ReviewerAtStart).await;
}

#[tokio::test]
async fn release_honors_the_workers_free_memory_reserve() {
    release_during_claim(Poll::LowMemory).await;
}

#[tokio::test]
async fn release_waits_for_the_workers_next_idle_heartbeat() {
    release_during_claim(Poll::WorkerBusy).await;
}
