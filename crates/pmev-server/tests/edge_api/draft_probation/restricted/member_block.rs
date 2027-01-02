use super::*;
use pmev_contract::pm_v1::EnqueueStatus;

async fn assert_stages(node: &Node<'_>, expected: &str) {
    let reply = node
        .send("/edge/v2/me", "application/json", b"{}".to_vec())
        .await;
    assert_eq!(reply.0, 200, "{:?}", code(&reply));
    let me: Value = serde_json::from_slice(&reply.1).unwrap();
    assert_eq!(me["draft_state"], expected);
    assert_eq!(me["formal_state"], expected);
}

async fn false_pass_on_sibling(rig: &Rig, permit: &FormalPermit) {
    let sibling = rig.stranger(1, "draft_verifier");
    // Bind the other token before its first heartbeat.
    rig.members
        .known
        .lock()
        .unwrap()
        .get_mut(&sibling.token)
        .unwrap()
        .0 = permit.member_id.to_ascii_uppercase();
    advertise(&sibling, &capacity()).await;
    let (lease, negative) = next(&sibling).await;
    assert!(negative);
    answer(&sibling, &lease, pass()).await;
    let incident = rig.store.draft_progress(&sibling.worker_id).unwrap();
    assert!(incident.blocked);
    assert_eq!(incident.failed, 1);
    let qualified = rig.store.draft_progress(&permit.worker_id).unwrap();
    assert!(qualified.blocked);
    assert_eq!(
        (qualified.passed, qualified.positive, qualified.failed),
        (4, 4, 0)
    );
}

#[tokio::test]
async fn sibling_block_releases_the_reservation_but_preserves_the_order_and_permit() {
    let (rig, _) = pilot().await;
    let node = rig.stranger(2, "draft_verifier");
    let permit = qualify_formal(&node).await;
    let results = rig.store.formal_progress(&permit).unwrap();
    // An idle poll publishes a live offer after the second formal exam.
    assert_eq!(node.claim_for(1, "lean4:l1").await.0, 204);
    assert_stages(&node, "ready").await;
    let id = public_id("reserved");
    let Admission::Accepted(ack) = admit(&rig, &permit, &id, "author") else {
        panic!("qualified worker did not receive a reservation");
    };
    assert_eq!(ack.status, EnqueueStatus::Enqueued);
    let job_id = i64::try_from(ack.enqueue_seq.unwrap()).unwrap();
    assert_eq!(
        rig.store.reservations(now_ms()).unwrap().get(&job_id),
        Some(&node.worker_id)
    );

    false_pass_on_sibling(&rig, &permit).await;
    // Include expired reservations. Check before any new claim or admission
    // could consume or prune the row.
    assert!(rig.store.reservations(0).unwrap().is_empty());
    assert_eq!(rig.store.active_leases(&node.worker_id, now_ms()), Ok(0));
    assert_eq!(
        rig.store.formal_permit(&node.worker_id, now_ms()),
        Ok(Some(permit.clone()))
    );
    assert_eq!(rig.store.formal_progress(&permit), Ok(results));
    assert_eq!(rig.store.formal_eligible(&permit, now_ms()), Ok(false));
    assert_stages(&node, "blocked").await;
    let fresh = rig.stranger(3, "draft_verifier");
    rig.members
        .known
        .lock()
        .unwrap()
        .get_mut(&fresh.token)
        .unwrap()
        .0 = permit.member_id.to_ascii_uppercase();
    assert!(rig.store.worker(&fresh.worker_id).unwrap().is_none());
    assert_stages(&fresh, "blocked").await;
    assert!(rig.store.worker(&fresh.worker_id).unwrap().is_none());
    assert!(matches!(
        admit(&rig, &permit, &public_id("new"), "author"),
        Admission::Refused
    ));
    assert_eq!(node.claim_for(1, "lean4:l1").await.0, 204);
    assert!(rig.store.lease_history("L1", &id).unwrap().is_empty());
    assert_eq!(rig.state(&id), InternalJobState::Queued);

    let dir = rig.dir.clone();
    rig.shutdown().await;
    let (rig, _) = pilot_in(dir, Arc::new(AtomicBool::new(true)), true).await;
    let node = rig.stranger(2, "draft_verifier");
    advertise(&node, &mixed_capacity()).await;
    assert_stages(&node, "blocked").await;
    assert_eq!(
        rig.store.formal_permit(&node.worker_id, now_ms()),
        Ok(Some(permit.clone()))
    );
    assert_eq!(rig.store.formal_eligible(&permit, now_ms()), Ok(false));
    let Admission::Accepted(replay) = admit(&rig, &permit, &id, "author") else {
        panic!("accepted order was lost");
    };
    assert_eq!(replay.status, EnqueueStatus::Replayed);
    assert_eq!(replay.enqueue_seq, ack.enqueue_seq);
    assert!(rig.store.reservations(0).unwrap().is_empty());
}

#[tokio::test]
async fn sibling_block_revokes_started_work_before_late_upload_and_returns_it_to_center() {
    let (rig, _) = pilot().await;
    let node = rig.stranger(2, "draft_verifier");
    let permit = qualify_formal(&node).await;
    let id = public_id("started");
    assert!(matches!(
        admit(&rig, &permit, &id, "author"),
        Admission::Accepted(_)
    ));
    let lease = node.begin().await;
    assert_eq!(rig.behind(&lease), (id.clone(), false));
    let binding = rig.store.formal_lease(&lease.lease_id).unwrap().unwrap();
    assert_eq!(binding.purpose, FormalPurpose::Work);
    assert_eq!(binding.permit, permit);
    assert_eq!(rig.store.job("L1", &id).unwrap().unwrap().attempts, 1);

    false_pass_on_sibling(&rig, &permit).await;
    let history = rig.store.lease_history("L1", &id).unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].state, LeaseState::Revoked);
    let job = rig.store.job("L1", &id).unwrap().unwrap();
    assert_eq!((job.state, job.attempts), (InternalJobState::Queued, 0));
    let proof = kproof(100);
    let result = uploaded(&proof, &proof, BlobEncoding::Identity);
    let late = node.submit(&lease, result, &[(PART_KPROOF, &proof)]).await;
    refused(&late, 409, "stale_lease");
    assert_eq!(rig.store.lease_history("L1", &id).unwrap(), history);

    let reviewer = rig.stranger(9, "trusted_verifier");
    advertise(&reviewer, &mixed_capacity()).await;
    let review = lease_of(&reviewer.claim().await);
    assert_eq!(rig.behind(&review), (id, false));
    assert_eq!(rig.store.formal_lease(&review.lease_id), Ok(None));
}
