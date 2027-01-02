use super::*;

async fn status(node: &Node<'_>) -> Value {
    let reply = node
        .send("/edge/v2/me", "application/json", b"{}".to_vec())
        .await;
    assert_eq!(reply.0, 200);
    serde_json::from_slice(&reply.1).unwrap()
}

#[tokio::test]
async fn identity_progress_requires_live_capacity_and_formal_offer() {
    let healthy = Arc::new(AtomicBool::new(true));
    let (rig, _) = pilot_with_health(healthy.clone()).await;
    let node = rig.stranger(1, "draft_verifier");
    let reports = &rig.capacity_reports;
    let grant = qualify_formal(&node).await;
    let reviewer = edge_worker_id("pmt_secret09x7Qw9");
    assert_eq!(node.claim_for(1, "lean4:l1").await.0, 204);
    assert_eq!(status(&node).await["formal_state"], "ready");
    healthy.store(false, Ordering::SeqCst);
    assert_eq!(status(&node).await["formal_state"], "waiting");
    healthy.store(true, Ordering::SeqCst);
    reports.set_center_draining(&reviewer, true);
    assert_eq!(status(&node).await["formal_state"], "waiting");
    reports.lift_center_draining(&reviewer);
    advertise(&node, &capacity()).await;
    let state = status(&node).await;
    assert_eq!(state["draft_state"], "ready");
    assert_eq!(state["formal_state"], "waiting");
    reports.clear(&node.worker_id);
    let state = status(&node).await;
    assert_eq!(state["draft_state"], "waiting");
    assert_eq!(state["formal_state"], "waiting");
    advertise(&node, &mixed_capacity()).await;
    assert_eq!(status(&node).await["formal_state"], "waiting");
    assert!(rig.store.formal_eligible(&grant, now_ms()).unwrap());
}

#[tokio::test]
async fn identity_progress_waits_for_real_draft_resources() {
    let rig = fresh().await;
    let node = rig.stranger(2, "draft_verifier");
    advertise(&node, &capacity()).await;
    assert_eq!(status(&node).await["draft_state"], "testing");
    rig.capacity_reports
        .set_center_draining(&node.worker_id, true);
    assert_eq!(status(&node).await["draft_state"], "waiting");
    rig.capacity_reports.lift_center_draining(&node.worker_id);
    let mut low = heartbeat(&node.worker_id, false);
    low.free_ram_mb = 1024;
    let response = node
        .post(PATH_HEARTBEAT)
        .header("content-type", "application/json")
        .header(
            HEADER_CAPACITY_REPORT,
            serde_json::to_string(&capacity()).unwrap(),
        )
        .body(low.encode().unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(status(&node).await["draft_state"], "waiting");
}
