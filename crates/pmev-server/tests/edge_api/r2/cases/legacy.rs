#[tokio::test]
async fn legacy_presigned_sidecars_never_appear_in_heartbeat_prewarm() {
    let rig = rig_with(EdgeHooks::default(), |edge| {
        let env = edge.environments.get_mut(ENVIRONMENT).unwrap();
        let mut extra = env.base_packs[0].clone();
        extra.pack_id = "static-grant".into();
        extra.bao_root = "7".repeat(64);
        extra.dictionary_url =
            Some("https://packs.example.org/dict?X-Amz-Signature=fixture".into());
        env.base_packs.push(extra);
    })
    .await;
    let node = rig.stranger(243, "draft_verifier");
    let (code, body) = node.heartbeat(true).await;
    assert_eq!(code, 200);
    let reply = HeartbeatResponse::decode(&body).unwrap();
    assert_eq!(reply.prewarm_packs.len(), 1);
    assert_eq!(
        reply.prewarm_packs[0].r2_url,
        "https://packs.example.org/base.pack"
    );
}

#[tokio::test]
async fn without_r2_claims_keep_the_legacy_transport() {
    let rig = rig().await;
    let node = rig.node(1).await;
    rig.enqueue("legacy");
    let assignment = claim(&node, "lean4:l1", false).await;
    let pack = &assignment.dependency_plan.base_packs[0];
    assert_eq!(pack.r2_url, "https://packs.example.org/base.pack");
    let lease = lease_of(&assignment);
    assert_eq!(node.start(&lease).await.0, 200);
    let bytes = kproof(1024);
    let request = ticket(&node, &lease, &bytes, &bytes, BlobEncoding::Identity);
    refused(
        &node.json(PATH_KPROOF_UPLOAD_TICKET, &request).await,
        404,
        "invalid_request",
    );
    assert!(rig.rendered().contains("pmev_r2_uploads_enabled 0\n"));
    let answer = node
        .submit(
            &lease,
            EdgeResult::KproofUploaded(request.kproof),
            &[(PART_KPROOF, &bytes)],
        )
        .await;
    assert_eq!(answer.0, 200);
    assert_eq!(rig.state("legacy"), InternalJobState::VerifyingCentral);
}
