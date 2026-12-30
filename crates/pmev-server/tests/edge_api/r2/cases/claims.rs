#[tokio::test]
async fn private_packs_require_capable_claims_and_still_accept_multipart() {
    let bucket = Bucket::serve().await;
    let (rig, bell) = bucket.rig(900, true).await;
    let node = rig.stranger(1, "trusted_verifier");
    let heartbeat = node.heartbeat(true).await;
    assert_eq!(heartbeat.0, 200);
    public_text(std::str::from_utf8(&heartbeat.1).unwrap());
    assert!(HeartbeatResponse::decode(&heartbeat.1)
        .unwrap()
        .prewarm_packs
        .is_empty());

    let packs = rig.packs.as_ref().unwrap();
    let root = blake3::hash(&bucket.objects.lock().unwrap()[&format!("{PACKS}base.lcas")])
        .to_hex()
        .to_string();
    rig.eventually("verified private manifest", |_| {
        packs.manifest(&root).is_some()
    })
    .await;
    rig.enqueue("formal");
    // A pre-0.4 client gets no private URL, even with a trusted identity.
    // The same work remains available without a start, decline or lease expiry.
    let (status, body) = node.claim_for(1, "lean4:l1").await;
    assert_eq!(status, 204);
    assert!(body.is_empty());
    let claim_body = claim_request(&node.worker_id, 1, "lean4:l1")
        .encode()
        .unwrap();
    let ambiguous = node
        .post(PATH_CLAIM)
        .header("content-type", "application/json")
        .header(HEADER_PRIVATE_PACKS, PRIVATE_PACKS_R2_GET_V1)
        .header(HEADER_PRIVATE_PACKS, "unknown")
        .body(claim_body)
        .send()
        .await
        .unwrap();
    assert_eq!(ambiguous.status(), StatusCode::NO_CONTENT);
    assert_eq!(rig.state("formal"), InternalJobState::Queued);
    assert!(rig.rendered().contains("pmev_r2_pack_grants_total 0\n"));
    let assignment = claim(&node, "lean4:l1", true).await;
    let pack = &assignment.dependency_plan.base_packs[0];
    public_text(&format!("{assignment:?}"));
    assert!(pack.p2p_peers.is_empty());
    assert_eq!(pack.bao_root, root);
    let trust = packs.trust_store();
    let pack = pack.clone();
    tokio::task::spawn_blocking(move || {
        let fetcher = HttpFetcher::new(FetchConfig {
            allow_loopback_http: true,
            max_attempts: 1,
            ..FetchConfig::default()
        });
        let home = TempDir::new().unwrap();
        let store = LocalStore::open(home.path(), 1 << 20).unwrap();
        let modules = fetcher
            .install_pack(&pack, TOOLCHAIN, &[MODULE], &trust, &store)
            .unwrap();
        let file = &modules[0].files[0].file;
        assert!(std::fs::read(file.path()).unwrap() == olean());
    })
    .await
    .unwrap();

    // Pack support does not require opting in to direct proof uploads.
    let lease = lease_of(&assignment);
    assert_eq!(node.start(&lease).await.0, 200);
    let bytes = kproof(1024);
    let result = uploaded(&bytes, &bytes, BlobEncoding::Identity);
    let answer = node.submit(&lease, result, &[(PART_KPROOF, &bytes)]).await;
    assert_eq!(answer.0, 200);
    assert_eq!(rig.state("formal"), InternalJobState::VerifyingCentral);
    assert_eq!(bell.0.load(Ordering::SeqCst), 1);
    assert!(rig.rendered().contains("pmev_r2_pack_grants_total 1\n"));
    assert!(rig.rendered().contains("pmev_r2_uploads_staged_total 0\n"));
    public_text(&rig.rendered());
}
