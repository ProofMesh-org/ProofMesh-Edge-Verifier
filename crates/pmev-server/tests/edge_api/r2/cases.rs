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

#[tokio::test]
async fn two_members_cannot_swap_grants_and_only_verified_bytes_reach_the_center() {
    let bucket = Bucket::serve().await;
    let (rig, bell) = bucket.rig(120, false).await;
    let (one, two) = (rig.node(1).await, rig.node(2).await);
    rig.enqueue("first");
    let lease = lease_of(&claim(&one, "lean4:l1", true).await);
    let plain = kproof(300_000);
    let packed = zstd::bulk::compress(&plain, 3).unwrap();
    let request = ticket(&one, &lease, &plain, &packed, BlobEncoding::Zstd);
    refused(
        &one.json(PATH_KPROOF_UPLOAD_TICKET, &request).await,
        409,
        "not_started",
    );
    assert_eq!(one.start(&lease).await.0, 200);
    refused(
        &two.json(PATH_KPROOF_UPLOAD_TICKET, &request).await,
        401,
        "unauthorized",
    );
    let mut foreign = request.clone();
    foreign.worker_id = two.worker_id.clone();
    refused(
        &two.json(PATH_KPROOF_UPLOAD_TICKET, &foreign).await,
        409,
        "stale_lease",
    );

    rig.enqueue("second");
    foreign.lease = two.begin().await;
    let first = grant(&one, &request).await;
    let second = grant(&two, &foreign).await;
    assert!(first.upload_id != second.upload_id);
    assert!(
        Url::parse(&first.put_url).unwrap().path() != Url::parse(&second.put_url).unwrap().path()
    );
    assert_eq!(
        put(&rig, &first, &packed[1..], &request.encoded_sha256).await,
        403
    );
    assert_eq!(put(&rig, &first, &packed, &sha(b"wrong")).await, 403);
    assert_eq!(
        put(&rig, &first, &packed, &request.encoded_sha256).await,
        200
    );
    assert!(rig.vault.read(&sha(&plain)).is_err());
    let done = completion(&request, &first);
    refused(&complete(&two, &done).await, 401, "unauthorized");
    let swapped = completion(&foreign, &first);
    refused(&complete(&two, &swapped).await, 400, "invalid_request");
    let mut changed = done.clone();
    changed.encoded_sha256 = sha(b"other bytes");
    refused(&complete(&one, &changed).await, 400, "invalid_request");
    assert_eq!(bucket.reads(), 0);

    let accepted = complete(&one, &done).await;
    assert_eq!(accepted.0, 200, "{:?}", code(&accepted));
    assert_eq!(
        SubmitResultResponse::decode(&accepted.1)
            .unwrap()
            .disposition,
        SubmitDisposition::VerifyingCentral
    );
    assert_eq!(rig.state("first"), InternalJobState::VerifyingCentral);
    assert_eq!(rig.state("second"), InternalJobState::Leased);
    let mut kept = Vec::new();
    std::io::Read::read_to_end(&mut rig.vault.read(&sha(&plain)).unwrap(), &mut kept).unwrap();
    assert!(kept == plain);
    assert_eq!(rig.staged(), 0);

    // A lost completion response must not download again or wake the center twice.
    bucket.objects.lock().unwrap().clear();
    assert_eq!(complete(&one, &done).await, accepted);
    // An old client retrying by multipart has the same submission digest.
    assert_eq!(
        one.submit(
            &lease,
            done.submit.result.clone(),
            &[(PART_KPROOF, &packed)]
        )
        .await,
        accepted
    );
    assert_eq!(bucket.reads(), 1);
    assert_eq!(bell.0.load(Ordering::SeqCst), 1);
    assert!(rig.rendered().contains("pmev_r2_uploads_staged_total 1\n"));
    assert!(rig
        .rendered()
        .contains(&format!("pmev_r2_upload_bytes_total {}\n", packed.len())));
    let view = rig.store.job_status("L1", "first").unwrap().unwrap().view;
    assert!(view.signed.is_none());
    assert_ne!(view.state, JobState::Completed);
    let queue = rig.store.pending_verifications(None, 10).unwrap();
    assert_eq!(queue.len(), 1);
    assert_eq!(queue[0].lease.lease_id, lease.lease_id);
    assert_eq!(queue[0].kproof_sha256, Some(sha(&plain)));
    assert_eq!(queue[0].kproof_size_bytes, Some(plain.len() as u64));
    assert!(!queue[0].has_quorum);
    public_text(&rig.rendered());

    // Both members were authorized at claim time. Revocation must take effect at completion.
    rig.members.known.lock().unwrap().remove(&two.token);
    refused(
        &complete(&two, &completion(&foreign, &second)).await,
        401,
        "unauthorized",
    );
    assert_eq!(bucket.reads(), 1);
}

#[tokio::test]
async fn put_and_completion_expire_before_the_lease_and_can_be_renewed() {
    let bucket = Bucket::serve().await;
    let (rig, bell) = bucket.rig(4, false).await;
    let node = rig.node(1).await;
    rig.enqueue("expires");
    let lease = node.begin().await;
    let bytes = kproof(1024);
    let request = ticket(&node, &lease, &bytes, &bytes, BlobEncoding::Identity);
    let first = grant(&node, &request).await;
    assert!(first.expires_at_ms <= now_ms() + 4000);
    assert_eq!(
        put(&rig, &first, &bytes, &request.encoded_sha256).await,
        200
    );
    let delay = (first.expires_at_ms + 50).saturating_sub(now_ms());
    tokio::time::sleep(Duration::from_millis(delay)).await;
    assert_eq!(
        put(&rig, &first, &bytes, &request.encoded_sha256).await,
        403
    );
    refused(
        &complete(&node, &completion(&request, &first)).await,
        409,
        "incomplete_upload",
    );
    assert_eq!(bucket.reads(), 0);
    assert_eq!(bell.0.load(Ordering::SeqCst), 0);
    assert_eq!(node.renew(&lease).await.0, 200);

    let renewed = grant(&node, &request).await;
    assert!(renewed.upload_id != first.upload_id);
    assert_eq!(
        put(&rig, &renewed, &bytes, &request.encoded_sha256).await,
        200
    );
    assert_eq!(
        complete(&node, &completion(&request, &renewed)).await.0,
        200
    );
    assert_eq!(bell.0.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn an_outstanding_ticket_and_its_acknowledgement_survive_restarts() {
    let bucket = Bucket::serve().await;
    let dir = Arc::new(TempDir::new().unwrap());
    let (old, _) = bucket.rig_in(dir.clone(), 120, false).await;
    let node = old.node(1).await;
    old.enqueue("restart");
    let lease = node.begin().await;
    let plain = kproof(1024);
    let request = ticket(&node, &lease, &plain, &plain, BlobEncoding::Identity);
    let issued = grant(&node, &request).await;
    let done = completion(&request, &issued);
    assert_eq!(
        put(&old, &issued, &plain, &request.encoded_sha256).await,
        200
    );
    old.shutdown().await;

    let (middle, bell) = bucket.rig_in(dir.clone(), 120, false).await;
    let accepted = complete(&middle.node(1).await, &done).await;
    assert_eq!(accepted.0, 200);
    assert_eq!(bell.0.load(Ordering::SeqCst), 1);
    middle.shutdown().await;

    bucket.objects.lock().unwrap().clear();
    let (new, bell) = bucket.rig_in(dir, 120, false).await;
    assert_eq!(complete(&new.node(1).await, &done).await, accepted);
    assert_eq!(bell.0.load(Ordering::SeqCst), 0);
    assert_eq!(bucket.reads(), 1);
    assert_eq!(new.state("restart"), InternalJobState::VerifyingCentral);
    assert!(new.vault.read(&request.kproof.kproof_sha256).is_ok());
}

#[tokio::test]
async fn missing_or_damaged_objects_never_reach_the_vault_or_final_review() {
    // This test's runtime and HTTP handlers run on the same thread.
    let log = tempfile::NamedTempFile::new().unwrap();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(Mutex::new(log.reopen().unwrap()))
        .finish();
    let _capture = tracing::subscriber::set_default(subscriber);
    tracing::info!("checking R2 errors");
    let bucket = Bucket::serve().await;
    let (rig, bell) = bucket.rig(120, false).await;
    let node = rig.node(1).await;
    rig.enqueue("integrity");
    let lease = node.begin().await;
    let plain = kproof(20_000);
    let packed = zstd::bulk::compress(&plain, 1).unwrap();
    let good = ticket(&node, &lease, &plain, &packed, BlobEncoding::Zstd);
    let missing = grant(&node, &good).await;
    let wrong_method = rig
        .http
        .get(&missing.put_url)
        .send()
        .await
        .map_err(reqwest::Error::without_url)
        .unwrap();
    assert_eq!(wrong_method.status(), 403);
    let done = completion(&good, &missing);
    refused(&complete(&node, &done).await, 409, "incomplete_upload");
    // A provider that serves a truncated object with a matching short
    // Content-Length must still be rejected against the ticket.
    let object_key = Url::parse(&missing.put_url).unwrap().path().to_owned();
    bucket
        .objects
        .lock()
        .unwrap()
        .insert(object_key, Bytes::copy_from_slice(&packed[1..]));
    refused(&complete(&node, &done).await, 400, "invalid_request");

    // The signed metadata, encoded bytes, decoded bytes, and header are separate checks.
    // Each PUT is valid from S3's point of view.
    let mut wrong_encoded = good.clone();
    wrong_encoded.encoded_sha256 = sha(b"different wire bytes");
    let mut wrong_plain = good.clone();
    wrong_plain.kproof.kproof_sha256 = sha(b"different decoded bytes");
    let mut wrong_size = good.clone();
    wrong_size.kproof.kproof_size_bytes -= 1;
    let text = b"not a certificate";
    let invalid = ticket(&node, &lease, text, text, BlobEncoding::Identity);
    for (request, bytes) in [
        (wrong_encoded, packed.as_slice()),
        (wrong_plain, packed.as_slice()),
        (wrong_size, packed.as_slice()),
        (invalid, &text[..]),
    ] {
        let issued = grant(&node, &request).await;
        assert_eq!(
            put(&rig, &issued, bytes, &request.encoded_sha256).await,
            200
        );
        let answer = complete(&node, &completion(&request, &issued)).await;
        refused(&answer, 400, "invalid_request");
        assert!(rig.vault.read(&request.kproof.kproof_sha256).is_err());
        assert!(rig.vault.read(&sha(&plain)).is_err());
        assert_eq!(rig.staged(), 0);
        assert_eq!(rig.state("integrity"), InternalJobState::Leased);
        assert_eq!(bell.0.load(Ordering::SeqCst), 0);
    }
    public_text(&rig.rendered());
    let retry = grant(&node, &good).await;
    assert_eq!(put(&rig, &retry, &packed, &good.encoded_sha256).await, 200);
    assert_eq!(complete(&node, &completion(&good, &retry)).await.0, 200);
    assert_eq!(bell.0.load(Ordering::SeqCst), 1);
    let logs = std::fs::read_to_string(log.path()).unwrap();
    assert!(logs.contains("checking R2 errors"));
    public_text(&logs);
}

#[tokio::test]
async fn authenticated_lease_checks_precede_object_access() {
    let bucket = Bucket::serve().await;
    let (rig, bell) = bucket.rig(120, false).await;
    for path in [PATH_KPROOF_UPLOAD_TICKET, PATH_KPROOF_UPLOAD_COMPLETE] {
        let mut stream = TcpStream::connect(rig.address).await.unwrap();
        let head = format!("POST {path} HTTP/1.1\r\nhost: x\r\nconnection: close\r\ncontent-type: application/json\r\ncontent-length: 1234\r\n\r\n");
        stream.write_all(head.as_bytes()).await.unwrap();
        let answer = tokio::time::timeout(Duration::from_secs(1), read_all(&mut stream))
            .await
            .expect("edge waited for an unauthorized request body");
        assert!(answer.starts_with("HTTP/1.1 401"));
    }
    let draft = rig.stranger(1, "draft_verifier");
    assert_eq!(draft.heartbeat(true).await.0, 200);
    rig.enqueue_as(
        lean_payload("draft", DRAFT_CAPABILITY, GOOD),
        JobSchedule::default(),
    );
    let lease = lease_of(&claim(&draft, DRAFT_CAPABILITY, false).await);
    assert_eq!(draft.start(&lease).await.0, 200);
    let bytes = kproof(1024);
    let request = ticket(&draft, &lease, &bytes, &bytes, BlobEncoding::Identity);
    refused(
        &draft.json(PATH_KPROOF_UPLOAD_TICKET, &request).await,
        401,
        "unauthorized",
    );

    let node = rig.node(2).await;
    rig.enqueue("stale");
    let lease = node.begin().await;
    let request = ticket(&node, &lease, &bytes, &bytes, BlobEncoding::Identity);
    let mut too_big = request.clone();
    too_big.kproof.kproof_size_bytes = MAX_DIRECT_KPROOF_BYTES + 1;
    too_big.kproof.encoded_size_bytes = MAX_DIRECT_KPROOF_BYTES + 1;
    let raw = serde_json::to_vec(&too_big).unwrap();
    refused(
        &node
            .send(PATH_KPROOF_UPLOAD_TICKET, "application/json", raw)
            .await,
        400,
        "invalid_request",
    );
    let issued = grant(&node, &request).await;
    let done = completion(&request, &issued);
    let mut injected = serde_json::to_value(&done).unwrap();
    injected["object_url"] = format!("{}/outside", bucket.origin).into();
    let raw = serde_json::to_vec(&injected).unwrap();
    refused(
        &node
            .send(PATH_KPROOF_UPLOAD_COMPLETE, "application/json", raw)
            .await,
        400,
        "invalid_request",
    );
    rig.store.reap_expired(now_ms() + 3_600_000, 10).unwrap();
    refused(
        &node.json(PATH_KPROOF_UPLOAD_TICKET, &request).await,
        409,
        "stale_lease",
    );
    refused(&complete(&node, &done).await, 409, "stale_lease");
    assert_eq!(bucket.reads(), 0);
    assert_eq!(bell.0.load(Ordering::SeqCst), 0);
    assert_eq!(rig.staged(), 0);
}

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
