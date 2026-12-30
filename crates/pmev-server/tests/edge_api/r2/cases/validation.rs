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
