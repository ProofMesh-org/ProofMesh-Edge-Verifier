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
