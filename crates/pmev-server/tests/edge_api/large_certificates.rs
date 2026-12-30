/// Three chunks with different contents.
fn large_kproof() -> Vec<u8> {
    let mut bytes = kproof(20 << 20);
    for (n, block) in bytes[16..].chunks_mut(1 << 16).enumerate() {
        block.fill(n as u8);
    }
    bytes
}

fn report_of(plain: &[u8]) -> KproofReport {
    match uploaded(plain, plain, BlobEncoding::Identity) {
        EdgeResult::KproofUploaded(report) => report,
        _ => unreachable!(),
    }
}

fn piece(plain: &[u8], index: u32) -> Option<(u32, &[u8])> {
    let chunk = plain
        .chunks(KPROOF_CHUNK_BYTES as usize)
        .nth(index as usize);
    Some((index, chunk.unwrap()))
}

fn missing(answer: &Answer) -> Vec<u32> {
    assert_eq!(answer.0, 200, "{:?}", code(answer));
    KproofChunkResponse::decode(&answer.1).unwrap().missing
}

fn chunk_directories(rig: &Rig) -> usize {
    let dir = rig.dir.path().join("edge").join("chunks");
    std::fs::read_dir(dir).unwrap().count()
}

#[tokio::test]
async fn a_large_certificate_arrives_in_any_order_and_across_a_restart() {
    let plain = large_kproof();
    let report = report_of(&plain);
    let result = EdgeResult::KproofUploaded(report.clone());
    let old = rig().await;
    let node = old.node(1).await;
    old.enqueue("r1");
    let lease = node.begin().await;
    assert_eq!(missing(&node.chunk(&lease, &report, None).await), [0, 1, 2]);
    let put = node.chunk(&lease, &report, piece(&plain, 2)).await;
    assert_eq!(missing(&put), [0, 1]);
    for _ in 0..2 {
        let put = node.chunk(&lease, &report, piece(&plain, 0)).await;
        assert_eq!(missing(&put), [1]);
    }
    let early = node.submit(&lease, result.clone(), &[]).await;
    refused(&early, 409, "incomplete_upload");

    let dir = old.dir.clone();
    old.shutdown().await;
    let new = rig_in(dir, EdgeHooks::default(), |_| {}).await;
    let node = new.node(1).await;
    assert_eq!(missing(&node.chunk(&lease, &report, None).await), [1]);
    let put = node.chunk(&lease, &report, piece(&plain, 1)).await;
    assert_eq!(missing(&put), [0u32; 0]);
    let first = node.submit(&lease, result.clone(), &[]).await;
    assert_eq!(first.0, 200, "{:?}", code(&first));
    let answer = SubmitResultResponse::decode(&first.1).unwrap();
    assert_eq!(answer.disposition, SubmitDisposition::VerifyingCentral);
    let mut kept = Vec::new();
    std::io::Read::read_to_end(&mut new.vault.read(&sha(&plain)).unwrap(), &mut kept).unwrap();
    assert!(kept == plain);
    assert_eq!((chunk_directories(&new), new.staged()), (0, 0));
    assert_eq!(node.submit(&lease, result, &[]).await, first);
    let late = node.chunk(&lease, &report, piece(&plain, 1)).await;
    refused(&late, 409, "stale_lease");
}

#[tokio::test]
async fn bad_chunks_are_refused_and_wrong_ones_start_over() {
    let rig = rig().await;
    let (node, other) = (rig.node(1).await, rig.node(2).await);
    rig.enqueue("r1");
    let lease = lease_of(&node.claim().await);
    let plain = large_kproof();
    let report = report_of(&plain);
    refused(&node.chunk(&lease, &report, None).await, 409, "not_started");
    assert_eq!(node.start(&lease).await.0, 200);
    let stranger = other.chunk(&lease, &report, piece(&plain, 0)).await;
    refused(&stranger, 409, "stale_lease");

    // The configured limit, and one byte more: refused by the announcement alone.
    let sized = |size: u64| KproofReport {
        kproof_size_bytes: size,
        encoded_size_bytes: size,
        ..report.clone()
    };
    let largest = node.chunk(&lease, &sized(64 << 20), None).await;
    assert_eq!(missing(&largest).len(), 8);
    let larger = sized((64 << 20) + 1);
    let answer = node.chunk(&lease, &larger, None).await;
    refused(&answer, 413, "payload_too_large");
    let answer = node
        .submit(&lease, EdgeResult::KproofUploaded(larger), &[])
        .await;
    refused(&answer, 413, "payload_too_large");
    // Small ones belong into the result itself.
    let answer = node.chunk(&lease, &sized(1 << 20), None).await;
    refused(&answer, 400, "invalid_request");

    // Another announcement replaces the first. Chunks of a wrong length or beyond the end.
    let short = &plain[..1000];
    let full = &plain[..KPROOF_CHUNK_BYTES as usize];
    for (wrong, status, error) in [
        ((0, short), 400, "invalid_request"),
        ((2, full), 400, "invalid_request"),
        ((3, short), 400, "invalid_request"),
        ((3, full), 400, "invalid_request"),
    ] {
        let answer = node.chunk(&lease, &report, Some(wrong)).await;
        refused(&answer, status, error);
    }
    // A digest that does not fit the bytes.
    let request = KproofChunkRequest {
        protocol_version: EDGE_PROTOCOL_VERSION,
        worker_id: node.worker_id.clone(),
        lease: lease.clone(),
        kproof: report.clone(),
        chunk: Some(ChunkRef {
            index: 2,
            sha256: sha(b"other"),
        }),
    };
    let body = form(&request, &[(PART_CHUNK, piece(&plain, 2).unwrap().1)]);
    let answer = node.send(PATH_KPROOF_CHUNK, &form_type(), body).await;
    refused(&answer, 400, "invalid_request");
    assert_eq!(missing(&node.chunk(&lease, &report, None).await), [0, 1, 2]);

    // Every chunk is what it claims to be, but together they are something else.
    let mut altered = plain.clone();
    altered[KPROOF_CHUNK_BYTES as usize + 5] ^= 1;
    for index in 0..3 {
        node.chunk(&lease, &report, piece(&altered, index)).await;
    }
    let result = EdgeResult::KproofUploaded(report.clone());
    let answer = node.submit(&lease, result.clone(), &[]).await;
    refused(&answer, 400, "invalid_request");
    assert_eq!(rig.staged(), 0);
    assert!(rig.vault.read(&report.kproof_sha256).is_err());
    assert_eq!(rig.state("r1"), InternalJobState::Leased);
    assert_eq!(missing(&node.chunk(&lease, &report, None).await), [0, 1, 2]);
    for index in 0..3 {
        node.chunk(&lease, &report, piece(&plain, index)).await;
    }
    assert_eq!(node.submit(&lease, result, &[]).await.0, 200);
}

/// Latest time the lease can be renewed to. Asking does not change it any more.
fn latest_end(rig: &Rig, node: &Node, lease: &LeaseRef) -> u64 {
    let real = rig.store.find_lease(&lease.lease_id).unwrap().unwrap();
    rig.store
        .extend_for_upload(&real.lease.lease_ref(), &node.worker_id, 0, now_ms())
        .unwrap()
}

/// The timeout of the job, the usual grace, and the size at 128 KiB/s.
fn longest_run(size: usize) -> u64 {
    180_000 + 600_000 + (size as u64 * 1000).div_ceil(128 * 1024)
}

#[tokio::test]
async fn a_slow_upload_lives_as_long_as_new_chunks_arrive() {
    let stall = Duration::from_secs(4);
    let rig = rig_with(EdgeHooks::default(), |c| c.upload_stall = stall).await;
    let node = rig.node(1).await;
    rig.enqueue("r1");
    let before = now_ms();
    let lease = node.begin().await;
    let after = now_ms();
    let plain = large_kproof();
    let report = report_of(&plain);
    let began = Instant::now();
    node.chunk(&lease, &report, None).await;
    let started = latest_end(&rig, &node, &lease) - longest_run(plain.len());
    assert!((before..=after).contains(&started), "{started}");
    for index in 0..3 {
        tokio::time::sleep(stall * 2 / 5).await;
        let answer = node.renew(&lease).await;
        assert_eq!(answer.0, 200, "{:?}", code(&answer));
        let answer = RenewResponse::decode(&answer.1).unwrap();
        // The node need not know what limits its lease, it just goes on.
        assert!(!answer.cancel);
        assert!(answer.expires_at_ms <= now_ms() + stall.as_millis() as u64);
        let put = node.chunk(&lease, &report, piece(&plain, index)).await;
        assert_eq!(missing(&put).len(), 2 - index as usize);
    }
    assert!(began.elapsed() > stall);
    let result = EdgeResult::KproofUploaded(report);
    let answer = node.submit(&lease, result, &[]).await;
    assert_eq!(answer.0, 200, "{:?}", code(&answer));
}

#[tokio::test]
async fn an_upload_without_new_chunks_loses_its_lease() {
    let stall = Duration::from_secs(3);
    let rig = rig_with(EdgeHooks::default(), |c| c.upload_stall = stall).await;
    let (node, other) = (rig.node(1).await, rig.node(2).await);
    rig.enqueue("r1");
    let lease = node.begin().await;
    let plain = large_kproof();
    let report = report_of(&plain);
    let put = node.chunk(&lease, &report, piece(&plain, 2)).await;
    assert_eq!(missing(&put), [0, 1]);
    let end = Instant::now() + stall * 4;
    // Busy, but only with what the center has already.
    let last = loop {
        assert!(Instant::now() < end, "still alive");
        node.renew(&lease).await;
        let answer = node.chunk(&lease, &report, piece(&plain, 2)).await;
        if answer.0 != 200 {
            break answer;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    };
    refused(&last, 409, "stale_lease");
    refused(&node.renew(&lease).await, 409, "stale_lease");
    tokio::time::sleep(Duration::from_millis(50)).await;
    rig.store.reap_expired(now_ms(), 10).unwrap();
    assert_eq!(rig.state("r1"), InternalJobState::Queued);
    let faults = rig.store.member_faults("member-1", 0).unwrap();
    assert_eq!((faults.runs, faults.faults), (1, 1));
    let next = lease_of(&other.claim().await);
    assert_eq!(rig.behind(&next).0, "r1");
}

#[tokio::test]
async fn a_false_size_does_not_keep_a_job() {
    let stall = Duration::from_secs(4);
    let rig = rig_with(EdgeHooks::default(), |c| {
        c.upload_stall = stall;
        c.max_kproof_bytes = 256 << 20;
    })
    .await;
    let node = rig.node(1).await;
    rig.enqueue("r1");
    let lease = node.begin().await;
    let plain = large_kproof();
    let sized = |size: u64| KproofReport {
        kproof_size_bytes: size,
        encoded_size_bytes: size,
        ..report_of(&plain)
    };
    let began = Instant::now();
    // Announced small, then large: the first size decides how long it may take.
    node.chunk(&lease, &sized(17 << 20), None).await;
    let end = latest_end(&rig, &node, &lease);
    assert_eq!(
        missing(&node.chunk(&lease, &sized(256 << 20), None).await).len(),
        32
    );
    assert_eq!(latest_end(&rig, &node, &lease), end);
    // Announcing something else again and again is no progress.
    for size in 18.. {
        assert!(began.elapsed() < stall * 3, "still alive");
        node.renew(&lease).await;
        let answer = node.chunk(&lease, &sized(size << 20), None).await;
        if answer.0 != 200 {
            refused(&answer, 409, "stale_lease");
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(began.elapsed() < stall * 2, "{:?}", began.elapsed());
}

/// Decision D36: all the slow uploads of one member must not stop the others.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_member_cannot_take_all_upload_slots() {
    let stall = Duration::from_secs(8);
    let rig = rig_with(EdgeHooks::default(), |c| {
        c.upload_stall = stall;
        c.upload_timeouts.total = Duration::from_secs(300);
    })
    .await;
    let plain = large_kproof();
    let report = report_of(&plain);
    let mut streams = Vec::new();
    for n in 0..16u8 {
        let slow = rig.stranger(100 + n, "trusted_verifier");
        rig.members.known.lock().unwrap().insert(
            slow.token.clone(),
            ("member-slow".to_owned(), "trusted_verifier".to_owned()),
        );
        assert_eq!(slow.heartbeat(true).await.0, 200);
        rig.enqueue(&format!("e{n}"));
        let (_, bytes) = piece(&plain, 0).unwrap();
        let request = KproofChunkRequest {
            protocol_version: EDGE_PROTOCOL_VERSION,
            worker_id: slow.worker_id.clone(),
            lease: slow.begin().await,
            kproof: report.clone(),
            chunk: Some(ChunkRef {
                index: 0,
                sha256: sha(bytes),
            }),
        };
        let body = form(&request, &[(PART_CHUNK, bytes)]);
        let head = format!(
            "POST {PATH_KPROOF_CHUNK} HTTP/1.1\r\nhost: x\r\nauthorization: Bearer {}\r\n\
             x-forwarded-for: {}\r\ncontent-type: {}\r\ncontent-length: {}\r\n\r\n",
            slow.token,
            slow.address,
            form_type(),
            body.len()
        );
        let mut stream = TcpStream::connect(rig.address).await.unwrap();
        stream.write_all(head.as_bytes()).await.unwrap();
        stream.write_all(&body[..65536]).await.unwrap();
        streams.push(tokio::spawn(async move {
            for part in body[65536..].chunks(1024) {
                tokio::time::sleep(Duration::from_millis(500)).await;
                if stream.write_all(part).await.is_err() {
                    break;
                }
            }
        }));
    }
    // Some of them are being received, but no more than one member may have.
    rig.eventually("four are received", |rig| rig.staged() == 4)
        .await;
    let node = rig.node(1).await;
    rig.enqueue("honest");
    let lease = node.begin().await;
    assert_eq!(rig.behind(&lease).0, "honest");
    let began = Instant::now();
    for index in 0..3 {
        let put = node.chunk(&lease, &report, piece(&plain, index)).await;
        assert_eq!(missing(&put).len(), 2 - index as usize);
    }
    let answer = node
        .submit(&lease, EdgeResult::KproofUploaded(report), &[])
        .await;
    assert_eq!(answer.0, 200, "{:?}", code(&answer));
    assert!(began.elapsed() < stall);
    assert_eq!(rig.store.member_faults("member-1", 0).unwrap().faults, 0);
    assert_eq!(rig.staged(), 4);
    for stream in streams {
        stream.abort();
    }
}
