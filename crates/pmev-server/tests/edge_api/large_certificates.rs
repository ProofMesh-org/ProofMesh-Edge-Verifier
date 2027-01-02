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

const UPLOAD_WINDOW: Duration = Duration::from_secs(4);

#[derive(Clone, Copy, Debug)]
struct UploadSpan {
    sent: Instant,
    received: Instant,
}

/// A new chunk starts its own window. Otherwise the last real progress still
/// determines the time left, even if UTC moved between the two requests.
async fn checked_upload(
    node: &Node<'_>,
    lease: &LeaseRef,
    progress: Option<UploadSpan>,
    request: impl std::future::Future<Output = Answer>,
) -> (UploadSpan, Answer, u64) {
    let sent = Instant::now();
    let sent_ms = now_ms();
    let answer = request.await;
    let received_ms = now_ms();
    let received = Instant::now();
    assert_eq!(answer.0, 200, "{:?}", code(&answer));
    let current = UploadSpan { sent, received };
    let origin = progress.unwrap_or(current);
    let deadline = node
        .rig
        .store
        .pending_upload_expiry(&lease.lease_id)
        .unwrap()
        .unwrap();

    // The server samples progress and remaining time inside the respective
    // requests. Subtract at full precision before rounding down to milliseconds.
    let left = |elapsed| UPLOAD_WINDOW.saturating_sub(elapsed).as_millis() as u64;
    let earliest = sent_ms + left(received.duration_since(origin.sent));
    let latest = received_ms + left(sent.saturating_duration_since(origin.received));
    assert!(
        sent_ms <= received_ms && (earliest..=latest).contains(&deadline),
        "deadline {deadline} outside {earliest}..={latest}, UTC {sent_ms}..={received_ms}, \
         progress {origin:?}, request {current:?}"
    );
    if progress.is_some() {
        // Require a measurable gap. A reset anywhere in this request must
        // fall strictly outside the interval we just accepted.
        let reset = sent_ms + left(received.duration_since(sent));
        assert!(
            latest < reset,
            "deadline {deadline}, upper bound {latest} overlaps reset {reset}, \
             UTC {sent_ms}..={received_ms}, progress {origin:?}, request {current:?}"
        );
    }
    (current, answer, deadline)
}

async fn checked_chunk(
    node: &Node<'_>,
    lease: &LeaseRef,
    report: &KproofReport,
    chunk: Option<(u32, &[u8])>,
    expected: &[u32],
    progress: Option<UploadSpan>,
) -> UploadSpan {
    let (span, answer, _) =
        checked_upload(node, lease, progress, node.chunk(lease, report, chunk)).await;
    assert_eq!(missing(&answer), expected);
    span
}

async fn checked_renewal(
    node: &Node<'_>,
    lease: &LeaseRef,
    queued: Option<&KproofReport>,
    progress: Option<UploadSpan>,
) -> UploadSpan {
    let request = async {
        if let Some(report) = queued {
            let response = queued_upload_renewal(node, lease, report)
                .send()
                .await
                .unwrap();
            (
                response.status().as_u16(),
                response.bytes().await.unwrap().to_vec(),
            )
        } else {
            node.renew(lease).await
        }
    };
    let (span, answer, deadline) = checked_upload(node, lease, progress, request).await;
    let reply = RenewResponse::decode(&answer.1).unwrap();
    assert!(!reply.cancel);
    assert_eq!(reply.expires_at_ms, deadline);
    span
}

#[tokio::test]
async fn a_slow_upload_lives_as_long_as_new_chunks_arrive() {
    let rig = rig_with(EdgeHooks::default(), |c| c.upload_stall = UPLOAD_WINDOW).await;
    let node = rig.node(1).await;
    rig.enqueue("r1");
    let before = now_ms();
    let lease = node.begin().await;
    let after = now_ms();
    // Spread 4.8 s over six real chunks to leave room for clock adjustments.
    let mut plain = kproof(44 << 20);
    for (index, block) in plain.chunks_mut(KPROOF_CHUNK_BYTES as usize).enumerate() {
        block[16] = index as u8;
    }
    let report = report_of(&plain);
    let began = Instant::now();
    let indices = [0, 1, 2, 3, 4, 5];
    assert_eq!(report.chunk_count(), indices.len() as u32);
    let mut progress = checked_chunk(&node, &lease, &report, None, &indices, None).await;
    let started = latest_end(&rig, &node, &lease) - longest_run(plain.len());
    assert!((before..=after).contains(&started), "{started}");
    for (position, &index) in indices.iter().enumerate() {
        tokio::time::sleep(UPLOAD_WINDOW / 5).await;
        checked_renewal(&node, &lease, None, Some(progress)).await;
        progress = checked_chunk(
            &node,
            &lease,
            &report,
            piece(&plain, index),
            &indices[position + 1..],
            None,
        )
        .await;
    }
    assert!(began.elapsed() > UPLOAD_WINDOW);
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
    let end = rig
        .store
        .pending_upload_expiry(&lease.lease_id)
        .unwrap()
        .unwrap();
    wait_for_upload_expiry(end).await;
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

async fn wait_for_upload_expiry(end: u64) {
    // A backward wall-clock step can leave the lease valid after a monotonic sleep.
    let after_expiry = end + 20;
    tokio::time::timeout(Duration::from_secs(8), async {
        loop {
            let remaining = after_expiry.saturating_sub(now_ms());
            if remaining == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(remaining)).await;
        }
    })
    .await
    .expect("wall clock did not reach the lease expiry");
    assert!(now_ms() >= end);
}

/// Send the metadata and enough of a chunk for the listener to start staging it.
async fn begin_chunk(
    node: &Node<'_>,
    lease: LeaseRef,
    report: &KproofReport,
    index: u32,
    bytes: &[u8],
) -> (TcpStream, Vec<u8>) {
    let request = KproofChunkRequest {
        protocol_version: EDGE_PROTOCOL_VERSION,
        worker_id: node.worker_id.clone(),
        lease,
        kproof: report.clone(),
        chunk: Some(ChunkRef {
            index,
            sha256: sha(bytes),
        }),
    };
    let body = form(&request, &[(PART_CHUNK, bytes)]);
    let head = format!(
        "POST {PATH_KPROOF_CHUNK} HTTP/1.1\r\nhost: x\r\nconnection: close\r\nauthorization: Bearer {}\r\n\
         x-forwarded-for: {}\r\ncontent-type: {}\r\ncontent-length: {}\r\n\r\n",
        node.token,
        node.address,
        form_type(),
        body.len()
    );
    let mut stream = TcpStream::connect(node.rig.address).await.unwrap();
    stream.write_all(head.as_bytes()).await.unwrap();
    stream.write_all(&body[..65536]).await.unwrap();
    (stream, body)
}

#[tokio::test]
async fn a_chunk_finishing_after_expiry_cannot_revive_the_lease() {
    late_last_chunk(false).await;
}

#[tokio::test]
async fn a_chunk_finishing_after_lease_expiry_but_before_stall_is_refused() {
    late_last_chunk(true).await;
}

async fn late_last_chunk(only_utc: bool) {
    use tokio::io::AsyncReadExt;

    let rig = rig_with(EdgeHooks::default(), |c| {
        c.upload_stall = Duration::from_secs(if only_utc { 30 } else { 4 });
        // Exercise lease expiry, keeping the HTTP body reader alive past it.
        c.upload_timeouts.idle = Duration::from_secs(10);
    })
    .await;
    let (node, other) = (rig.node(1).await, rig.node(2).await);
    let plain = large_kproof();
    let report = report_of(&plain);
    rig.enqueue("r1");
    let lease = node.begin().await;
    let began = Instant::now();
    for index in 0..2 {
        let put = node.chunk(&lease, &report, piece(&plain, index)).await;
        assert_eq!(missing(&put).len(), 2 - index as usize);
    }
    let (_, bytes) = piece(&plain, 2).unwrap();
    let (mut stream, body) = begin_chunk(&node, lease.clone(), &report, 2, bytes).await;
    rig.eventually("last chunk in flight", |r| r.staged() == 1)
        .await;
    let held = rig
        .store
        .find_lease(&lease.lease_id)
        .unwrap()
        .unwrap()
        .lease;
    let end = if only_utc {
        // Shorten just the lease after the body reader has admitted this chunk.
        rig.store
            .renew(&held.lease_ref(), &node.worker_id, 500, now_ms())
            .unwrap()
    } else {
        held.expires_at_ms
    };
    assert!(now_ms() < end);
    // The last millisecond is usable, but a fresh TTL cannot revive an expired lease.
    let renew = |now, ttl| {
        rig.store
            .renew(&held.lease_ref(), &node.worker_id, ttl, now)
    };
    assert_eq!(renew(end - 1, 1), Ok(end));
    for now in [end, end + 1] {
        assert!(matches!(
            renew(now, 4_000),
            Err(pmev_store::StoreError::StaleLease(_))
        ));
    }
    wait_for_upload_expiry(end).await;
    stream.write_all(&body[65536..]).await.unwrap();
    let mut response = String::new();
    tokio::time::timeout(
        Duration::from_secs(10),
        stream.read_to_string(&mut response),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(response.starts_with("HTTP/1.1 409 ") && response.contains("stale_lease"));
    if only_utc {
        assert!(began.elapsed() < Duration::from_secs(30));
    }
    assert_eq!(rig.state("r1"), InternalJobState::Leased);
    refused(&node.renew(&lease).await, 409, "stale_lease");
    let result = EdgeResult::KproofUploaded(report.clone());
    refused(&node.submit(&lease, result, &[]).await, 409, "stale_lease");
    assert!(rig.vault.read(&report.kproof_sha256).is_err());
    assert!(rig
        .store
        .pending_verifications(None, 10)
        .unwrap()
        .is_empty());
    let original = rig.dir.path().join("edge/chunks").join(&lease.lease_id);
    assert!(original.join("0").is_file());
    assert!(original.join("1").is_file());
    assert!(!original.join("2").try_exists().unwrap());
    rig.store.reap_expired(now_ms(), 10).unwrap();
    let next = other.begin().await;
    assert_ne!(next.lease_id, lease.lease_id);
    assert_eq!(rig.behind(&next).0, "r1");
    assert_eq!(missing(&other.chunk(&next, &report, None).await), [0, 1, 2]);
    assert_eq!(chunk_directories(&rig), 1);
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
        let (mut stream, body) = begin_chunk(&slow, slow.begin().await, &report, 0, bytes).await;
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

// Start the second lease inside the real 30 s cancellation window.
const QUEUED_TIMEOUT_SECS: u32 = 29;

async fn queued_upload_rig() -> Rig {
    queued_upload_rig_with(|_| {}).await
}

async fn queued_upload_rig_with(change: impl FnOnce(&mut EdgeConfig)) -> Rig {
    rig_with_store(
        Arc::new(TempDir::new().unwrap()),
        EdgeHooks::default(),
        change,
        |s| s.run_grace_ms = 0,
    )
    .await
}

async fn start_queued_uploads(rig: &Rig) -> (Node<'_>, LeaseRef, LeaseRef) {
    let node = rig.node(1).await;
    let mut beat = heartbeat(&node.worker_id, true);
    beat.sandbox_slots_free = 2;
    let response = node
        .post(PATH_HEARTBEAT)
        .header("content-type", "application/json")
        .body(beat.encode().unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(
        response.headers()[HEADER_ACCEPT_QUEUED_KPROOF],
        ACCEPT_QUEUED_KPROOF_VALUE
    );
    rig.enqueue("first");
    let first = node.begin().await;
    rig.enqueue_as(
        lean_payload("next", "lean4:l1", GOOD),
        JobSchedule {
            timeout_secs: QUEUED_TIMEOUT_SECS,
            ..JobSchedule::default()
        },
    );
    let next = node.begin().await;
    assert_eq!(rig.behind(&first), ("first".to_owned(), false));
    assert_eq!(rig.behind(&next), ("next".to_owned(), false));
    (node, first, next)
}

fn queued_upload_renewal(
    node: &Node<'_>,
    lease: &LeaseRef,
    report: &KproofReport,
) -> reqwest::RequestBuilder {
    let mut request = renew_request(&node.worker_id, lease);
    request.phase = ExecutionPhase::ExportingKproof;
    node.post(PATH_RENEW)
        .header("content-type", "application/json")
        .header(HEADER_QUEUED_KPROOF, serde_json::to_string(report).unwrap())
        .body(request.encode().unwrap())
}

fn queued_initial_expiry(rig: &Rig) -> u64 {
    let job = rig.store.job("L1", "next").unwrap().unwrap();
    job.first_started_at_ms.unwrap() + u64::from(QUEUED_TIMEOUT_SECS) * 1000
}

// latest_end would consume an unused credit by recording a zero extension.
fn upload_extension_ms(rig: &Rig, lease: &LeaseRef) -> Option<i64> {
    use rusqlite::{Connection, OpenFlags};

    let db = rig.dir.path().join("store/pmev.sqlite3");
    let conn = Connection::open_with_flags(db, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    conn.query_row(
        "SELECT upload_extension_ms FROM job_leases WHERE lease_id = ?1",
        [&lease.lease_id],
        |row| row.get(0),
    )
    .unwrap()
}

#[tokio::test]
async fn queued_handoff_preserves_the_stall_window_until_a_new_chunk_arrives() {
    let first_bytes = large_kproof();
    let next_bytes = kproof((16 << 20) + 1);
    let a = report_of(&first_bytes);
    let b = report_of(&next_bytes);
    let credit = i64::try_from((b.encoded_size_bytes * 1000).div_ceil(128 * 1024)).unwrap();
    let rig = queued_upload_rig_with(|c| c.upload_stall = UPLOAD_WINDOW).await;
    let (node, first, next) = start_queued_uploads(&rig).await;
    let chunks = rig.dir.path().join("edge/chunks");
    let queued = chunks.join(&next.lease_id);
    let check_reservation = || {
        assert_eq!(upload_extension_ms(&rig, &next), Some(credit));
        assert!(queued.join("queued.json").is_file());
        assert_eq!(std::fs::read_dir(&queued).unwrap().count(), 1);
    };

    // Leave the first certificate complete but uncommitted.
    for index in 0..3 {
        let put = node.chunk(&first, &a, piece(&first_bytes, index)).await;
        assert_eq!(missing(&put).len(), 2 - index as usize);
    }
    assert_eq!(upload_extension_ms(&rig, &next), None);
    let reserved = checked_renewal(&node, &next, Some(&b), None).await;
    check_reservation();
    assert_eq!(node.chunk(&next, &b, None).await.0, 503);
    check_reservation();
    tokio::time::sleep(UPLOAD_WINDOW / 5).await;
    // The ordinary renewal may already suffice despite the notice header.
    checked_renewal(&node, &next, Some(&b), Some(reserved)).await;
    check_reservation();

    let ack = node
        .submit(&first, EdgeResult::KproofUploaded(a), &[])
        .await;
    assert_eq!(ack.0, 200, "{:?}", code(&ack));
    let pending = rig.store.pending_verifications(None, 10).unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].lease.lease_id, first.lease_id);
    assert!(!chunks.join(&first.lease_id).exists());
    check_reservation();

    // Promote without sending data, so progress cannot mask a window reset.
    checked_chunk(&node, &next, &b, None, &[0, 1, 2], Some(reserved)).await;
    assert!(queued.join("announced.json").is_file());
    assert!(!queued.join("queued.json").exists());
    assert_eq!(upload_extension_ms(&rig, &next), Some(credit));
    checked_renewal(&node, &next, None, Some(reserved)).await;

    // Retry the one-byte tail so hashing a full chunk cannot mask a reset.
    let first_piece = piece(&next_bytes, 2);
    let progress = checked_chunk(&node, &next, &b, first_piece, &[0, 1], None).await;
    tokio::time::sleep(UPLOAD_WINDOW / 5).await;
    checked_chunk(&node, &next, &b, first_piece, &[0, 1], Some(progress)).await;
    checked_chunk(&node, &next, &b, None, &[0, 1], Some(progress)).await;
    checked_renewal(&node, &next, None, Some(progress)).await;
    for index in 0..2 {
        let put = node.chunk(&next, &b, piece(&next_bytes, index)).await;
        assert_eq!(missing(&put).len(), 1 - index as usize);
    }
    assert_eq!(upload_extension_ms(&rig, &next), Some(credit));

    let result = EdgeResult::KproofUploaded(b);
    let accepted = node.submit(&next, result.clone(), &[]).await;
    assert_eq!(accepted.0, 200, "{:?}", code(&accepted));
    assert_eq!(node.submit(&next, result, &[]).await, accepted);
    refused(
        &node.submit(&next, failed("changed"), &[]).await,
        409,
        "stale_lease",
    );
    let pending = rig.store.pending_verifications(None, 10).unwrap();
    assert_eq!(pending.len(), 2);
    for lease in [&first, &next] {
        assert!(pending.iter().any(|p| p.lease.lease_id == lease.lease_id));
    }
    assert_eq!(chunk_directories(&rig), 0);
}

#[tokio::test]
async fn queued_notice_requires_a_predecessor_with_time_left_on_its_stall_clock() {
    let report = report_of(&large_kproof());
    let rig = queued_upload_rig_with(|c| c.upload_stall = UPLOAD_WINDOW).await;
    let (node, first, next) = start_queued_uploads(&rig).await;
    let expires = queued_initial_expiry(&rig);
    assert_eq!(missing(&node.chunk(&first, &report, None).await), [0, 1, 2]);

    // Model a backward UTC step without changing the machine clock. Only
    // the store lease gets more time. The monotonic upload clock runs out.
    let held = rig
        .store
        .find_lease(&first.lease_id)
        .unwrap()
        .unwrap()
        .lease;
    let future = rig
        .store
        .renew(&held.lease_ref(), &node.worker_id, 60_000, now_ms())
        .unwrap();
    tokio::time::sleep(UPLOAD_WINDOW).await;
    refused(&node.renew(&first).await, 409, "stale_lease");
    let response = queued_upload_renewal(&node, &next, &report)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let reply = RenewResponse::decode(&response.bytes().await.unwrap()).unwrap();
    assert!(reply.cancel);
    assert_eq!(reply.expires_at_ms, expires);
    assert_eq!(
        rig.store.pending_upload_expiry(&next.lease_id).unwrap(),
        Some(expires)
    );
    assert_eq!(upload_extension_ms(&rig, &next), None);
    assert_eq!(
        rig.store.pending_upload_expiry(&first.lease_id).unwrap(),
        Some(future)
    );
    assert!(now_ms() < future);
    assert_eq!(chunk_directories(&rig), 1);
    assert!(rig
        .dir
        .path()
        .join("edge/chunks")
        .join(&first.lease_id)
        .join("announced.json")
        .is_file());
}

#[tokio::test]
async fn queued_certificate_gets_one_size_credit_without_a_second_upload_slot() {
    let rig = queued_upload_rig().await;
    let (node, first, next) = start_queued_uploads(&rig).await;
    let mut bytes = large_kproof();
    let a = report_of(&bytes);
    let mut b = a.clone();
    bytes[32] ^= 1;
    b.kproof_sha256 = sha(&bytes);
    bytes[32] ^= 1;

    let renew = |report: &KproofReport| queued_upload_renewal(&node, &next, report);
    assert_eq!(chunk_directories(&rig), 0);
    assert_eq!(
        missing(&node.chunk(&first, &a, piece(&bytes, 0)).await),
        [1, 2]
    );
    let small = report_of(&bytes[..128]);
    assert_eq!(renew(&small).send().await.unwrap().status(), 400);
    assert_eq!(chunk_directories(&rig), 1);
    for _ in 0..2 {
        let response = renew(&b).send().await.unwrap();
        assert_eq!(response.status(), 200);
        assert!(
            !RenewResponse::decode(&response.bytes().await.unwrap())
                .unwrap()
                .cancel
        );
    }
    let cap = queued_initial_expiry(&rig) + (bytes.len() as u64 * 1000).div_ceil(128 * 1024);
    assert_eq!(latest_end(&rig, &node, &next), cap);
    assert_eq!(node.chunk(&next, &b, None).await.0, 503);
    for i in 1..3 {
        assert_eq!(node.chunk(&first, &a, piece(&bytes, i)).await.0, 200);
    }
    assert_eq!(
        node.submit(&first, EdgeResult::KproofUploaded(a), &[])
            .await
            .0,
        200
    );
    bytes[32] ^= 1;
    for i in 0..3 {
        assert_eq!(node.chunk(&next, &b, piece(&bytes, i)).await.0, 200);
    }
    assert_eq!(latest_end(&rig, &node, &next), cap);
    assert_eq!(
        node.submit(&next, EdgeResult::KproofUploaded(b), &[])
            .await
            .0,
        200
    );
    let pending = rig.store.pending_verifications(None, 10).unwrap();
    assert_eq!(pending.len(), 2);
    assert_ne!(pending[0].lease.lease_id, pending[1].lease.lease_id);
    assert_eq!(chunk_directories(&rig), 0);
}

#[tokio::test]
async fn queued_413_needs_a_timely_resource_report_to_avoid_a_member_fault() {
    let bytes = large_kproof();
    let a = report_of(&bytes);
    // Only metadata goes into the notice. This size is legal on the wire but
    // above the listener's 64 MiB limit.
    let b = KproofReport {
        kproof_sha256: "cd".repeat(32),
        kproof_size_bytes: 65 << 20,
        encoded_size_bytes: 65 << 20,
        encoding: BlobEncoding::Identity,
    };
    let detail = "the center refused the certificate as too large";
    let fault = EdgeResult::InfraFault(InfraFaultReport {
        failure_class: FailureClass::ResourceLimit,
        detail: Some(detail.into()),
    });

    for timely in [false, true] {
        let rig = queued_upload_rig().await;
        let (node, first, next) = start_queued_uploads(&rig).await;
        let history = |job: &str, lease: &LeaseRef| {
            rig.store
                .lease_history("L1", job)
                .unwrap()
                .into_iter()
                .find(|record| record.lease.lease_id == lease.lease_id)
                .unwrap()
        };
        let check_faults = |expected: u32| {
            let counts = rig.store.member_faults("member-1", 0).unwrap();
            assert_eq!((counts.runs, counts.faults), (2, expected));
            let status = rig.store.member_fault_status("member-1", 0, 1).unwrap();
            assert_eq!(status.faults, (expected > 0).then_some(counts));
            assert_eq!(status.unconfirmed_timeouts, 0);
        };
        let expiry = queued_initial_expiry(&rig);
        let original = history("next", &next);
        assert!(original.active);
        assert_eq!(original.state, LeaseState::Started);
        assert_eq!(original.lease.expires_at_ms, expiry);
        let put = node.chunk(&first, &a, piece(&bytes, 0)).await;
        assert_eq!(missing(&put), [1, 2]);
        let uploading = history("first", &first);
        assert!(uploading.active);
        assert_eq!(uploading.state, LeaseState::Started);
        assert!(expiry + 1 < uploading.lease.expires_at_ms);

        let response = queued_upload_renewal(&node, &next, &b)
            .send()
            .await
            .unwrap();
        let answer = (
            response.status().as_u16(),
            response.bytes().await.unwrap().to_vec(),
        );
        refused(&answer, 413, "payload_too_large");
        assert_eq!(history("next", &next), original);
        assert!(now_ms() < expiry);
        assert!(upload_extension_ms(&rig, &first).is_some_and(|ms| ms > 0));
        assert_eq!(upload_extension_ms(&rig, &next), None);
        assert_eq!(chunk_directories(&rig), 1);
        let chunks = rig.dir.path().join("edge/chunks");
        assert!(chunks.join(&first.lease_id).is_dir());
        check_faults(0);

        let check_result = || {
            let record = history("next", &next);
            assert!(!record.active);
            assert_eq!(record.reported_outcome, Some(Outcome::InfraFault));
            assert_eq!(record.kproof_sha256, None);
            let (state, class, reason) = if timely {
                (LeaseState::Faulted, FailureClass::ResourceLimit, detail)
            } else {
                (LeaseState::Expired, FailureClass::Timeout, "lease_expired")
            };
            assert_eq!(record.state, state);
            assert_eq!(record.reported_failure_class, Some(class));
            assert_eq!(record.reported_detail.as_deref(), Some(reason));
            check_faults(u32::from(!timely));
        };
        if timely {
            let answer = node.submit(&next, fault.clone(), &[]).await;
            assert_eq!(answer.0, 200, "{:?}", code(&answer));
            let reply = SubmitResultResponse::decode(&answer.1).unwrap();
            assert_eq!(reply.disposition, SubmitDisposition::Requeued);
            assert!(now_ms() < expiry);
            check_result();
        }
        // Advance only the reaper. A second sweep must not charge another fault.
        rig.store.reap_expired(expiry + 1, 10).unwrap();
        check_result();
        if !timely {
            let late = node.submit(&next, fault.clone(), &[]).await;
            refused(&late, 409, "stale_lease");
        }
        rig.store.reap_expired(expiry + 1, 10).unwrap();
        check_result();
        assert_eq!(history("first", &first), uploading);
    }
}

#[tokio::test]
async fn queued_notice_does_not_start_a_stall_window_for_a_healthy_lease() {
    let rig = rig().await;
    let node = rig.node(1).await;
    let mut beat = heartbeat(&node.worker_id, false);
    beat.sandbox_slots_free = 2;
    assert_eq!(node.json(PATH_HEARTBEAT, &beat).await.0, 200);
    rig.enqueue("first");
    let first = node.begin().await;
    rig.enqueue("next");
    let next = node.begin().await;
    let size = 17 << 20;
    let report = KproofReport {
        kproof_sha256: "ab".repeat(32),
        kproof_size_bytes: size,
        encoded_size_bytes: size,
        encoding: BlobEncoding::Identity,
    };
    assert_eq!(node.chunk(&first, &report, None).await.0, 200);
    let response = queued_upload_renewal(&node, &next, &report)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(chunk_directories(&rig), 1);
    let started = rig
        .store
        .job("L1", "next")
        .unwrap()
        .unwrap()
        .first_started_at_ms
        .unwrap();
    // latest_end records a zero extension if the credit has not been used.
    assert_eq!(upload_extension_ms(&rig, &next), None);
    assert_eq!(latest_end(&rig, &node, &next), started + longest_run(0));
}

#[tokio::test]
async fn first_queued_notice_after_predecessor_commit_keeps_the_cancel() {
    let mut bytes = large_kproof();
    let a = report_of(&bytes);
    bytes[32] ^= 1;
    let b = report_of(&bytes);
    bytes[32] ^= 1;
    let rig = queued_upload_rig().await;
    let (node, first, next) = start_queued_uploads(&rig).await;
    let expires = queued_initial_expiry(&rig);
    for i in 0..3 {
        let put = node.chunk(&first, &a, piece(&bytes, i)).await;
        assert_eq!(missing(&put).len(), 2 - i as usize);
    }
    assert_eq!(chunk_directories(&rig), 1);

    // Model a worker that has yet to process the first acknowledgement.
    // The HTTP client has already received it. Only its handling is deferred.
    let ack = node
        .submit(&first, EdgeResult::KproofUploaded(a), &[])
        .await;
    assert_eq!(rig.state("first"), InternalJobState::VerifyingCentral);
    assert_eq!(chunk_directories(&rig), 0);

    // This is the next lease's first notice. Its predecessor is already gone.
    let response = queued_upload_renewal(&node, &next, &b)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let reply = RenewResponse::decode(&response.bytes().await.unwrap()).unwrap();
    assert!(reply.cancel);
    assert_eq!(reply.expires_at_ms, expires);
    let history = rig.store.lease_history("L1", "next").unwrap();
    assert_eq!(history.len(), 1);
    let record = &history[0];
    assert_eq!(record.lease.lease_id, next.lease_id);
    assert!(record.active);
    assert_eq!(record.state, LeaseState::Started);
    assert_eq!(record.lease.expires_at_ms, expires);
    assert!(now_ms() < expires);
    assert_eq!(upload_extension_ms(&rig, &next), None);
    assert_eq!(chunk_directories(&rig), 0);

    assert_eq!(ack.0, 200, "{:?}", code(&ack));
    assert_eq!(
        SubmitResultResponse::decode(&ack.1).unwrap().disposition,
        SubmitDisposition::VerifyingCentral
    );
}
