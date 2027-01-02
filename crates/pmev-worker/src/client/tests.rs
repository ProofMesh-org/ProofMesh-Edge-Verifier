use super::transport::refusal;
use super::*;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};

fn token() -> Token {
    Token::parse("pmt_unit_test_token").unwrap()
}

fn read_request_header(stream: &TcpStream, wanted: &str) -> Option<String> {
    let mut reader = BufReader::new(stream);
    let mut selected = None;
    let mut length = 0;
    for line in reader.by_ref().lines() {
        let line = line.unwrap();
        if line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            if name.eq_ignore_ascii_case(wanted) {
                selected = Some(value.trim().to_owned());
            }
            if name.eq_ignore_ascii_case("content-length") {
                length = value.trim().parse().unwrap();
            }
        }
    }
    reader.read_exact(&mut vec![0; length]).unwrap();
    selected
}

#[test]
fn only_https_or_loopback_servers_are_accepted() {
    for good in [
        "https://edge.example.org",
        "https://e.org/prefix/",
        "http://127.0.0.1:8792",
        "http://[::1]:1",
    ] {
        assert!(EdgeClient::new(good, &token()).is_ok(), "{good}");
    }
    for bad in [
        "http://edge.example.org",
        "http://localhost:8792",
        "http://127.0.0.1.example.org",
        "https://user:pw@e.org",
        "https://e.org/?token=x",
        "ftp://e.org",
        "e.org",
    ] {
        assert!(EdgeClient::new(bad, &token()).is_err(), "{bad}");
    }
}

#[test]
fn the_token_does_not_leak_through_debug() {
    let client = EdgeClient::new("https://e.org", &token()).unwrap();
    assert!(!format!("{client:?}").contains("pmt_"));
    assert!(client.worker_id().starts_with("draft-"));
}

#[test]
fn only_clones_of_the_same_client_share_upload_turns() {
    let first = EdgeClient::new("http://127.0.0.1:1", &token()).unwrap();
    let other = EdgeClient::new("http://127.0.0.1:2", &token()).unwrap();
    assert!(Arc::ptr_eq(&first.uploads, &first.clone().uploads));
    assert!(!Arc::ptr_eq(&first.uploads, &other.uploads));
    assert!(Arc::ptr_eq(
        &first.chunk_sessions,
        &first.clone().chunk_sessions
    ));
    assert!(!Arc::ptr_eq(&first.chunk_sessions, &other.chunk_sessions));
    assert!(!Arc::ptr_eq(&first.uploads, &first.chunk_sessions));
}

#[test]
fn capacity_report_header_is_negotiated_and_revoked_per_heartbeat() {
    use std::collections::BTreeSet;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let mut sent_capacity = Vec::new();
        for index in 0..3 {
            let (mut stream, _) = listener.accept().unwrap();
            sent_capacity.push(read_request_header(&stream, HEADER_CAPACITY_REPORT).is_some());
            let body = HeartbeatResponse {
                protocol_version: EDGE_PROTOCOL_VERSION,
                drain: false,
                next_heartbeat_secs: 1,
                need_profile: false,
                need_baseline: false,
                custody_challenge: None,
                prewarm_packs: Vec::new(),
                min_trust_root_version: None,
                trust_root_base_url: None,
            }
            .encode()
            .unwrap();
            let accept = if index == 0 {
                format!("{HEADER_ACCEPT_CAPACITY_REPORT}: {ACCEPT_CAPACITY_REPORT_VALUE}\r\n{HEADER_ACCEPT_QUEUED_KPROOF}: {ACCEPT_QUEUED_KPROOF_VALUE}\r\n")
            } else {
                String::new()
            };
            write!(
                stream,
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n{accept}\r\n",
                body.len()
            )
            .unwrap();
            stream.write_all(&body).unwrap();
            stream.flush().unwrap();
        }
        sent_capacity
    });
    let client = EdgeClient::new(
        &format!("http://{address}"),
        &Token::parse("pmt_capacity_negotiation").unwrap(),
    )
    .unwrap();
    let request = HeartbeatRequest {
        protocol_version: EDGE_PROTOCOL_VERSION,
        worker_id: client.worker_id().to_owned(),
        free_ram_mb: 1_024,
        sandbox_slots_free: 1,
        p2p: P2pStatus {
            iroh_node_id: None,
            listen_port: None,
            nat_type: NatType::Cone,
            uplink_kbps: 5_000,
            upload_limit_kbps: 1_000,
        },
        cache: CacheReport::default(),
        profile: None,
        custody_response: None,
        trust_root_version: None,
    };
    let capacity = CapacityReport {
        configured_slots: 1,
        effective_slots: 1,
        active_slots: 0,
        available_slots: 1,
        capabilities: BTreeSet::new(),
        toolchains: BTreeSet::new(),
        private_packs: false,
        capacity_reason: "ok".into(),
    };
    for accepted in [false, true, false] {
        assert_eq!(
            client.accepts_queued_kproof.load(Ordering::Relaxed),
            accepted
        );
        client.heartbeat(&request, &capacity).unwrap();
    }
    assert_eq!(server.join().unwrap(), vec![false, true, false]);
}

#[test]
fn backoff_grows_jitters_and_stays_bounded() {
    let mut backoff = Backoff::new(Duration::from_secs(1), Duration::from_secs(60));
    for step in 0..100u32 {
        let full = Duration::from_secs(1u64 << step.min(6)).min(Duration::from_secs(60));
        let wait = backoff.next();
        assert!(wait >= full / 2 && wait <= full, "{step}: {wait:?}");
    }
    backoff.reset();
    assert!(backoff.next() <= Duration::from_secs(1));
    let samples: std::collections::BTreeSet<_> = (0..50)
        .map(|_| {
            backoff.reset();
            backoff.next()
        })
        .collect();
    assert!(samples.len() > 5, "no jitter");
    let asked = CallError::Transient {
        reason: String::new(),
        retry_after: Some(Duration::from_secs(90)),
    };
    let retry_samples: std::collections::BTreeSet<_> = (0..25)
        .map(|_| {
            backoff.reset();
            let w = backoff.after(&asked);
            assert!(
                w >= Duration::from_secs(90) && w <= Duration::from_millis(112_500),
                "retry_after wait out of [90s, 112.5s]: {w:?}"
            );
            w
        })
        .collect();
    assert!(retry_samples.len() > 3, "retry_after lost jitter");
}

#[test]
fn refusals_need_a_matching_status() {
    let body = |code: &str| format!(r#"{{"error":"{code}"}}"#).into_bytes();
    assert_eq!(
        refusal(409, &body("stale_lease"), None),
        CallError::Edge(EdgeErrorCode::StaleLease)
    );
    // 代理的 502 页面不能冒充“租约已失效”。
    assert!(refusal(502, &body("stale_lease"), None).is_transient());
    assert!(refusal(503, &body("server_busy"), None).is_transient());
    assert!(refusal(500, b"<html>", None).is_transient());
    assert!(matches!(refusal(404, b"", None), CallError::Protocol(_)));
    assert!(matches!(refusal(302, b"", None), CallError::Protocol(_)));
    assert_eq!(
        refusal(401, b"", None),
        CallError::Edge(EdgeErrorCode::Unauthorized)
    );
}

#[test]
fn payload_too_large_requires_an_object_with_a_string_error_and_status_413() {
    let good = br#"{"error":"payload_too_large"}"#;
    assert!(matches!(refusal(409, good, None), CallError::Protocol(_)));
    assert!(refusal(503, good, None).is_transient());
    for body in [
        "",
        "<html>",
        r#"["payload_too_large"]"#,
        r#"{"error":{"payload_too_large":null}}"#,
        r#"{"error":"stale_lease"}"#,
        r#"{"error":"stale_lease","error":"payload_too_large"}"#,
        r#"{"error":"payload_too_large"}{}"#,
    ] {
        assert!(
            matches!(refusal(413, body.as_bytes(), None), CallError::Protocol(_)),
            "{body}"
        );
    }
}

fn renew_refusal(status: u16, encoding: &'static str, body: Vec<u8>) -> CallError {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let client = EdgeClient::new(&url, &token()).unwrap();
    let (lease, report) = chunk_fixture();
    let active = LeaseRef {
        lease_id: "lease-0000000000000002".into(),
        request_id: format!("job-{:048x}", 2),
        ..lease.clone()
    };
    let first = client.chunk_session(&active, &report, &|| false).unwrap();
    let phase = ExecutionPhase::ExportingKproof;
    let snapshot = std::cell::OnceCell::new();
    // The abort callback runs while this lease is second, outside the queue lock.
    let cancelled = client.chunk_session(&lease, &report, &|| {
        assert!(client.queued_kproof_header(&lease, phase).is_none());
        client.accepts_queued_kproof.store(true, Ordering::Relaxed);
        assert!(client.queued_kproof_header(&active, phase).is_none());
        assert!(client
            .queued_kproof_header(&lease, ExecutionPhase::VerifyingKproof)
            .is_none());
        snapshot
            .set(client.queued_kproof_header(&lease, phase).unwrap())
            .unwrap();
        true
    });
    assert!(cancelled.is_err());
    drop(first);
    client.accepts_queued_kproof.store(false, Ordering::Relaxed);
    let queued = snapshot.into_inner().unwrap();
    assert_eq!(queued, serde_json::to_string(&report).unwrap());
    let server = std::thread::spawn(move || {
        let timeout = Duration::from_secs(10);
        let end = Instant::now() + timeout;
        listener.set_nonblocking(true).unwrap();
        let mut stream = loop {
            match listener.accept() {
                Ok((s, _)) => break s,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < end => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(e) => panic!("renewal did not arrive: {e}"),
            }
        };
        stream.set_nonblocking(false).unwrap();
        stream.set_read_timeout(Some(timeout)).unwrap();
        stream.set_write_timeout(Some(timeout)).unwrap();
        let header = read_request_header(&stream, HEADER_QUEUED_KPROOF);
        write!(
            stream,
            "HTTP/1.1 {status} Refused\r\nContent-Encoding: {encoding}\r\n\
             Content-Length: {}\r\nRetry-After: 7\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .unwrap();
        stream.write_all(&body).unwrap();
        header
    });
    // The snapshot must still be sent after the successor leaves the queue.
    let response = client.renew(&lease, phase, 0.0, Some(&queued));
    assert_eq!(server.join().unwrap(), Some(queued));
    response.unwrap_err()
}

#[test]
fn renew_refusals_enforce_the_decoded_limit_for_identity_and_zstd() {
    let mut at_limit = br#"{"error":"payload_too_large"}"#.to_vec();
    at_limit.resize(MAX_ERROR_BODY as usize, b' ');
    let mut oversized = at_limit.clone();
    oversized.push(b' ');
    let mut truncated = oversized.clone();
    truncated.push(b'!');
    for encoding in ["identity", "zstd"] {
        let wire = |bytes: &[u8]| match encoding {
            "zstd" => zstd::bulk::compress(bytes, 1).unwrap(),
            _ => bytes.to_vec(),
        };
        assert_eq!(
            renew_refusal(413, encoding, wire(&at_limit)),
            CallError::Edge(EdgeErrorCode::PayloadTooLarge)
        );
        for body in [&oversized, &truncated] {
            assert!(matches!(
                renew_refusal(413, encoding, wire(body)),
                CallError::Protocol(_)
            ));
        }
        assert!(matches!(
            renew_refusal(503, encoding, wire(&truncated)),
            CallError::Transient { retry_after: Some(wait), .. } if wait == Duration::from_secs(7)
        ));
    }
}

#[test]
fn renew_413_rejects_invalid_and_oversized_zstd_streams() {
    let body = br#"{"error":"payload_too_large"}"#;
    for ambiguous in ["identity\r\nContent-Encoding: zstd", "", "未知"] {
        assert!(matches!(
            renew_refusal(413, ambiguous, body.to_vec()),
            CallError::Protocol(_)
        ));
    }
    let mut wire = zstd::bulk::compress(body, 1).unwrap();
    // Empty frames grow the wire representation without changing the JSON.
    let empty = zstd::bulk::compress(&[], 1).unwrap();
    while wire.len() <= MAX_ERROR_BODY as usize + 1024 {
        wire.extend_from_slice(&empty);
    }
    for invalid in [body.to_vec(), wire] {
        assert!(matches!(
            renew_refusal(413, "zstd", invalid),
            CallError::Protocol(_)
        ));
    }
}

#[test]
fn lease_deadline_uses_the_server_clock() {
    let at = Instant::now();
    let reply = |server_ms| Reply {
        body: Vec::new(),
        status: 200,
        server_ms,
        at,
        r2_upload: false,
    };
    // 本机时钟与服务端差了几十年也不影响剩余时间。
    assert_eq!(
        reply(Some(1_000)).deadline(61_000),
        at + Duration::from_secs(58)
    );
    assert_eq!(reply(Some(61_000)).deadline(1_000), at);
    assert_eq!(
        reply(Some(0)).deadline(u64::MAX),
        at + MAX_LEASE - LEASE_MARGIN
    );
}

fn chunk_fixture() -> (LeaseRef, KproofReport) {
    let lease = LeaseRef {
        lease_id: "lease-0000000000000001".into(),
        request_id: format!("job-{:048x}", 1),
        epoch: 1,
        attempt: 1,
    };
    let size = MAX_DIRECT_KPROOF_BYTES + 1;
    let report = KproofReport {
        kproof_sha256: "0".repeat(64),
        kproof_size_bytes: size,
        encoding: BlobEncoding::Identity,
        encoded_size_bytes: size,
    };
    (lease, report)
}

#[test]
fn a_stalled_upload_can_be_abandoned() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let client = EdgeClient::new(&url, &Token::parse("pmt_abort_test").unwrap()).unwrap();
    let (lease, report) = chunk_fixture();
    let chunk = vec![7; KPROOF_CHUNK_BYTES as usize];
    // 对端收下连接却从不读取，发送会一直卡在缓冲区里。
    let began = Instant::now();
    let abort = || began.elapsed() > Duration::from_millis(500);
    let session = client.chunk_session(&lease, &report, &abort).unwrap();
    let error = client
        .kproof_chunk(&mut session.burst(), &report, Some((0, &chunk)), &abort)
        .unwrap_err();
    assert!(error.is_transient(), "{error}");
    assert!(began.elapsed() > Duration::from_millis(500), "{error}");
    assert!(began.elapsed() < Duration::from_secs(10));
    drop(listener);
}

#[test]
fn multipart_puts_meta_first_and_never_splits_content() {
    let meta = SubmitResultRequest {
        protocol_version: EDGE_PROTOCOL_VERSION,
        worker_id: "draft-0123456789ab".into(),
        lease: LeaseRef {
            lease_id: "lease-0000000000000001".into(),
            request_id: format!("job-{:048x}", 1),
            epoch: 1,
            attempt: 1,
        },
        elapsed_ms: 1,
        result: EdgeResult::DraftPassed(DraftPassedReport { diagnostics: None }),
    };
    let blob = b"--pmev-\r\n--\0\xff".to_vec();
    let encoded = EncodedSubmission::new(&meta, &[(PART_KPROOF, blob.clone())]).unwrap();
    let boundary = encoded.content_type.split_once("boundary=").unwrap().1;
    let mut parts = Vec::new();
    let marker = format!("--{boundary}");
    let body = encoded.segments.concat();
    let mut rest = &body[..];
    while let Some(at) = rest
        .windows(marker.len())
        .position(|w| w == marker.as_bytes())
    {
        parts.push(&rest[..at]);
        rest = &rest[at + marker.len()..];
    }
    assert_eq!(rest, b"--\r\n");
    assert_eq!(parts.len(), 3);
    assert!(String::from_utf8_lossy(parts[1]).contains("name=\"meta\""));
    assert!(parts[2].ends_with(&[&b"\r\n\r\n"[..], &blob[..], b"\r\n"].concat()));
}
