use super::transport::refusal;
use super::*;

fn token() -> Token {
    Token::parse("pmt_unit_test_token").unwrap()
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
fn capacity_report_header_is_negotiated_and_revoked_per_heartbeat() {
    use std::collections::BTreeSet;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let mut sent_capacity = Vec::new();
        for index in 0..3 {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut first = String::new();
            reader.read_line(&mut first).unwrap();
            let mut has_capacity = false;
            let mut content_length = 0usize;
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                if line == "\r\n" || line.is_empty() {
                    break;
                }
                if line
                    .split_once(':')
                    .is_some_and(|(name, _)| name.eq_ignore_ascii_case(HEADER_CAPACITY_REPORT))
                {
                    has_capacity = true;
                }
                if let Some((name, value)) = line.split_once(':') {
                    if name.eq_ignore_ascii_case("content-length") {
                        content_length = value.trim().parse().unwrap();
                    }
                }
            }
            let mut request_body = vec![0; content_length];
            reader.read_exact(&mut request_body).unwrap();
            sent_capacity.push(has_capacity);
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
                format!("{HEADER_ACCEPT_CAPACITY_REPORT}: {ACCEPT_CAPACITY_REPORT_VALUE}\r\n")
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
    for _ in 0..3 {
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
        refusal(PATH_CLAIM_WITHDRAW, 409, &body("invalid_request"), None),
        CallError::Edge(EdgeErrorCode::InvalidRequest)
    );
    assert!(matches!(
        refusal(PATH_CLAIM_WITHDRAW, 409, &body("stale_lease"), None),
        CallError::Protocol(_)
    ));
    assert!(matches!(
        refusal(PATH_CLAIM, 409, &body("invalid_request"), None),
        CallError::Protocol(_)
    ));
    assert_eq!(
        refusal(PATH_CLAIM, 409, &body("stale_lease"), None),
        CallError::Edge(EdgeErrorCode::StaleLease)
    );
    // 代理的 502 页面不能冒充“租约已失效”。
    assert!(refusal(PATH_CLAIM, 502, &body("stale_lease"), None).is_transient());
    assert!(refusal(PATH_CLAIM, 503, &body("server_busy"), None).is_transient());
    assert!(refusal(PATH_CLAIM, 500, b"<html>", None).is_transient());
    assert!(matches!(
        refusal(PATH_CLAIM, 404, b"", None),
        CallError::Protocol(_)
    ));
    assert!(matches!(
        refusal(PATH_CLAIM, 302, b"", None),
        CallError::Protocol(_)
    ));
    assert_eq!(
        refusal(PATH_CLAIM, 401, b"", None),
        CallError::Edge(EdgeErrorCode::Unauthorized)
    );
}

#[test]
fn lease_deadline_uses_the_server_clock() {
    let at = Instant::now();
    let reply = |server_ms| Reply {
        body: Vec::new(),
        status: 200,
        accepts_claim_withdraw: false,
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

#[test]
fn a_stalled_upload_can_be_abandoned() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let client = EdgeClient::new(&url, &Token::parse("pmt_abort_test").unwrap()).unwrap();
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
    let chunk = vec![7; KPROOF_CHUNK_BYTES as usize];
    // 对端收下连接却从不读取，发送会一直卡在缓冲区里。
    let began = Instant::now();
    let abort = || began.elapsed() > Duration::from_millis(500);
    let error = client
        .kproof_chunk(&lease, &report, Some((0, &chunk)), &abort)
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
