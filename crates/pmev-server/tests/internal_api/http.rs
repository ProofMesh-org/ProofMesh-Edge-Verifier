fn request_head(path: &str, token: Option<&str>, length: usize) -> String {
    let auth = token.map_or(String::new(), |t| format!("authorization: Bearer {t}\r\n"));
    format!(
        "POST {path} HTTP/1.1\r\nhost: v\r\n{auth}content-type: application/json\r\n\
         content-length: {length}\r\n\r\n"
    )
}

#[tokio::test]
async fn authentication_comes_before_the_body() {
    let dir = tempfile::tempdir().unwrap();
    let running = Running::start(config(&vars(dir.path()))).await;
    let address = running.address("L1");

    for path in [
        "/v1/enqueue-lean",
        "/v1/admit-lean",
        "/v1/enqueue",
        "/v1/status",
    ] {
        for token in [None, Some("wrong"), Some(AX_SUBMIT), Some(RECEIPT)] {
            // The announced body never arrives, so only a server that does not wait
            // for it can answer.
            let started = Instant::now();
            let answer = raw(address, request_head(path, token, 1_000_000).as_bytes()).await;
            assert!(answer.starts_with("HTTP/1.1 401 "), "{path}: {answer}");
            assert!(answer.ends_with("{\"error\":\"unauthorized\"}"), "{answer}");
            assert!(started.elapsed() < Duration::from_secs(3));
        }
        // Malformed and oversized bodies change nothing.
        let mut bytes = request_head(path, Some("wrong"), 3).into_bytes();
        bytes.extend_from_slice(b"{{{");
        assert!(raw(address, &bytes).await.starts_with("HTTP/1.1 401 "));
        let huge = raw(address, request_head(path, None, 1 << 40).as_bytes()).await;
        assert!(huge.starts_with("HTTP/1.1 401 "), "{huge}");
    }
    let two = format!(
        "GET /v1/stats HTTP/1.1\r\nhost: v\r\nauthorization: Bearer {SUBMIT}\r\n\
         authorization: Bearer {SUBMIT}\r\n\r\n"
    );
    assert!(raw(address, two.as_bytes())
        .await
        .starts_with("HTTP/1.1 401 "));
    // Only liveness is open.
    let health = raw(address, b"GET /healthz HTTP/1.1\r\nhost: v\r\n\r\n").await;
    assert!(health.ends_with("{\"ok\":true}"), "{health}");
    running.stop().await;
}

#[tokio::test]
async fn oversized_bodies_are_refused() {
    use pmev_contract::pm_v1::MAX_LEAN_PAYLOAD_BYTES;

    let dir = tempfile::tempdir().unwrap();
    let running = Running::start(config(&vars(dir.path()))).await;
    let host = running.host("L1");
    let too_large = (413, b"{\"error\":\"payload_too_large\"}".to_vec());
    assert_eq!(
        host.post_bytes("/v1/enqueue-lean", vec![b' '; MAX_LEAN_PAYLOAD_BYTES + 1])
            .await,
        too_large
    );
    assert_eq!(
        host.post_bytes("/v1/status", vec![b' '; 65_537]).await,
        too_large
    );
    // At the limit the content decides: only blanks are not JSON.
    assert_eq!(
        host.post_bytes("/v1/enqueue-lean", vec![b' '; MAX_LEAN_PAYLOAD_BYTES])
            .await
            .0,
        400
    );

    // Chunked, without an announced length.
    let mut bytes = format!(
        "POST /v1/status HTTP/1.1\r\nhost: v\r\nauthorization: Bearer {SUBMIT}\r\n\
         transfer-encoding: chunked\r\n\r\n11000\r\n"
    )
    .into_bytes();
    bytes.extend(std::iter::repeat_n(b' ', 0x11000));
    bytes.extend_from_slice(b"\r\n0\r\n\r\n");
    let answer = raw(running.address("L1"), &bytes).await;
    assert!(answer.starts_with("HTTP/1.1 413 "), "{answer}");
    running.stop().await;
}

#[tokio::test]
async fn slow_clients_neither_block_others_nor_stay_connected() {
    let dir = tempfile::tempdir().unwrap();
    let mut config = config(&vars(dir.path()));
    config.limits.max_connections = 2;
    config.limits.header_timeout = Duration::from_millis(700);
    config.limits.body_timeout = Duration::from_millis(700);
    let running = Running::start(config).await;
    let address = running.address("L1");

    // One never finishes its headers, the other never sends its body.
    let mut headers = TcpStream::connect(address).await.unwrap();
    headers
        .write_all(b"POST /v1/status HTTP/1.1\r\nhost:")
        .await
        .unwrap();
    let mut body = TcpStream::connect(address).await.unwrap();
    let head = request_head("/v1/status", Some(SUBMIT), 20);
    body.write_all(head.as_bytes()).await.unwrap();
    body.write_all(b"{").await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;

    // Both slots are taken, so this waits until the server drops one of them.
    let started = Instant::now();
    assert_eq!(running.host("L1").status("req-1").await.0, 404);
    let waited = started.elapsed();
    assert!(
        waited > Duration::from_millis(200),
        "the limit was not applied"
    );
    assert!(waited < Duration::from_secs(5), "{waited:?}");
    // The other lane has its own limit.
    assert_eq!(running.host("AXIOMS").status("req-1").await.0, 404);

    let answer = read_all(&mut body).await;
    assert!(answer.starts_with("HTTP/1.1 503 "), "{answer}");
    let answer = read_all(&mut headers).await;
    assert!(
        answer.is_empty() || answer.starts_with("HTTP/1.1 408 "),
        "{answer}"
    );
    running.stop().await;
}

#[tokio::test]
async fn shutdown_lets_a_running_request_finish() {
    let dir = tempfile::tempdir().unwrap();
    let running = Running::start(config(&vars(dir.path()))).await;
    let address = running.address("L1");
    let body = payload("req-1").to_string();
    let mut stream = TcpStream::connect(address).await.unwrap();
    let head = request_head("/v1/enqueue-lean", Some(SUBMIT), body.len());
    stream.write_all(head.as_bytes()).await.unwrap();
    stream.write_all(&body.as_bytes()[..10]).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;

    running.request_stop();
    tokio::time::sleep(Duration::from_millis(200)).await;
    stream.write_all(&body.as_bytes()[10..]).await.unwrap();
    let answer = read_all(&mut stream).await;
    assert!(
        answer.starts_with("HTTP/1.1 200 ") && answer.contains("enqueued"),
        "{answer}"
    );
    running.wait().await;
    // WSL lets connections to a port that was just closed succeed, so look for an
    // answer instead of a refusal.
    if let Ok(mut stream) = TcpStream::connect(address).await {
        let _ = stream
            .write_all(b"GET /healthz HTTP/1.1\r\nhost: v\r\n\r\n")
            .await;
        let mut answer = [0; 16];
        let read = tokio::time::timeout(Duration::from_secs(1), stream.read(&mut answer)).await;
        assert!(!matches!(read, Ok(Ok(1..))), "still serving");
    }
}
