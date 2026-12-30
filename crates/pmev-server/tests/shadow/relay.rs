#[tokio::test]
async fn the_host_gets_the_bytes_of_the_previous_verifier_and_both_sides_agree() {
    let dir = tempfile::tempdir().unwrap();
    let (old, new) = (Fake::old().await, Fake::new().await);
    let shadow = Shadow::between(dir.path(), &old, &new).await;

    let view = shadow.job("req-1").await;
    assert!(mac_is_valid(OLD_KEY, &view["signed"]));
    let direct = Host::new(old.address, OLD_TOKEN);
    let body = json!({ "request_id": "req-1" }).to_string().into_bytes();
    assert_eq!(
        shadow.host.post_bytes("/v1/status", body.clone()).await,
        direct.post_bytes("/v1/status", body).await
    );
    let (status, stats) = shadow.host.get("/v1/stats").await;
    assert_eq!((status, stats.as_str()), (200, " {\"queue_depth\":7}\n"));
    assert_eq!(new.seen("/v1/stats"), 0);

    // Only headers with a meaning to the Host are relayed.
    let raw = raw(
        shadow.server.address("L1").unwrap(),
        format!("GET /v1/stats HTTP/1.1\r\nhost: v\r\nconnection: close\r\nauthorization: Bearer {OLD_TOKEN}\r\n\r\n").as_bytes(),
    )
    .await;
    assert!(raw.contains("x-pm-signature-kid: old-kid"), "{raw}");
    assert!(!raw.contains("x-internal"), "{raw}");

    let (status, reply) = shadow.host.enqueue(&payload("req-1")).await;
    assert_eq!((status, &reply["status"]), (200, &json!("replayed")));
    let mut changed = payload("req-1");
    changed["request"]["work_version"] = json!(2);
    let conflict = shadow.host.enqueue(&changed).await;
    assert_eq!(conflict, (409, error("request_conflict")));

    let report = report(dir.path(), |r| {
        r.compared() == 1 && r.count("submission", Class::Match) == 3
    })
    .await;
    assert_eq!(report.gate(1), Gate::Passed);
    assert_eq!(report.gate(2), Gate::Insufficient);
    assert_eq!(report.not_compared(), 0);
    shadow.stop().await;
}

#[tokio::test]
async fn only_primary_stats_use_the_host_pool_response_limit() {
    let dir = tempfile::tempdir().unwrap();
    let (old, new) = (Fake::old().await, Fake::new().await);
    let shadow = Shadow::between(dir.path(), &old, &new).await;
    let direct = Host::new(old.address, OLD_TOKEN);
    for size in [
        261_667, 262_143, 262_144, 262_145, 262_455, 630_451, 1_048_575, 1_048_576, 1_048_577,
    ] {
        old.fail(Fault::Padded(size));
        // The test client reads the raw reply even beyond the Host's pool limit.
        let (status, expected) = direct.get("/v1/stats").await;
        assert_eq!((status, expected.len()), (200, size));
        let (status, actual) = shadow.host.get("/v1/stats").await;
        if size <= 1_048_576 {
            assert_eq!(status, 200, "{size} bytes");
            assert!(actual == expected, "changed stats at {size} bytes");
        } else {
            assert_eq!(status, 502);
            assert_eq!(
                serde_json::from_str::<Value>(&actual).unwrap(),
                error("verifier_unavailable")
            );
        }
    }
    assert_eq!(new.seen("/v1/stats"), 0);

    let lean = payload("req-1");
    for (path, body, status) in [
        ("/v1/enqueue-lean", lean.clone(), 200),
        ("/v1/enqueue", lean["request"].clone(), 422),
        ("/v1/status", json!({ "request_id": "req-1" }), 200),
    ] {
        old.fail(Fault::Padded(262_143));
        assert_eq!(shadow.host.post(path, &body).await.0, status, "{path}");
        old.fail(Fault::Padded(262_145));
        assert_eq!(
            shadow.host.post(path, &body).await,
            (502, error("verifier_unavailable")),
            "{path}"
        );
    }
    old.fail(Fault::Padded(262_145));
    assert_eq!(shadow.host.get("/healthz").await.0, 502);
    shadow.stop().await;
}

#[tokio::test]
async fn an_absent_new_verifier_changes_nothing_for_the_host() {
    let dir = tempfile::tempdir().unwrap();
    let (old, new) = (Fake::old().await, Fake::new().await);
    new.task.abort();
    let shadow = Shadow::between(dir.path(), &old, &new).await;
    let view = shadow.job("req-1").await;
    assert!(mac_is_valid(OLD_KEY, &view["signed"]));
    let report = report(dir.path(), |r| r.not_compared() == 2).await;
    assert_eq!(
        kinds(&report, "submission"),
        [("inconclusive".into(), "candidate_unavailable".into(), 1)]
    );
    assert_eq!(
        kinds(&report, "job"),
        [("inconclusive".into(), "not_mirrored".into(), 1)]
    );
    // Nothing compared is not agreement.
    assert_eq!(report.gate(1), Gate::Insufficient);
}

#[tokio::test]
async fn a_hanging_new_verifier_fills_a_bounded_queue_only() {
    let dir = tempfile::tempdir().unwrap();
    let (old, new) = (Fake::old().await, Fake::new().await);
    new.fail(Fault::Hang);
    let mut config = shadow_config(&shadow_vars(dir.path(), old.address, new.address));
    config.queue_len = 2;
    let shadow = Shadow::start(config).await;
    let started = Instant::now();
    for n in 0..20 {
        shadow.job(&format!("req-{n}")).await;
    }
    // Far below the 15 seconds one mirrored request may take.
    assert!(started.elapsed() < Duration::from_secs(10));
    let full = |r: &Report| {
        let tally = r.tallies.iter().find(|t| t.kind == "queue_full");
        tally.map_or(0, |t| t.count)
    };
    // One is being sent, two wait.
    let report = report(dir.path(), |r| full(r) >= 17).await;
    assert_eq!(full(&report), 17);
    assert_eq!(new.seen("/v1/enqueue-lean"), 1);
    shadow.stop().await;

    // The bodies are gone after a restart, and the journal says so.
    let shadow = Shadow::between(dir.path(), &old, &new).await;
    let kept = Report::read(dir.path()).unwrap();
    let lost = ("inconclusive".to_owned(), "interrupted".to_owned(), 3);
    assert!(kinds(&kept, "submission").contains(&lost), "{kept:?}");
    shadow.stop().await;
}

#[tokio::test]
async fn large_bodies_count_against_the_memory_of_the_queue() {
    let dir = tempfile::tempdir().unwrap();
    let (old, new) = (Fake::old().await, Fake::new().await);
    let mut config = shadow_config(&shadow_vars(dir.path(), old.address, new.address));
    config.queue_bytes = 8 * 1024;
    let shadow = Shadow::start(config).await;
    let big = payload_for("req-big", "lean4:l1", "env-v1", &"-".repeat(16 * 1024));
    assert_eq!(shadow.host.enqueue(&big).await.0, 200);
    shadow.job("req-small").await;
    let report = report(dir.path(), |r| r.compared() == 1).await;
    assert!(kinds(&report, "submission").contains(&(
        "inconclusive".into(),
        "queue_full".into(),
        1
    )));
}

#[tokio::test]
async fn a_failing_previous_verifier_is_not_replaced_by_the_new_one() {
    let dir = tempfile::tempdir().unwrap();
    let (old, new) = (Fake::old().await, Fake::new().await);
    let shadow = Shadow::between(dir.path(), &old, &new).await;
    // Its own 404 is passed on, and only its own.
    assert_eq!(
        shadow.host.status("unknown").await,
        (404, error("not_found"))
    );
    old.fail(Fault::Status(503));
    assert_eq!(
        shadow.host.enqueue(&payload("req-1")).await,
        (503, error("scripted"))
    );
    old.fail(Fault::Oversized);
    assert_eq!(
        shadow.host.status("req-1").await,
        (502, error("verifier_unavailable"))
    );
    old.task.abort();
    let _ = old.task.await;
    assert_eq!(
        shadow.host.enqueue(&payload("req-1")).await,
        (502, error("verifier_unavailable"))
    );
    assert_eq!(shadow.host.status("req-1").await.0, 502);
    let report = report(dir.path(), |r| {
        r.count("submission", Class::Inconclusive) == 2
    })
    .await;
    assert_eq!(kinds(&report, "submission")[0].1, "primary_unavailable");
    assert_eq!(new.seen("/v1/enqueue-lean"), 0);
}

#[tokio::test]
async fn a_host_that_hangs_up_is_still_mirrored() {
    let dir = tempfile::tempdir().unwrap();
    let (old, new) = (Fake::old().await, Fake::new().await);
    let shadow = Shadow::between(dir.path(), &old, &new).await;
    let body = payload("req-1").to_string();
    let mut stream = tokio::net::TcpStream::connect(shadow.server.address("L1").unwrap())
        .await
        .unwrap();
    let head = format!(
        "POST /v1/enqueue-lean HTTP/1.1\r\nhost: v\r\nauthorization: Bearer {OLD_TOKEN}\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    );
    tokio::io::AsyncWriteExt::write_all(&mut stream, head.as_bytes())
        .await
        .unwrap();
    while old.seen("/v1/enqueue-lean") == 0 {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    drop(stream);
    report(dir.path(), |r| r.count("submission", Class::Match) == 1).await;
    assert_eq!(new.seen("/v1/enqueue-lean"), 1);
}

#[tokio::test]
async fn without_a_journal_the_relay_still_works() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("shadow.db")).unwrap();
    let (old, new) = (Fake::old().await, Fake::new().await);
    let shadow = Shadow::between(dir.path(), &old, &new).await;
    let view = shadow.job("req-1").await;
    assert!(mac_is_valid(OLD_KEY, &view["signed"]));
    assert_eq!(new.seen("/v1/enqueue-lean"), 0);
    shadow.stop().await;
}
