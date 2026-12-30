#[tokio::test]
async fn admin_port_needs_its_own_token_and_names_no_member() {
    let dir = tempfile::tempdir().unwrap();
    let running = Running::start(config(&vars(dir.path()))).await;
    running.host("L1").enqueue(&payload("req-1")).await;
    register(running.store(), "edge-1");
    let address = running.address("admin");
    for path in ["/metrics", "/admin/workers"] {
        assert_eq!(Host::new(address, SUBMIT).get(path).await.0, 401);
        let (status, text) = Host::new(address, ADMIN).get(path).await;
        assert_eq!(status, 200);
        // The id given by `register`. Metric names may speak of members.
        assert!(!text.contains("member-edge-1"), "{text}");
        assert!(!text.contains("member_id"), "{text}");
        assert!(!text.contains("theorem"), "{text}");
        assert!(SECRETS.iter().all(|secret| !text.contains(secret)));
        // Not reachable through the Host port.
        assert_eq!(running.host("L1").get(path).await.0, 404);
    }
    let (_, metrics) = Host::new(address, ADMIN).get("/metrics").await;
    assert!(metrics.contains("pmev_jobs{"), "{metrics}");
    running.stop().await;
}

/// Log output of all tests in this process.
#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl Write for Captured {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn capture_logs() -> Captured {
    static CAPTURED: Mutex<Option<Captured>> = Mutex::new(None);
    static INSTALL: Once = Once::new();
    INSTALL.call_once(|| {
        let captured = Captured::default();
        let writer = captured.clone();
        // Everything, including what HTTP libraries say at trace level about us.
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(move || writer.clone())
            .init();
        *CAPTURED.lock().unwrap() = Some(captured);
    });
    let captured = CAPTURED.lock().unwrap();
    captured.clone().unwrap()
}

#[tokio::test]
async fn secrets_and_sources_stay_out_of_logs_and_errors() {
    let logs = capture_logs();
    let dir = tempfile::tempdir().unwrap();
    let mut vars = vars(dir.path());
    // Nothing listens there, so every delivery fails and is logged.
    vars.insert("PM_VERIFY_HOST_URL".into(), "http://127.0.0.1:9".into());
    vars.insert("PM_VERIFY_HOST_CALLBACK_TOKEN".into(), CALLBACK.into());
    let config = config(&vars);
    let debug = format!("{config:?}");
    let running = Running::start(config).await;
    let host = running.host("L1");
    register(running.store(), "edge-1");
    let order = pmev_store::QuarantineOrder {
        worker_id: "edge-1".into(),
        reason: "canary failed".into(),
        canary_kind: None,
        sample_request_id: None,
    };
    running.store().quarantine_worker(order, now_ms()).unwrap();

    let marker = "theorem Marker.secret_source : True := trivial\n";
    let mut answers = String::new();
    let mut wrong_type = payload_for("req-1", "lean4:l1", "env-v1", marker);
    wrong_type["signatures"] = json!(SUBMIT);
    let mut unknown = payload_for("req-1", "lean4:l1", "env-v1", marker);
    unknown[SUBMIT] = json!(1);
    for body in [
        wrong_type,
        unknown,
        payload_for("req-1", "lean4:l1", "env-v1", marker),
    ] {
        answers += &host.enqueue(&body).await.1.to_string();
    }
    answers += &host.status(SUBMIT).await.1.to_string();
    let stranger = Host::new(running.address("L1"), CALLBACK);
    answers += &stranger.status("req-1").await.1.to_string();
    let path = format!("/v1/{SUBMIT}");
    answers += &host.post(&path, &json!({})).await.1.to_string();

    let failed = Instant::now();
    loop {
        let text = String::from_utf8_lossy(&logs.0.lock().unwrap()).into_owned();
        if text.contains("quarantine notice not confirmed") {
            break;
        }
        assert!(
            failed.elapsed() < Duration::from_secs(15),
            "no delivery was logged"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    running.stop().await;
    let logged = String::from_utf8_lossy(&logs.0.lock().unwrap()).into_owned();
    assert!(logged.contains("listening"), "the log was not captured");
    for (name, text) in [("log", &logged), ("answers", &answers), ("debug", &debug)] {
        for secret in SECRETS {
            assert!(!text.contains(secret), "{name} contains a secret");
        }
        assert!(
            !text.contains("Marker.secret_source"),
            "{name} contains a source"
        );
    }
}
