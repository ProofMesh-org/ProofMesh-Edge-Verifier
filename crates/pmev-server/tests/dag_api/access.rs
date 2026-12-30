#[tokio::test]
async fn the_token_comes_first_and_other_interfaces_are_absent() {
    let dir = tempfile::tempdir().unwrap();
    let rig = rig(dir.path()).await;
    // A valid body with the token of another lane, and no body at all.
    let stranger = Host::new(rig.address, SUBMIT);
    let answer = stranger.post("/v1/enqueue-dag", &body("dag-1")).await;
    assert_eq!(answer, (401, error("unauthorized")));
    let head = format!(
        "POST /v1/enqueue-dag HTTP/1.1\r\nhost: v\r\ncontent-length: {}\r\n\r\n",
        MAX_BODY_BYTES + 1
    );
    assert!(raw(rig.address, head.as_bytes())
        .await
        .starts_with("HTTP/1.1 401"));
    let long = head.replace(
        "host: v",
        &format!("host: v\r\nauthorization: Bearer {TOKEN}"),
    );
    // The last byte ends the discarding, so nothing unread can reset the connection.
    let sent = long + &" ".repeat((16 << 20) + 1);
    assert!(raw(rig.address, sent.as_bytes())
        .await
        .starts_with("HTTP/1.1 413"));

    for path in ["/v1/enqueue-lean", "/v1/enqueue"] {
        let answer = rig.host.post(path, &payload("req-1")).await;
        assert_eq!(answer, (404, error("not_found")));
    }
    assert_eq!(rig.host.get("/v1/enqueue-dag").await.0, 405);
    assert_eq!(rig.host.get("/healthz").await.0, 200);
}

/// Decision D30: the older interfaces and the configuration know neither capability.
#[tokio::test]
async fn no_other_way_in_accepts_the_capabilities() {
    let dir = tempfile::tempdir().unwrap();
    let running = Running::start(config(&vars(dir.path()))).await;
    let source = body("r")["manifest"].as_str().unwrap().to_owned();
    for (lane, environment) in [("L1", "env-v1"), ("AXIOMS", "env-ax")] {
        let host = running.host(lane);
        for capability in [DAG_CAPABILITY, MODULE_CAPABILITY] {
            let mut lean = payload_for("req-1", capability, environment, &source);
            lean["target_module"] = json!("Big.Root");
            assert_eq!(host.enqueue(&lean).await, (400, error("invalid_request")));
            let answer = host.post("/v1/enqueue", &lean["request"]).await;
            assert_eq!(answer, (422, error("scope_mismatch")));
        }
        let answer = host.post("/v1/enqueue-dag", &body("req-1")).await;
        assert_eq!(answer, (404, error("not_found")));
        assert_eq!(host.status("req-1").await.0, 404);
    }
    running.stop().await;

    for capability in [DAG_CAPABILITY, MODULE_CAPABILITY] {
        let mut vars = vars(dir.path());
        vars.insert("PM_VERIFY_CAPABILITY".into(), capability.into());
        assert!(ServerConfig::load(&|name| Ok(vars.get(name).cloned())).is_err());
        // The router does not take a lane made for something else either.
        let other = LaneConfig {
            lane: LeanLane::from_scope("lean4:l1", "env-v1").unwrap(),
            ..lane_config(dir.path())
        };
        let store = Store::open(&dir.path().join("other"), StoreOptions::default()).unwrap();
        let gates = StoreGates::default();
        let wait = Duration::from_secs(1);
        assert!(DagLane::new(&other, store, gates, wait, Default::default()).is_none());
    }
}
