#[tokio::test]
async fn negotiated_capacity_limits_claims_and_legacy_heartbeat_clears_it() {
    let rig = rig().await;
    let node = rig.node(1).await;
    assert!(rig
        .capacity_reports
        .get(&node.worker_id, now_ms())
        .is_none());

    let report = CapacityReport {
        configured_slots: 2,
        effective_slots: 1,
        active_slots: 0,
        available_slots: 1,
        capabilities: ["lean4:l1".to_owned()].into(),
        toolchains: [TOOLCHAIN.to_owned()].into(),
        private_packs: false,
        capacity_reason: "ok".into(),
    };
    let (answer, accepted) = node.heartbeat_report(false, Some(&report)).await;
    assert_eq!(answer.0, 200, "{:?}", code(&answer));
    assert_eq!(accepted.as_deref(), Some(ACCEPT_CAPACITY_REPORT_VALUE));
    let stored = rig.capacity_reports.get(&node.worker_id, now_ms()).unwrap();
    assert_eq!(stored.report, report);
    assert_eq!(stored.effective_kinds, ["L1"]);

    rig.enqueue("capacity-one");
    rig.enqueue("capacity-two");
    assert!(node.claim().await.execution_spec.memory_cap_mb > 0);
    assert_eq!(node.claim_for(1, "lean4:l1").await.0, 204);

    // A heartbeat without the extension is a downgrade signal. The center
    // clears the negotiated ceiling and uses its normal profile CPU limit.
    let (answer, accepted) = node.heartbeat_report(false, None).await;
    assert_eq!(answer.0, 200, "{:?}", code(&answer));
    assert_eq!(accepted.as_deref(), Some(ACCEPT_CAPACITY_REPORT_VALUE));
    assert!(rig
        .capacity_reports
        .get(&node.worker_id, now_ms())
        .is_none());
    assert_eq!(node.claim_for(1, "lean4:l1").await.0, 200);
    rig.shutdown().await;
}

#[tokio::test]
async fn quarantined_worker_keeps_center_drain_through_a_stale_ok_heartbeat() {
    let rig = rig().await;
    let node = rig.node(1).await;
    let report = CapacityReport {
        configured_slots: 2,
        effective_slots: 2,
        active_slots: 0,
        available_slots: 2,
        capabilities: ["lean4:l1".to_owned()].into(),
        toolchains: [TOOLCHAIN.to_owned()].into(),
        private_packs: false,
        capacity_reason: "ok".into(),
    };
    let (answer, _) = node.heartbeat_report(false, Some(&report)).await;
    assert_eq!(answer.0, 200);
    rig.store
        .quarantine_worker(
            pmev_store::QuarantineOrder {
                worker_id: node.worker_id.clone(),
                reason: "adversarial test".into(),
                canary_kind: None,
                sample_request_id: None,
            },
            now_ms(),
        )
        .unwrap();

    // This is an old worker heartbeat carrying an apparently healthy report.
    // The center's quarantine transition must win over it.
    let (answer, _) = node.heartbeat_report(false, Some(&report)).await;
    assert_eq!(answer.0, 200);
    assert!(HeartbeatResponse::decode(&answer.1).unwrap().drain);
    let stored = rig.capacity_reports.get(&node.worker_id, now_ms()).unwrap();
    assert!(stored.center_draining);
    rig.enqueue("quarantined-capacity-job");
    assert_eq!(node.claim_for(1, "lean4:l1").await.0, 403);

    // Only the database is changed by the operator. The next heartbeat
    // must lift the drain and publish its new offer without a manual reset.
    assert!(rig.store.release_quarantine(&node.worker_id).unwrap());
    let recovered = CapacityReport {
        available_slots: 1,
        ..report
    };
    let (answer, _) = node.heartbeat_report(false, Some(&recovered)).await;
    assert_eq!(answer.0, 200);
    assert!(!HeartbeatResponse::decode(&answer.1).unwrap().drain);
    let stored = rig.capacity_reports.get(&node.worker_id, now_ms()).unwrap();
    assert!(!stored.center_draining);
    assert_eq!(stored.report, recovered);
    assert_eq!(node.claim_for(1, "lean4:l1").await.0, 200);
    rig.shutdown().await;
}

#[tokio::test]
async fn a_node_must_introduce_itself_first() {
    let rig = rig().await;
    let node = rig.stranger(1, "trusted_verifier");
    let answer = HeartbeatResponse::decode(&node.heartbeat(false).await.1).unwrap();
    assert!(answer.need_profile);
    refused(&node.claim_for(1, "lean4:l1").await, 503, "server_busy");
    let answer = HeartbeatResponse::decode(&node.heartbeat(true).await.1).unwrap();
    assert!(!answer.need_profile);
    assert_eq!(answer.prewarm_packs.len(), 1);
    let mut future = serde_json::to_value(heartbeat(&node.worker_id, false)).unwrap();
    future["protocol_version"] = json!(99);
    let answer = node
        .send(
            PATH_HEARTBEAT,
            "application/json",
            future.to_string().into(),
        )
        .await;
    refused(&answer, 426, "unsupported_version");
    refused(
        &node.send("/edge/v2/none", "text/plain", vec![]).await,
        404,
        "invalid_request",
    );
}

#[tokio::test]
async fn heartbeat_prewarm_packs_respects_legacy_32_cap_and_serves_34_to_modern_workers() {
    let rig = rig_with(EdgeHooks::default(), |edge| {
        let env = edge.environments.get_mut(ENVIRONMENT).unwrap();
        env.base_packs = (0..34)
            .map(|i| PackRef {
                pack_id: format!("mathlib-{i:04}"),
                bao_root: format!("{i:064x}"),
                size: 4096,
                r2_url: format!("https://r2.example/mathlib-{i:04}.lcas"),
                manifest_url: format!("https://r2.example/mathlib-{i:04}.ltoc"),
                manifest_size: 256,
                outboard_url: format!("https://r2.example/mathlib-{i:04}.obao"),
                dictionary_url: None,
                p2p_peers: vec![],
            })
            .collect();
    })
    .await;

    // Legacy 0.2.0 worker (profile + no modern User-Agent) must receive <= 32 packs
    // so older binaries never reject the heartbeat response.
    let legacy = rig.stranger(101, "draft_verifier");
    let mut legacy_hb = heartbeat(&legacy.worker_id, true);
    legacy_hb.profile.as_mut().unwrap().client_version = "0.2.0".into();
    let legacy_reply = legacy
        .send(
            PATH_HEARTBEAT,
            "application/json",
            legacy_hb.encode().unwrap(),
        )
        .await;
    assert_eq!(legacy_reply.0, 200);
    let legacy_decoded = HeartbeatResponse::decode(&legacy_reply.1).unwrap();
    assert_eq!(legacy_decoded.prewarm_packs.len(), LEGACY_MAX_PREWARM_PACKS);

    // Both sides of a rolling update must get the complete set.
    for (id, version) in [(102, "0.2.1"), (103, env!("CARGO_PKG_VERSION"))] {
        let modern = rig.stranger(id, "draft_verifier");
        let mut modern_hb = heartbeat(&modern.worker_id, true);
        modern_hb.profile.as_mut().unwrap().client_version = version.into();
        let modern_reply = modern
            .send(
                PATH_HEARTBEAT,
                "application/json",
                modern_hb.encode().unwrap(),
            )
            .await;
        assert_eq!(modern_reply.0, 200);
        let modern_decoded = HeartbeatResponse::decode(&modern_reply.1).unwrap();
        assert_eq!(modern_decoded.prewarm_packs.len(), 34);
        assert_eq!(modern_decoded.prewarm_packs[33].pack_id, "mathlib-0033");
    }
}

#[tokio::test]
async fn heartbeat_announces_trust_root_rotates_and_persists_across_restart() {
    use axum::extract::Path as UrlPath;
    use axum::response::IntoResponse;
    use ed25519_dalek::SigningKey;
    use pmev_cas::packfile::{
        sign_trust_root, TrustRoot, TrustRootSpec, TrustStore, BASE_NAMESPACES,
    };

    let k1 = SigningKey::from_bytes(&[11; 32]);
    let k2 = SigningKey::from_bytes(&[22; 32]);
    let make_root = |version: u64, key: &SigningKey| {
        TrustRoot::new(TrustRootSpec {
            version,
            base_keys: vec![key.verifying_key().to_bytes()],
            base_threshold: 1,
            extension_keys: Vec::new(),
            extension_threshold: 1,
            reserved_namespaces: BASE_NAMESPACES.map(str::to_owned).to_vec(),
        })
        .unwrap()
    };
    let genesis = TrustStore::new(make_root(1, &k1));
    let v2_doc = sign_trust_root(&make_root(2, &k2), &[k1, k2]).unwrap();

    // Local HTTP server serving published `v<N>.pmroot` files.
    #[derive(Default)]
    struct PublishedRoots {
        files: Mutex<HashMap<String, Vec<u8>>>,
        requests: AtomicUsize,
        polling: Notify,
        resume: Notify,
    }
    let published = Arc::new(PublishedRoots::default());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://{}/roots", listener.local_addr().unwrap());
    let app = Router::new()
        .route(
            "/roots/{name}",
            get(
                |State(roots): State<Arc<PublishedRoots>>, UrlPath(name): UrlPath<String>| async move {
                    // Hold the first background fetch past shutdown. It must not keep
                    // the database locked, regardless of network latency or retries.
                    if roots.requests.fetch_add(1, Ordering::SeqCst) == 0 {
                        roots.polling.notify_one();
                        roots.resume.notified().await;
                        return StatusCode::NOT_FOUND.into_response();
                    }
                    match roots.files.lock().unwrap().get(&name).cloned() {
                        Some(bytes) => (StatusCode::OK, bytes).into_response(),
                        None => StatusCode::NOT_FOUND.into_response(),
                    }
                },
            ),
        )
        .with_state(published.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let dir = Arc::new(TempDir::new().unwrap());
    let configure = |trust: TrustStore, url: String| {
        move |c: &mut EdgeConfig| {
            c.pack_trust = Some(trust);
            c.trust_root_base_url = Some(url);
            c.min_trust_root_version = Some(1);
            // Only the local root publisher participates in this test.
            for env in c.environments.values_mut() {
                env.base_packs.clear();
            }
        }
    };

    let old = rig_in(
        dir.clone(),
        EdgeHooks::default(),
        configure(genesis.clone(), base_url.clone()),
    )
    .await;
    tokio::time::timeout(Duration::from_secs(5), published.polling.notified())
        .await
        .expect("the background trust root poll did not start");
    let node = old.stranger(1, "trusted_verifier");

    // First heartbeat without trust_root_version: server announces v1 and base URL,
    // and marks this node as outdated without leaking trust state or setting drain.
    let mut hb = heartbeat(&node.worker_id, true);
    hb.trust_root_version = None;
    let answer = HeartbeatResponse::decode(&node.json(PATH_HEARTBEAT, &hb).await.1).unwrap();
    assert!(!answer.drain);
    assert_eq!(answer.min_trust_root_version, Some(1));
    assert_eq!(
        answer.trust_root_base_url.as_deref(),
        Some(base_url.as_str())
    );
    let metrics_text = old.rendered();
    assert!(
        metrics_text.contains("pmev_outdated_trust_root_nodes 1\n"),
        "{metrics_text}"
    );
    assert!(
        metrics_text.contains("pmev_outdated_trust_root_heartbeats_total 1\n"),
        "{metrics_text}"
    );
    assert!(!metrics_text.contains(&node.worker_id));

    // Reporting trust_root_version = 1 clears the outdated gauge.
    hb.profile = None;
    hb.trust_root_version = Some(1);
    let answer = HeartbeatResponse::decode(&node.json(PATH_HEARTBEAT, &hb).await.1).unwrap();
    assert_eq!(answer.min_trust_root_version, Some(1));
    assert!(old
        .rendered()
        .contains("pmev_outdated_trust_root_nodes 0\n"));

    // Publish v2.pmroot and trigger rotation poll on PackIndex (on a blocking thread, as `load_packs` does).
    published
        .files
        .lock()
        .unwrap()
        .insert("v2.pmroot".into(), v2_doc.clone());
    let packs = old.packs.as_ref().unwrap().clone();
    let rotated = tokio::task::spawn_blocking(move || packs.poll_trust_root())
        .await
        .unwrap();
    assert_eq!(rotated, 1);
    assert_eq!(old.packs.as_ref().unwrap().trust_root_version(), 2);
    assert_eq!(
        std::fs::read(dir.path().join("trust-roots").join("v2.pmroot")).unwrap(),
        v2_doc
    );

    // Heartbeat now announces min_trust_root_version = 2; node still on v1 counts as outdated.
    let answer = HeartbeatResponse::decode(&node.json(PATH_HEARTBEAT, &hb).await.1).unwrap();
    assert!(!answer.drain);
    assert_eq!(answer.min_trust_root_version, Some(2));
    assert_eq!(
        answer.trust_root_base_url.as_deref(),
        Some(base_url.as_str())
    );
    let metrics_text = old.rendered();
    assert!(
        metrics_text.contains("pmev_trust_root_version 2\n"),
        "{metrics_text}"
    );
    assert!(
        metrics_text.contains("pmev_outdated_trust_root_nodes 1\n"),
        "{metrics_text}"
    );

    // Restart server from the SAME genesis v1 trust store, with v2.pmroot removed from HTTP
    // so only the persisted `<state_dir>/trust-roots/v2.pmroot` file can restore v2.
    published.files.lock().unwrap().clear();
    old.shutdown().await;
    let new = rig_in(
        dir,
        EdgeHooks::default(),
        configure(genesis, base_url.clone()),
    )
    .await;
    published.resume.notify_one();
    assert_eq!(new.packs.as_ref().unwrap().trust_root_version(), 2);
    let node = new.stranger(1, "trusted_verifier");
    let mut hb2 = heartbeat(&node.worker_id, false);
    hb2.trust_root_version = Some(2);
    let answer = HeartbeatResponse::decode(&node.json(PATH_HEARTBEAT, &hb2).await.1).unwrap();
    assert_eq!(answer.min_trust_root_version, Some(2));
    assert_eq!(
        answer.trust_root_base_url.as_deref(),
        Some(base_url.as_str())
    );
    assert!(new
        .rendered()
        .contains("pmev_outdated_trust_root_nodes 0\n"));
}
