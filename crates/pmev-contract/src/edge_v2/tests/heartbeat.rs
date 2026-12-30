#[test]
fn eight_gib_profile_uses_tier_one_and_retains_half_the_machine() {
    let mut node = profile();
    node.total_ram_mb = 8_192;
    node.sandbox_cap_ram_mb = 4_096;
    assert!(node.validate().is_ok());
    node.sandbox_cap_ram_mb += 1;
    assert!(node.validate().is_err());
    node.sandbox_cap_ram_mb = 3_072;
    node.memory_tier = MemoryTier::T2_32G;
    assert!(node.validate().is_err());
    node.memory_tier = MemoryTier::T1_16G;
    node.total_ram_mb = 7_167;
    assert!(node.validate().is_err());
}

#[test]
fn legacy_heartbeat_body_stays_compatible_with_the_capacity_extension() {
    let encoded = heartbeat().encode().unwrap();
    let value: Value = serde_json::from_slice(&encoded).unwrap();
    assert!(value.get("capacity").is_none());
    assert_eq!(HeartbeatRequest::decode(&encoded).unwrap(), heartbeat());

    // The extension is negotiated in a header, so a strict legacy body reader
    // continues to accept it. Adding the extension to the JSON body remains a
    // protocol error and cannot silently change the legacy interpretation.
    let mut extended = value.as_object().unwrap().clone();
    extended.insert(
        "capacity".into(),
        json!({"configured_slots": 4, "effective_slots": 4}),
    );
    assert!(HeartbeatRequest::decode(&serde_json::to_vec(&extended).unwrap()).is_err());
}

#[test]
fn heartbeat_prewarm_packs_accepts_up_to_max_and_rejects_overflow() {
    let make = |n: usize| HeartbeatResponse {
        protocol_version: EDGE_PROTOCOL_VERSION,
        drain: false,
        next_heartbeat_secs: 15,
        need_profile: false,
        need_baseline: false,
        custody_challenge: None,
        prewarm_packs: (0..n).map(|i| pack(&format!("mathlib-{i:04}"))).collect(),
        min_trust_root_version: None,
        trust_root_base_url: None,
    };
    const { assert!(MAX_PREWARM_PACKS >= 64) };
    assert_eq!(LEGACY_MAX_PREWARM_PACKS, 32);
    round_trip(&make(34));
    round_trip(&make(MAX_PREWARM_PACKS));
    assert!(make(MAX_PREWARM_PACKS + 1).encode().is_err());
}

#[test]
fn heartbeat_rejects_implausible_claims() {
    let valid = round_trip(&heartbeat());
    let keys: Vec<u64> = (10..10 + MAX_DELTA_KEYS as u64).collect();
    let big_filter = "AAAA".repeat(MAX_BASELINE_FILTER_BYTES / 3 + 1);
    for (pointer, bad) in [
        ("/worker_id", json!("edge-a1b2c3d4e5f6")),
        ("/worker_id", json!("draft-A1B2C3D4E5F6")),
        ("/worker_id", json!("draft-a1b2c3d4e5f")),
        ("/free_ram_mb", json!(u32::MAX)),
        ("/p2p/upload_limit_kbps", json!(6_001)),
        ("/p2p/iroh_node_id", json!("x")),
        ("/cache/delta_seq", json!(0)),
        ("/cache/delta_evicted", json!([1])),
        // Together with the two added keys this is one too many.
        ("/cache/delta_evicted", json!(keys[1..])),
        ("/cache/baseline/filter_b64", json!(big_filter)),
        ("/profile/memory_tier", json!(2)),
        ("/profile/total_ram_mb", json!(8_000)),
        ("/profile/sandbox_cap_ram_mb", json!(8_001)),
        ("/profile/sandbox_cap_ram_mb", json!(0)),
        ("/profile/cpu_logical_cores", json!(0)),
        ("/profile/display_name", json!("a\u{1b}[31m")),
        ("/profile/isp_region_tag", json!("a b")),
        ("/custody_response/nonce", json!("00")),
        ("/custody_response/digest", json!("00")),
    ] {
        rejects::<HeartbeatRequest>(&valid, pointer, bad);
    }

    let mut full = heartbeat();
    full.cache.delta_added = keys;
    full.cache.delta_evicted.clear();
    full.cache.baseline.as_mut().unwrap().filter_b64 = "AAAA".repeat(MAX_BASELINE_FILTER_BYTES / 3);
    full.encode().unwrap();
}

#[test]
fn telemetry_must_be_finite() {
    let mut renew = RenewRequest {
        protocol_version: 2,
        worker_id: "draft-a1b2c3d4e5f6".into(),
        lease: lease(),
        phase: ExecutionPhase::FetchingDeps,
        rss_mb: 0,
        zram_used_mb: 0,
        psi_some_avg10: 0.0,
    };
    renew.encode().unwrap();
    for bad in [f64::NAN, f64::INFINITY, -0.1, 100.1] {
        renew.psi_some_avg10 = bad;
        assert!(renew.encode().is_err());
    }
}

#[test]
fn trust_root_fields_are_validated() {
    let req = round_trip(&heartbeat());
    rejects::<HeartbeatRequest>(&req, "/trust_root_version", json!(0));

    let resp = round_trip(&HeartbeatResponse {
        protocol_version: 2,
        drain: false,
        next_heartbeat_secs: 15,
        need_profile: false,
        need_baseline: false,
        custody_challenge: None,
        prewarm_packs: Vec::new(),
        min_trust_root_version: Some(3),
        trust_root_base_url: Some("https://r2.example/roots".into()),
    });
    rejects::<HeartbeatResponse>(&resp, "/min_trust_root_version", json!(0));
    rejects::<HeartbeatResponse>(
        &resp,
        "/trust_root_base_url",
        json!("http://evil.example/roots"),
    );
    rejects::<HeartbeatResponse>(
        &resp,
        "/trust_root_base_url",
        json!("https://r2.example/roots?token=1"),
    );
    rejects::<HeartbeatResponse>(
        &resp,
        "/trust_root_base_url",
        json!("https://r2.example/roots#frag"),
    );
    rejects::<HeartbeatResponse>(&resp, "/min_trust_root_version", json!(null));

    // Loopback HTTP is allowed for local testing, and trailing slashes are normalized.
    assert_eq!(
        trust_root_rotation_url("https://r2.example/roots/", 4),
        "https://r2.example/roots/v4.pmroot"
    );
    assert_eq!(
        trust_root_rotation_url("http://127.0.0.1:9000/roots", 2),
        "http://127.0.0.1:9000/roots/v2.pmroot"
    );
}

#[test]
fn p2p_d37_fields_are_validated() {
    let req = round_trip(&heartbeat());
    rejects::<HeartbeatRequest>(&req, "/p2p/listen_port", json!(0));
    // Opted-out node (no iroh_node_id) must not report a listen_port (D37).
    let mut no_id = req.clone();
    no_id["p2p"]["iroh_node_id"] = Value::Null;
    let bytes = serde_json::to_vec(&no_id).unwrap();
    assert!(matches!(
        HeartbeatRequest::decode(&bytes),
        Err(EdgeCodecError::Invalid(_))
    ));
    // Download-only opted-in node (iroh_node_id present, listen_port absent) is valid.
    let mut dl_only = req.clone();
    dl_only["p2p"]["listen_port"] = Value::Null;
    dl_only["p2p"]["upload_limit_kbps"] = json!(0);
    let bytes = serde_json::to_vec(&dl_only).unwrap();
    assert!(HeartbeatRequest::decode(&bytes).is_ok());
    // Download-only node must not advertise a listen_port (D37).
    let mut dl_with_port = req;
    dl_with_port["p2p"]["upload_limit_kbps"] = json!(0);
    let bytes = serde_json::to_vec(&dl_with_port).unwrap();
    assert!(matches!(
        HeartbeatRequest::decode(&bytes),
        Err(EdgeCodecError::Invalid(_))
    ));

    // Duplicate peer node_ids and duplicate addresses in PackRef.p2p_peers are rejected.
    let assign = round_trip(&assignment());
    rejects::<ClaimAssignment>(
        &assign,
        "/dependency_plan/base_packs/0/p2p_peers",
        json!([
            { "node_id": HEX64, "addrs": ["198.51.100.10:41234"] },
            { "node_id": HEX64, "addrs": ["198.51.100.11:41234"] },
        ]),
    );
    rejects::<ClaimAssignment>(
        &assign,
        "/dependency_plan/base_packs/0/p2p_peers/0/addrs",
        json!(["198.51.100.10:41234", "198.51.100.10:41234"]),
    );
}
