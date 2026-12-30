#[test]
fn every_message_round_trips() {
    round_trip(&heartbeat());
    round_trip(&HeartbeatResponse {
        protocol_version: 2,
        drain: false,
        next_heartbeat_secs: 15,
        need_profile: false,
        need_baseline: true,
        custody_challenge: Some(CustodyChallenge {
            file_blake3: HEX64.into(),
            byte_offset: 8_192,
            nonce: HEX64.into(),
        }),
        prewarm_packs: vec![pack("p1")],
        min_trust_root_version: Some(2),
        trust_root_base_url: Some("https://r2.example/roots".into()),
    });
    round_trip(&claim());
    round_trip(&assignment());
    round_trip(&StartRequest {
        protocol_version: 2,
        worker_id: "draft-a1b2c3d4e5f6".into(),
        lease: lease(),
    });
    round_trip(&StartResponse {
        protocol_version: 2,
        expires_at_ms: 1,
    });
    round_trip(&RenewRequest {
        protocol_version: 2,
        worker_id: "draft-a1b2c3d4e5f6".into(),
        lease: lease(),
        phase: ExecutionPhase::ElaboratingTarget,
        rss_mb: 4_096,
        zram_used_mb: 0,
        psi_some_avg10: 1.25,
    });
    round_trip(&RenewResponse {
        protocol_version: 2,
        expires_at_ms: 1,
        cancel: true,
    });
    round_trip(&DeclineRequest {
        protocol_version: 2,
        worker_id: "draft-a1b2c3d4e5f6".into(),
        lease: lease(),
        reason: DeclineReason::HostBusy,
    });
    for result in results() {
        round_trip(&submit(result));
    }
    round_trip(&SubmitResultResponse {
        protocol_version: 2,
        disposition: SubmitDisposition::AwaitingQuorum,
        retain_kproof_until_ms: Some(5),
    });
}

#[test]
fn documented_wire_names_are_stable() {
    let value = round_trip(&assignment());
    assert_eq!(
        value["execution_spec"]["delivery_mode"],
        "kproof_upload_under_16mb"
    );
    assert_eq!(value["lease"]["lease_id"], "lease-000000000001a4f2");
    let statuses: Vec<Value> = results()
        .into_iter()
        .map(|r| round_trip(&submit(r))["result"]["status"].clone())
        .collect();
    assert_eq!(
        statuses,
        [
            "failed",
            "oom_exceeded_tier",
            "infra_fault",
            "draft_passed",
            "kproof_uploaded",
            "quorum_receipt"
        ]
    );
    assert_eq!(
        serde_json::to_value(EdgeErrorBody {
            error: EdgeErrorCode::NotStarted
        })
        .unwrap(),
        json!({"error": "not_started"})
    );
}

#[test]
fn errors_do_not_echo_input() {
    let secret = "pmt_supersecret";
    let body = format!("{{\"protocol_version\":2,\"{secret}\":1}}");
    let err = StartRequest::decode(body.as_bytes()).unwrap_err();
    assert!(!format!("{err} {err:?}").contains(secret));
}

#[test]
fn derived_identifiers_match_known_values() {
    // sha256("abc") = ba7816bf8f01cfea...
    assert_eq!(edge_worker_id("abc"), "draft-ba7816bf8f01");
    assert!(is_valid_edge_worker_id(&edge_worker_id("")));
    // First eight bytes 01 23 45 67 89 ab cd ef, little endian.
    assert_eq!(module_key64(HEX64), Some(0xefcd_ab89_6745_2301));
    for bad in ["", "0123", &HEX64.to_uppercase(), &"é".repeat(32)] {
        assert_eq!(module_key64(bad), None);
    }
}
