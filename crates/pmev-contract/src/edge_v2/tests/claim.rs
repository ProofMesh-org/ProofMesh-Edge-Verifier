/// Every payload the Host may enqueue must fit into an assignment.
#[test]
fn largest_legal_payload_fits_an_assignment() {
    let names: Vec<String> = (0..MAX_SIGNATURES)
        .map(|i| format!("{i:03}{}", "n".repeat(MAX_SIGNATURE_BYTES - 24)))
        .collect();
    // Control characters cost six bytes each in JSON, the worst case.
    let signatures: Vec<String> = (0..MAX_SIGNATURES)
        .map(|i| {
            let head = format!("theorem g{i} : True");
            let fill = MAX_SIGNATURE_BYTES - head.len();
            head + &"\u{1}".repeat(fill)
        })
        .collect();
    let source = "\u{1}".repeat(MAX_SOURCE_BYTES);
    let payload = LeanPayload {
        request: Request {
            schema_version: 1,
            request_id: "pmjob-1".into(),
            project_id: "p".into(),
            bench_id: "b".into(),
            manifest_version: "1".into(),
            work_id: "w".into(),
            work_version: 1,
            delivery_id: "d".into(),
            capability: "lean4:l1".into(),
            environment_id: "e".into(),
            content_sha256: hex::encode(Sha256::digest(source.as_bytes())),
        },
        source,
        signatures,
        allowed_imports: None,
        required_modules: BTreeSet::new(),
        target_module: None,
        allow_sorry: false,
        submitter_member_id: None,
    };
    payload.validate().unwrap();
    // The Host cannot send this much at once; the limits hold even so.
    assert!(serde_json::to_vec(&payload).unwrap().len() > MAX_LEAN_PAYLOAD_BYTES);

    let snippet = payload.signatures.join("\n");
    // Incompressible data grows a little under zstd.
    let packed = payload.source.len() + snippet.len();
    let packed = packed + packed / 128 + 1_024;
    let mut message = assignment();
    message.target_payload = TargetPayload {
        assembled_lean_source_zst_b64: "AAAA".repeat(packed.div_ceil(3)),
        target_module: Some("Conjectures.Demo.Test".into()),
        target_constants: names,
        frozen_type_check_snippet: Some(snippet),
    };
    let bytes = message.encode().unwrap();
    assert_eq!(ClaimAssignment::decode(&bytes).unwrap(), message);
}

#[test]
fn target_constants_follow_the_capability() {
    let with = |capability: &str, constants: &[&str], module: Option<&str>| {
        let mut m = assignment();
        m.execution_spec.capability = capability.into();
        if capability == DRAFT_CAPABILITY {
            m.execution_spec.delivery_mode = DeliveryMode::DraftDiagnostics;
        }
        m.target_payload.target_constants = constants.iter().map(|c| c.to_string()).collect();
        m.target_payload.target_module = module.map(Into::into);
        m.validate().is_ok()
    };
    for capability in ["lean4:l1", "lean4:l1-glue", "lean4:l2", "lean4:axioms"] {
        assert!(with(capability, &["goal"], None));
        assert!(!with(capability, &[], Some("A.B")));
    }
    assert!(with(DRAFT_CAPABILITY, &[], None));
    assert!(with(DRAFT_CAPABILITY, &["goal"], None));
    assert!(with(MODULE_BUILD_CAPABILITY, &[], Some("A.B")));
    assert!(!with(MODULE_BUILD_CAPABILITY, &[], None));
    assert!(!with(MODULE_BUILD_CAPABILITY, &["goal"], Some("A.B")));

    assert!(with("lean4:l1", &["«a b».c", "Nat.«加法»"], None));
    for bad in ["", "  ", "a\nb", "a\0b", "a\u{85}b"] {
        assert!(!with("lean4:l1", &[bad], None), "{bad:?}");
    }
    assert!(!with("lean4:l1", &["goal", "goal"], None));
}

#[test]
fn assignment_rejects_out_of_range_fields() {
    let valid = round_trip(&assignment());
    let long = "x".repeat(200);
    for (pointer, bad) in [
        ("/lease/lease_id", json!("lease-0000000000000000")),
        ("/lease/lease_id", json!("lease-000000000001A4F2")),
        (
            "/lease/request_id",
            json!("pmjob-0123456789abcdef0123456789abcdef"),
        ),
        ("/lease/request_id", json!(format!("job-{}", &HEX64[..47]))),
        (
            "/lease/request_id",
            json!(format!("job-{}", HEX64[..48].to_uppercase())),
        ),
        ("/lease/epoch", json!(0)),
        ("/lease/attempt", json!(0)),
        ("/lease/expires_at_ms", json!(0)),
        ("/execution_spec/capability", json!(long)),
        ("/execution_spec/environment_id", json!("")),
        (
            "/execution_spec/toolchain",
            json!("leanprover/lean4:nightly"),
        ),
        ("/execution_spec/allow_sorry", json!(true)),
        ("/execution_spec/memory_cap_mb", json!(255)),
        ("/execution_spec/memory_cap_mb", json!(u32::MAX)),
        ("/execution_spec/fsize_cap_mb", json!(2_049)),
        ("/execution_spec/fsize_cap_mb", json!(0)),
        ("/execution_spec/timeout_secs", json!(0)),
        ("/execution_spec/timeout_secs", json!(86_401)),
        ("/execution_spec/max_heartbeats", json!(0)),
        ("/execution_spec/delivery_mode", json!("draft_diagnostics")),
        ("/dependency_plan/base_packs/0/pack_id", json!("../x")),
        (
            "/dependency_plan/base_packs/0/bao_root",
            json!(HEX64.to_uppercase()),
        ),
        (
            "/dependency_plan/base_packs/0/size",
            json!(MAX_PACK_BYTES + 1),
        ),
        ("/dependency_plan/base_packs/0/manifest_size", json!(0)),
        ("/dependency_plan/base_packs/0/dictionary_url", Value::Null),
        (
            "/dependency_plan/base_packs/0/p2p_peers",
            json!((0..17)
                .map(|i| json!({
                    "node_id": format!("{i:064x}"),
                    "addrs": ["198.51.100.10:41234"]
                }))
                .collect::<Vec<_>>()),
        ),
        (
            "/dependency_plan/base_packs/0/p2p_peers/0/node_id",
            json!("peer"),
        ),
        ("/dependency_plan/base_packs/0/p2p_peers/0/addrs", json!([])),
        (
            "/dependency_plan/base_packs/0/p2p_peers/0/addrs/0",
            json!("198.51.100.10:0"),
        ),
        (
            "/dependency_plan/precompiled_modules/0/module",
            json!("A..B"),
        ),
        (
            "/dependency_plan/precompiled_modules/0/module",
            json!("Conjectures.Goldbach.LightLemma1"),
        ),
        (
            "/dependency_plan/compile_from_source_modules/0/module",
            json!("../etc"),
        ),
        (
            "/dependency_plan/compile_from_source_modules/0/source_zst_b64",
            json!("AAA"),
        ),
        ("/target_payload/assembled_lean_source_zst_b64", json!("")),
        (
            "/target_payload/assembled_lean_source_zst_b64",
            json!("A==="),
        ),
        (
            "/target_payload/assembled_lean_source_zst_b64",
            json!("AA=A"),
        ),
        (
            "/target_payload/assembled_lean_source_zst_b64",
            json!("AA-_"),
        ),
        ("/target_payload/frozen_type_check_snippet", json!("a\u{0}")),
    ] {
        if pointer.ends_with("dictionary_url") {
            // Optional field: absent in the sample, a bad value must still fail.
            let mut value = valid.clone();
            value["dependency_plan"]["base_packs"][0]["dictionary_url"] = json!("ftp://x/y");
            assert!(matches!(
                ClaimAssignment::decode(value.to_string().as_bytes()),
                Err(EdgeCodecError::Invalid(_))
            ));
            continue;
        }
        rejects::<ClaimAssignment>(&valid, pointer, bad);
    }

    let mut twice = assignment();
    twice
        .dependency_plan
        .base_packs
        .push(pack("mathlib-v436-fc4f59"));
    assert!(twice.encode().is_err());
    let mut many = assignment();
    many.dependency_plan.base_packs = (0..=MAX_PACKS).map(|i| pack(&format!("p{i}"))).collect();
    assert!(many.encode().is_err());
    // Two modules may come from one pack.
    let mut shared = assignment();
    shared
        .dependency_plan
        .precompiled_modules
        .push(PrecompiledModule {
            module: "Conjectures.Heavy.Other".into(),
            pack: pack("heavy-1"),
        });
    shared.encode().unwrap();
}

#[test]
fn artifact_urls_are_https_or_loopback() {
    for good in [
        "https://a.example/x?y=1",
        "https://a.example:8443/x",
        "http://127.0.0.1:9000/x",
        "http://127.0.0.1",
        "http://[::1]:9000/x",
    ] {
        assert!(is_valid_artifact_url(good), "{good}");
    }
    for bad in [
        "",
        "https://",
        "https:///x",
        "http://a.example/x",
        "http://127.0.0.1.evil.example/x",
        "http://127.0.0.1@evil.example/x",
        "https://user:pw@a.example/x",
        "https://a.example\\@b/x",
        "https://a.example/a b",
        "https://a.example/\n",
        "file:///etc/passwd",
        "HTTPS://a.example/x",
    ] {
        assert!(!is_valid_artifact_url(bad), "{bad}");
    }
    let long = format!("https://a.example/{}", "x".repeat(MAX_URL_BYTES));
    assert!(!is_valid_artifact_url(&long));
}

#[test]
fn a_claim_names_the_installed_toolchains() {
    let valid = round_trip(&claim());
    let versions = |n: usize| -> Vec<String> {
        (0..n)
            .map(|i| format!("leanprover/lean4:v4.{i}.0"))
            .collect()
    };
    for bad in [
        json!([]),
        json!(versions(MAX_CLAIM_TOOLCHAINS + 1)),
        json!([""]),
        json!(["v4.36.0"]),
        json!(["leanprover/lean4:v4.36.0", "leanprover/lean4:nightly"]),
        json!(["leanprover/lean4:v4.36.0/../x"]),
    ] {
        rejects::<ClaimRequest>(&valid, "/toolchains", bad);
    }
    let mut full = claim();
    full.toolchains = versions(MAX_CLAIM_TOOLCHAINS).into_iter().collect();
    round_trip(&full);

    let mut missing = valid;
    missing.as_object_mut().unwrap().remove("toolchains");
    assert!(matches!(
        ClaimRequest::decode(missing.to_string().as_bytes()),
        Err(EdgeCodecError::Malformed { .. })
    ));
}

#[test]
fn claim_withdraw_keeps_the_poll_id_out_of_claim_json() {
    assert_eq!(HEADER_ACCEPT_CLAIM_WITHDRAW, "x-pmev-accept-claim-withdraw");
    assert_eq!(ACCEPT_CLAIM_WITHDRAW_VALUE, "v1");
    assert_eq!(HEADER_CLAIM_ID, "x-pmev-claim-id");
    assert_eq!(PATH_CLAIM_WITHDRAW, "/edge/v2/claim/withdraw");

    let mut original = round_trip(&claim());
    assert!(original.get("poll_id").is_none());
    original["poll_id"] = json!(&HEX64[..32]);
    assert!(matches!(
        ClaimRequest::decode(original.to_string().as_bytes()),
        Err(EdgeCodecError::Malformed { .. })
    ));
}

#[test]
fn claim_withdraw_requires_one_worker_and_one_valid_poll_id() {
    let request = ClaimWithdrawRequest {
        protocol_version: 2,
        worker_id: claim().worker_id,
        poll_id: HEX64[..32].into(),
    };
    let valid = round_trip(&request);
    assert_eq!(
        valid,
        json!({"protocol_version": 2, "worker_id": "draft-a1b2c3d4e5f6", "poll_id": &HEX64[..32]})
    );
    assert_eq!(ClaimWithdrawRequest::MAX_BYTES, 1024);
    rejects::<ClaimWithdrawRequest>(&valid, "/worker_id", json!("draft-ABCDEF123456"));
    assert!(is_valid_poll_id("00000000000000000000000000000001"));
    assert!(is_valid_poll_id("ffffffffffffffffffffffffffffffff"));
    for bad in [
        "",
        &HEX64[..31],
        &HEX64[..33],
        "00000000000000000000000000000000",
        "0123456789abcdef0123456789abcdeF",
        "0123456789abcdef0123456789abcdeg",
        "0123456789abcdef0123456789abcde ",
        "0123456789abcdef0123456789abcdé",
    ] {
        assert!(!is_valid_poll_id(bad));
        rejects::<ClaimWithdrawRequest>(&valid, "/poll_id", json!(bad));
    }
    for bad in [
        r#"[2,"draft-a1b2c3d4e5f6","0123456789abcdef0123456789abcdef"]"#,
        r#"{"protocol_version":2,"worker_id":"draft-a1b2c3d4e5f6"}"#,
        r#"{"protocol_version":2,"worker_id":"draft-a1b2c3d4e5f6","poll_id":null}"#,
        r#"{"protocol_version":2,"worker_id":"draft-a1b2c3d4e5f6",
            "poll_id":"0123456789abcdef0123456789abcdef",
            "poll_id":"0123456789abcdef0123456789abcdef"}"#,
    ] {
        assert!(matches!(
            ClaimWithdrawRequest::decode(bad.as_bytes()),
            Err(EdgeCodecError::Malformed { .. })
        ));
    }
}

/// A real attempt or epoch would show a node which jobs ran before.
#[test]
fn assignments_hide_the_lease_history() {
    let valid = round_trip(&assignment());
    for pointer in ["/lease/epoch", "/lease/attempt"] {
        rejects::<ClaimAssignment>(&valid, pointer, json!(2));
    }
}
