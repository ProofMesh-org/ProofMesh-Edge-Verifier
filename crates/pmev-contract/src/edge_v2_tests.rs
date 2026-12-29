use super::*;
use crate::pm_v1::{LeanPayload, Request, MAX_LEAN_PAYLOAD_BYTES, MAX_SOURCE_BYTES};
use serde_json::{json, Value};

const HEX64: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn lease() -> LeaseRef {
    LeaseRef {
        lease_id: "lease-000000000001a4f2".into(),
        request_id: format!("job-{}", &HEX64[..48]),
        epoch: 1,
        attempt: 1,
    }
}

fn pack(id: &str) -> PackRef {
    PackRef {
        pack_id: id.into(),
        bao_root: HEX64.into(),
        size: 64 << 20,
        r2_url: "https://cdn.example.org/p/a.lcas".into(),
        manifest_url: "https://cdn.example.org/p/a.ltoc".into(),
        manifest_size: 4_096,
        outboard_url: "https://cdn.example.org/p/a.obao".into(),
        dictionary_url: None,
        p2p_peers: vec![P2pPeer {
            node_id: HEX64.into(),
            addrs: vec!["198.51.100.10:41234".into()],
        }],
    }
}

#[test]
fn private_upload_requires_bound_direct_proof_and_redacts_grants() {
    let mut ticket = KproofUploadTicketRequest {
        protocol_version: EDGE_PROTOCOL_VERSION,
        worker_id: edge_worker_id("worker"),
        lease: lease(),
        kproof: KproofReport {
            kproof_sha256: HEX64.into(),
            kproof_size_bytes: MAX_DIRECT_KPROOF_BYTES,
            encoded_size_bytes: MAX_DIRECT_KPROOF_BYTES,
            encoding: BlobEncoding::Identity,
        },
        encoded_sha256: HEX64.into(),
    };
    assert_eq!(
        KproofUploadTicketRequest::decode(&ticket.encode().unwrap()).unwrap(),
        ticket
    );
    let mut complete = KproofUploadCompleteRequest {
        protocol_version: EDGE_PROTOCOL_VERSION,
        submit: SubmitResultRequest {
            protocol_version: EDGE_PROTOCOL_VERSION,
            worker_id: ticket.worker_id.clone(),
            lease: lease(),
            elapsed_ms: 5,
            result: EdgeResult::KproofUploaded(ticket.kproof.clone()),
        },
        upload_id: "c".repeat(64),
        encoded_sha256: HEX64.into(),
    };
    assert_eq!(
        KproofUploadCompleteRequest::decode(&complete.encode().unwrap()).unwrap(),
        complete
    );
    complete.submit.protocol_version += 1;
    assert!(complete.encode().is_err());
    complete.submit.protocol_version = EDGE_PROTOCOL_VERSION;
    complete.submit.result = EdgeResult::DraftPassed(DraftPassedReport { diagnostics: None });
    assert!(complete.encode().is_err());
    ticket.encoded_sha256 = "a".repeat(64);
    assert!(ticket.encode().is_err());
    ticket.kproof.encoding = BlobEncoding::Zstd;
    assert!(ticket.encode().is_ok());
    ticket.kproof.encoded_size_bytes += 1;
    assert!(ticket.encode().is_err());
    let mut response = KproofUploadTicketResponse {
        protocol_version: EDGE_PROTOCOL_VERSION,
        upload_id: HEX64.into(),
        put_url: "https://storage.example/key?X-Amz-Signature=private-token".into(),
        expires_at_ms: 42,
    };
    let mut grant = pack("a");
    grant.dictionary_url = Some(response.put_url.clone());
    grant.r2_url = response.put_url.clone();
    assert!(response.encode().is_ok());
    assert!(!format!("{grant:?} {response:?}").contains("private-token"));
    response.put_url = "http://storage.example/unsafe".into();
    assert!(response.encode().is_err());
}

fn assignment() -> ClaimAssignment {
    ClaimAssignment {
        protocol_version: 2,
        lease: EdgeLease {
            lease_id: lease().lease_id,
            request_id: lease().request_id,
            epoch: 1,
            attempt: 1,
            expires_at_ms: 1_766_660_000_000,
        },
        execution_spec: ExecutionSpec {
            capability: "lean4:l1".into(),
            environment_id: "lean436-mathlib".into(),
            toolchain: "leanprover/lean4:v4.36.0".into(),
            allow_sorry: false,
            memory_cap_mb: 14_336,
            zram_cap_mb: 12_288,
            fsize_cap_mb: 2_048,
            timeout_secs: 300,
            max_heartbeats: 400_000,
            delivery_mode: DeliveryMode::KproofUploadUnder16Mb,
        },
        dependency_plan: DependencyPlan {
            base_packs: vec![pack("mathlib-v436-fc4f59")],
            precompiled_modules: vec![PrecompiledModule {
                module: "Conjectures.Heavy.FFTBase".into(),
                pack: pack("heavy-1"),
            }],
            compile_from_source_modules: vec![SourceModule {
                module: "Conjectures.Goldbach.LightLemma1".into(),
                source_zst_b64: "AAAA".into(),
                expected_public_olean_blake3: HEX64.into(),
            }],
        },
        target_payload: TargetPayload {
            assembled_lean_source_zst_b64: "AAAA".into(),
            target_module: None,
            target_constants: vec!["ProofMesh.Node_n42.goal".into()],
            frozen_type_check_snippet: Some("example : True := trivial".into()),
        },
    }
}

fn profile() -> NodeProfile {
    NodeProfile {
        display_name: Some("书房".into()),
        client_version: "0.1.0".into(),
        memory_tier: MemoryTier::T1_16G,
        total_ram_mb: 16_000,
        sandbox_cap_ram_mb: 8_000,
        zram_cap_mb: 0,
        cpu_logical_cores: 8,
        isp_region_tag: "CN-East-CT".into(),
    }
}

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

fn heartbeat() -> HeartbeatRequest {
    HeartbeatRequest {
        protocol_version: 2,
        worker_id: "draft-a1b2c3d4e5f6".into(),
        free_ram_mb: 9_000,
        sandbox_slots_free: 1,
        p2p: P2pStatus {
            iroh_node_id: Some(HEX64.into()),
            listen_port: Some(41_234),
            nat_type: NatType::Cone,
            uplink_kbps: 30_000,
            upload_limit_kbps: 6_000,
        },
        cache: CacheReport {
            incarnation: 1,
            delta_seq: 4,
            delta_added: vec![1, u64::MAX],
            delta_evicted: vec![2],
            baseline: Some(BaselineDigest {
                generation: 2,
                covers_seq: 3,
                filter_b64: "AAAA".into(),
            }),
        },
        profile: Some(profile()),
        custody_response: Some(CustodyResponse {
            nonce: HEX64.into(),
            digest: None,
        }),
        trust_root_version: Some(1),
    }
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

fn claim() -> ClaimRequest {
    ClaimRequest {
        protocol_version: 2,
        worker_id: "draft-a1b2c3d4e5f6".into(),
        wait_secs: 25,
        memory_tier: MemoryTier::T2_32G,
        free_ram_mb: 20_000,
        capabilities: BTreeSet::from(["lean4:l1".into(), "lean4:l1-draft".into()]),
        toolchains: BTreeSet::from(["leanprover/lean4:v4.36.0".into()]),
    }
}

fn submit(result: EdgeResult) -> SubmitResultRequest {
    SubmitResultRequest {
        protocol_version: 2,
        worker_id: "draft-a1b2c3d4e5f6".into(),
        lease: lease(),
        elapsed_ms: 12_000,
        result,
    }
}

fn results() -> Vec<EdgeResult> {
    vec![
        EdgeResult::Failed(FailedReport {
            diagnostics: "type mismatch".into(),
        }),
        EdgeResult::OomExceededTier(OomReport {
            trigger: OomTrigger::MemoryMax,
            peak_rss_mb: 8_192,
            peak_zram_mb: 0,
            samples: vec![
                MemorySample {
                    at_ms: 0,
                    rss_mb: 10,
                },
                MemorySample {
                    at_ms: 500,
                    rss_mb: 8_192,
                },
            ],
        }),
        EdgeResult::InfraFault(InfraFaultReport {
            failure_class: FailureClass::ResourceLimit,
            detail: None,
        }),
        EdgeResult::DraftPassed(DraftPassedReport { diagnostics: None }),
        EdgeResult::KproofUploaded(KproofReport {
            kproof_sha256: HEX64.into(),
            kproof_size_bytes: MAX_DIRECT_KPROOF_BYTES,
            encoding: BlobEncoding::Zstd,
            encoded_size_bytes: 1_000_000,
        }),
        EdgeResult::QuorumReceipt(QuorumReport {
            kproof_sha256: HEX64.into(),
            kproof_size_bytes: 100 << 30,
            bao_root_hash: HEX64.into(),
            public_olean_sha256: HEX64.into(),
            public_olean_size_bytes: 20_000,
            local_receipt_sha256: HEX64.into(),
            local_receipt_size_bytes: 6_488_764,
            receipt_summary: ReceiptSummary {
                kernel_git_rev: "a".repeat(40),
                verdict: LocalVerdict::TaintedVerified,
                target_type_sha256: vec![HEX64.into()],
                axioms: BTreeSet::from(["propext".into()]),
                taint_reasons: BTreeSet::from(["olean_library_unsafe_skipped".into()]),
            },
        }),
    ]
}

fn round_trip<M: EdgeMessage + PartialEq + std::fmt::Debug>(message: &M) -> Value {
    let bytes = message.encode().unwrap();
    assert_eq!(&M::decode(&bytes).unwrap(), message);
    let value: Value = serde_json::from_slice(&bytes).unwrap();

    // Properties every message shares.
    let mut newer = value.clone();
    newer["protocol_version"] = json!(3);
    // Refused whether or not the rest still parses.
    assert_eq!(
        M::decode(newer.to_string().as_bytes()),
        Err(EdgeCodecError::UnsupportedVersion)
    );
    newer["added_in_v3"] = json!(true);
    assert_eq!(
        M::decode(newer.to_string().as_bytes()),
        Err(EdgeCodecError::UnsupportedVersion)
    );
    let mut unknown = value.clone();
    unknown["is_canary"] = json!(true);
    assert!(matches!(
        M::decode(unknown.to_string().as_bytes()),
        Err(EdgeCodecError::Malformed { .. })
    ));
    let mut padded = bytes.clone();
    padded.resize(M::MAX_BYTES + 1, b' ');
    assert_eq!(
        M::decode(&padded),
        Err(EdgeCodecError::TooLarge {
            limit: M::MAX_BYTES
        })
    );
    for cut in (0..bytes.len()).step_by(7) {
        assert!(M::decode(&bytes[..cut]).is_err());
    }
    value
}

/// Set one JSON pointer and expect the content check, not the parser, to refuse.
fn rejects<M: EdgeMessage + std::fmt::Debug>(valid: &Value, pointer: &str, bad: Value) {
    let mut value = valid.clone();
    *value
        .pointer_mut(pointer)
        .unwrap_or_else(|| panic!("{pointer}")) = bad.clone();
    match M::decode(value.to_string().as_bytes()) {
        Err(EdgeCodecError::Invalid(_)) => {}
        other => panic!("{pointer} = {:.80}: {other:?}", bad.to_string()),
    }
}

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
fn submissions_reject_contradictions() {
    let messages: Vec<Value> = results()
        .into_iter()
        .map(|r| round_trip(&submit(r)))
        .collect();
    let [failed, oom, infra, _, kproof, quorum] = messages.as_slice() else {
        panic!("six results");
    };
    let long = "x".repeat(MAX_DETAIL_LEN + 1);
    for (valid, pointer, bad) in [
        (failed, "/result/diagnostics", json!(long)),
        (failed, "/lease/epoch", json!(0)),
        (oom, "/result/samples", json!([])),
        (oom, "/result/samples/1/at_ms", json!(0)),
        (oom, "/result/samples/1/rss_mb", json!(8_193)),
        (oom, "/result/peak_rss_mb", json!(0)),
        (infra, "/result/failure_class", json!("proof_rejected")),
        (
            kproof,
            "/result/kproof_size_bytes",
            json!(MAX_KPROOF_BYTES + 1),
        ),
        (kproof, "/result/kproof_size_bytes", json!(0)),
        (kproof, "/result/encoded_size_bytes", json!(0)),
        (
            kproof,
            "/result/encoded_size_bytes",
            json!(MAX_KPROOF_BYTES + 1),
        ),
        (kproof, "/result/encoding", json!("identity")),
        (kproof, "/result/kproof_sha256", json!("0")),
        (quorum, "/result/bao_root_hash", json!("0")),
        (quorum, "/result/local_receipt_size_bytes", json!(0)),
        (quorum, "/result/public_olean_size_bytes", json!(u64::MAX)),
        (quorum, "/result/receipt_summary/verdict", json!("verified")),
        (
            quorum,
            "/result/receipt_summary/target_type_sha256",
            json!([]),
        ),
        (quorum, "/result/receipt_summary/axioms", json!(["a b"])),
        (
            quorum,
            "/result/receipt_summary/kernel_git_rev",
            json!("main"),
        ),
    ] {
        rejects::<SubmitResultRequest>(valid, pointer, bad);
    }
    // serde ignores deny_unknown_fields on the tagged enum itself, but the report
    // types inside still enforce it.
    let mut extra = kproof.clone();
    extra["result"]["trusted"] = json!(true);
    assert!(SubmitResultRequest::decode(extra.to_string().as_bytes()).is_err());

    for result in results() {
        let (formal, draft) = (
            result.fits_capability("lean4:l1"),
            result.fits_capability(DRAFT_CAPABILITY),
        );
        let expected = match result {
            EdgeResult::DraftPassed(_) => (false, true),
            EdgeResult::KproofUploaded(_) | EdgeResult::QuorumReceipt(_) => (true, false),
            _ => (true, true),
        };
        assert_eq!((formal, draft), expected);
    }
}

fn chunked(encoded_size_bytes: u64) -> KproofReport {
    KproofReport {
        kproof_sha256: HEX64.into(),
        kproof_size_bytes: MAX_KPROOF_BYTES,
        encoding: BlobEncoding::Zstd,
        encoded_size_bytes,
    }
}

#[test]
fn chunks_cover_the_certificate_exactly() {
    for size in [
        1,
        KPROOF_CHUNK_BYTES - 1,
        KPROOF_CHUNK_BYTES,
        KPROOF_CHUNK_BYTES + 1,
        MAX_DIRECT_KPROOF_BYTES + 1,
        MAX_KPROOF_BYTES,
    ] {
        let report = chunked(size);
        let count = report.chunk_count();
        let lengths: Vec<u64> = (0..count).map(|i| report.chunk_len(i).unwrap()).collect();
        assert_eq!(lengths.iter().sum::<u64>(), size);
        let (last, full) = lengths.split_last().unwrap();
        assert!(full.iter().all(|len| *len == KPROOF_CHUNK_BYTES) && *last >= 1);
        assert_eq!(report.chunk_len(count), None);
        assert_eq!(report.chunk_len(u32::MAX), None);
    }
    assert_eq!(chunked(MAX_KPROOF_BYTES).chunk_count(), MAX_KPROOF_CHUNKS);
    assert_eq!(MAX_KPROOF_CHUNKS, 32);
    // Sizes a decoder would refuse must not overflow either.
    assert_eq!(chunked(0).chunk_count(), 0);
    assert_eq!(chunked(0).chunk_len(0), None);
    assert_eq!(chunked(u64::MAX).chunk_count(), u32::MAX);
    assert!(!chunked(MAX_DIRECT_KPROOF_BYTES).is_chunked());
    assert!(chunked(MAX_DIRECT_KPROOF_BYTES + 1).is_chunked());
}

#[test]
fn chunk_messages_are_checked() {
    let mut request = KproofChunkRequest {
        protocol_version: 2,
        worker_id: "draft-a1b2c3d4e5f6".into(),
        lease: lease(),
        kproof: chunked(MAX_DIRECT_KPROOF_BYTES + 1),
        chunk: Some(ChunkRef {
            index: 2,
            sha256: HEX64.into(),
        }),
    };
    let valid = round_trip(&request);
    for (pointer, bad) in [
        ("/worker_id", json!("someone")),
        ("/lease/lease_id", json!("lease-0000000000000000")),
        ("/chunk/index", json!(3)),
        ("/chunk/sha256", json!("0")),
        // Fits into submit-result.
        ("/kproof/encoded_size_bytes", json!(MAX_DIRECT_KPROOF_BYTES)),
        ("/kproof/encoded_size_bytes", json!(MAX_KPROOF_BYTES + 1)),
        ("/kproof/encoding", json!("identity")),
    ] {
        rejects::<KproofChunkRequest>(&valid, pointer, bad);
    }
    request.chunk = None;
    round_trip(&request);

    let answer = |missing| KproofChunkResponse {
        protocol_version: 2,
        missing,
    };
    round_trip(&answer(vec![]));
    round_trip(&answer((0..MAX_KPROOF_CHUNKS).collect()));
    for bad in [vec![1, 0], vec![1, 1], vec![MAX_KPROOF_CHUNKS]] {
        assert!(answer(bad).encode().is_err());
    }
}

/// The server answers this one with `payload_too_large`.
#[test]
fn oversized_certificates_are_told_apart() {
    let valid = round_trip(&submit(EdgeResult::KproofUploaded(chunked(
        MAX_KPROOF_BYTES,
    ))));
    let decode = |pointer: &str, value: Value| {
        let mut message = valid.clone();
        *message.pointer_mut(pointer).unwrap() = value;
        SubmitResultRequest::decode(message.to_string().as_bytes()).unwrap_err()
    };
    for field in ["/result/kproof_size_bytes", "/result/encoded_size_bytes"] {
        assert!(decode(field, json!(MAX_KPROOF_BYTES + 1)).is_kproof_too_large());
        assert!(!decode(field, json!(0)).is_kproof_too_large());
    }
    assert!(!decode("/result/kproof_sha256", json!("0")).is_kproof_too_large());
}

/// A real attempt or epoch would show a node which jobs ran before.
#[test]
fn assignments_hide_the_lease_history() {
    let valid = round_trip(&assignment());
    for pointer in ["/lease/epoch", "/lease/attempt"] {
        rejects::<ClaimAssignment>(&valid, pointer, json!(2));
    }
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
