use super::validation::is_valid_artifact_url;
use super::*;
use crate::pm_v1::{
    FailureClass, LeanPayload, Request, DRAFT_CAPABILITY, MAX_DETAIL_LEN, MAX_LEAN_PAYLOAD_BYTES,
    MAX_SOURCE_BYTES,
};
use crate::tier::MemoryTier;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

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

// Keep the original edge_v2::tests::<name> paths for test filters.
include!("wire.rs");
include!("heartbeat.rs");
include!("claim.rs");
include!("submit.rs");
