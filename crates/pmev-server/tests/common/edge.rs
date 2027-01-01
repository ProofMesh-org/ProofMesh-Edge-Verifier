use super::{vars, Vars, CALLBACK};
use pmev_contract::edge_v2::{
    CacheReport, ClaimRequest, HeartbeatRequest, NatType, NodeProfile, P2pStatus,
    EDGE_PROTOCOL_VERSION,
};
use pmev_contract::tier::MemoryTier;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::Path;

/// Stands in for the identity check of the Host. Every token starting with `pmt_`
/// belongs to a trusted member of its own. Returns the origin.
pub async fn identity_host() -> String {
    identity_host_with_role("trusted_verifier").await
}

pub async fn identity_host_with_role(role: &'static str) -> String {
    async fn health(
        axum::extract::State(role): axum::extract::State<&'static str>,
        headers: axum::http::HeaderMap,
    ) -> Result<String, axum::http::StatusCode> {
        let token = headers
            .get("authorization")
            .and_then(|value| value.to_str().ok()?.strip_prefix("Bearer "))
            .filter(|token| token.starts_with("pmt_"))
            .ok_or(axum::http::StatusCode::UNAUTHORIZED)?;
        let digest = hex::encode(Sha256::digest(token));
        let member = format!("member-{}", &digest[..12]);
        Ok(json!({ "ok": true, "member_id": member, "role": role }).to_string())
    }
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let app = axum::Router::new()
        .route("/api/health", axum::routing::get(health))
        .with_state(role);
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    origin
}

/// [`vars`] with an edge listener that serves `env-v1` from one pack.
pub fn edge_vars(state: &Path, host_origin: &str, pack: &Value) -> Vars {
    let file = state.join("environments.json");
    let environments = json!({
        "env-v1": { "toolchain": "leanprover/lean4:v4.36.0", "base_packs": [pack] },
    });
    std::fs::write(&file, environments.to_string()).unwrap();
    let mut vars = vars(state);
    for (name, value) in [
        ("PM_VERIFY_HOST_URL", host_origin),
        ("PM_VERIFY_HOST_CALLBACK_TOKEN", CALLBACK),
        ("PM_VERIFY_EDGE_BIND", "127.0.0.1:0"),
        ("PM_VERIFY_EDGE_ENVIRONMENTS", file.to_str().unwrap()),
        // All nodes of a test share one address.
        ("PM_VERIFY_EDGE_SOURCE_PER_MINUTE", "1000000"),
    ] {
        vars.insert(name.into(), value.into());
    }
    vars
}

/// A pack no test downloads.
pub fn unused_pack() -> Value {
    json!({
        "pack_id": "unused",
        "bao_root": "ab".repeat(32),
        "size": 1 << 20,
        "r2_url": "https://packs.example.org/base.pack",
        "manifest_url": "https://packs.example.org/base.json",
        "manifest_size": 4096,
        "outboard_url": "https://packs.example.org/base.obao",
        "p2p_peers": [],
    })
}

pub fn node_profile() -> NodeProfile {
    NodeProfile {
        display_name: None,
        client_version: "0.1.0".into(),
        memory_tier: MemoryTier::T1_16G,
        total_ram_mb: 16_384,
        sandbox_cap_ram_mb: 8_192,
        zram_cap_mb: 0,
        cpu_logical_cores: 2,
        isp_region_tag: "test".into(),
    }
}

pub fn first_heartbeat(worker_id: &str) -> HeartbeatRequest {
    HeartbeatRequest {
        protocol_version: EDGE_PROTOCOL_VERSION,
        worker_id: worker_id.into(),
        free_ram_mb: 12_000,
        sandbox_slots_free: 1,
        p2p: P2pStatus {
            iroh_node_id: None,
            listen_port: None,
            nat_type: NatType::Cone,
            uplink_kbps: 20_000,
            upload_limit_kbps: 4_000,
        },
        cache: CacheReport::default(),
        profile: Some(node_profile()),
        custody_response: None,
        trust_root_version: None,
    }
}

pub fn claim_request(worker_id: &str, capability: &str, wait_secs: u8) -> ClaimRequest {
    ClaimRequest {
        protocol_version: EDGE_PROTOCOL_VERSION,
        worker_id: worker_id.into(),
        wait_secs,
        memory_tier: MemoryTier::T1_16G,
        free_ram_mb: 12_000,
        capabilities: [capability.to_owned()].into(),
        toolchains: ["leanprover/lean4:v4.36.0".to_owned()].into(),
    }
}
