use super::*;
use std::collections::BTreeMap;

const SUBMIT: &str = "submit-token-0123456789abcdef-0001";
const RECEIPT: &str = "receipt-key-0123456789abcdef-00001";
const AX_SUBMIT: &str = "ax-submit-token-0123456789abcdef-1";
const AX_RECEIPT: &str = "ax-receipt-key-0123456789abcdef-01";
const OTHER: &str = "other-secret-0123456789abcdef-0001";

fn base(dir: &Path) -> BTreeMap<String, String> {
    [
        ("PM_VERIFY_STATE", dir.to_str().unwrap()),
        ("PM_VERIFY_ENVIRONMENT", "env-v1"),
        ("PM_VERIFY_SUBMIT_TOKEN", SUBMIT),
        ("PM_VERIFY_RECEIPT_KEY", RECEIPT),
    ]
    .map(|(key, value)| (key.to_owned(), value.to_owned()))
    .into()
}

fn with_axioms(dir: &Path) -> BTreeMap<String, String> {
    let mut vars = base(dir);
    for (key, value) in [
        ("PM_VERIFY_LANES", "AXIOMS"),
        ("PM_VERIFY_AXIOMS_ENVIRONMENT", "env-ax"),
        ("PM_VERIFY_AXIOMS_BIND", "127.0.0.1:8793"),
        ("PM_VERIFY_AXIOMS_SUBMIT_TOKEN", AX_SUBMIT),
        ("PM_VERIFY_AXIOMS_RECEIPT_KEY", AX_RECEIPT),
        ("PM_VERIFY_AXIOMS_WORKER_ID", "axioms-worker"),
    ] {
        vars.insert(key.into(), value.into());
    }
    vars
}

fn load(vars: &BTreeMap<String, String>) -> Result<ServerConfig, ConfigError> {
    ServerConfig::load(&|name| Ok(vars.get(name).cloned()))
}

fn rejects(vars: &BTreeMap<String, String>, needle: &str) {
    let error = load(vars).expect_err(needle).to_string();
    assert!(error.contains(needle), "{error}");
    for value in vars.values().filter(|v| v.len() >= 32) {
        assert!(!error.contains(value.as_str()), "error quotes a value");
    }
}

fn edge_fixture(dir: &tempfile::TempDir) -> (BTreeMap<String, String>, std::path::PathBuf) {
    let envs_file = dir.path().join("environments.json");
    let pack = serde_json::json!({
        "pack_id": "base",
        "bao_root": "ab".repeat(32),
        "size": 1024,
        "r2_url": "https://packs.example.org/base.lcas",
        "manifest_url": "https://packs.example.org/base.ltoc",
        "manifest_size": 512,
        "outboard_url": "https://packs.example.org/base.obao",
        "p2p_peers": [],
    });
    std::fs::write(
        &envs_file,
        serde_json::json!({
            "env-v1": { "toolchain": "leanprover/lean4:v4.36.0", "base_packs": [pack] }
        })
        .to_string(),
    )
    .unwrap();
    let trust_file = dir.path().join("trust.json");
    let key_hex = hex::encode(
        ed25519_dalek::SigningKey::from_bytes(&[7; 32])
            .verifying_key()
            .to_bytes(),
    );
    std::fs::write(
        &trust_file,
        serde_json::json!({
            "version": 1,
            "base_keys": [key_hex],
            "base_threshold": 1,
            "extension_threshold": 1,
        })
        .to_string(),
    )
    .unwrap();

    let mut edge_vars = base(dir.path());
    edge_vars.insert("PM_VERIFY_HOST_URL".into(), "http://127.0.0.1:8787".into());
    edge_vars.insert("PM_VERIFY_HOST_CALLBACK_TOKEN".into(), OTHER.into());
    edge_vars.insert("PM_VERIFY_EDGE_BIND".into(), "127.0.0.1:8792".into());
    edge_vars.insert(
        "PM_VERIFY_EDGE_ENVIRONMENTS".into(),
        envs_file.to_str().unwrap().into(),
    );
    (edge_vars, trust_file)
}

// Keep the original config::tests::<name> paths for test filters and CI.
include!("listeners.rs");
include!("edge.rs");
