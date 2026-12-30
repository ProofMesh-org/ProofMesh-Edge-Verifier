use super::super::PrivateR2;
use super::*;
use base64::{engine::general_purpose::STANDARD, Engine};
use ed25519_dalek::SigningKey;
use pmev_cas::packfile::{
    build_pack, sign_manifest, FileInput, FileKind, ModuleInput, ModuleLayout, PackSpec, TrustRoot,
    TrustRootSpec, TrustStore, BASE_NAMESPACES, BASE_WINDOW,
};
use pmev_cas::r2_fetcher::{FetchConfig, HttpFetcher};

fn signer() -> SigningKey {
    SigningKey::from_bytes(&[42; 32])
}

fn release(epoch: u64, name: &str) -> Release {
    let mut bytes = b"olean\x02\x01".to_vec();
    bytes.resize(80, 0);
    bytes.extend_from_slice(&BASE_WINDOW.start.to_le_bytes());
    bytes.resize(1200, epoch as u8);
    let spec = PackSpec {
        pack_id: "extra",
        toolchain: "leanprover/lean4:v4.36.0",
        epoch,
        zstd_level: 3,
    };
    let module = ModuleInput {
        name,
        layout: ModuleLayout::Plain,
        files: vec![FileInput {
            kind: FileKind::Olean,
            data: &bytes,
        }],
    };
    let manifest = build_pack(&spec, &[module], None).unwrap().manifest;
    let signed = sign_manifest(&manifest, &[signer()]).unwrap();
    let pack = PackRef {
        pack_id: manifest.pack_id.clone(),
        bao_root: manifest.lcas_root.to_hex().to_string(),
        size: manifest.lcas_len,
        manifest_size: signed.len() as u32,
        manifest_url: format!("https://packs.example.org/{epoch}.ltoc"),
        r2_url: format!("https://packs.example.org/{epoch}.lcas"),
        outboard_url: format!("https://packs.example.org/{epoch}.obao"),
        dictionary_url: None,
        p2p_peers: vec![],
    };
    Release {
        environment: "env".into(),
        pack,
        signed_ltoc_b64: STANDARD.encode(signed),
    }
}

fn setup() -> (PackIndex, EdgeEnvironment) {
    let trust = TrustStore::new(
        TrustRoot::new(TrustRootSpec {
            version: 1,
            base_keys: vec![signer().verifying_key().to_bytes()],
            extension_keys: vec![],
            base_threshold: 1,
            extension_threshold: 1,
            reserved_namespaces: BASE_NAMESPACES.map(String::from).into(),
        })
        .unwrap(),
    );
    (
        PackIndex::new(trust, HttpFetcher::new(FetchConfig::default())),
        EdgeEnvironment {
            toolchain: "leanprover/lean4:v4.36.0".into(),
            base_packs: vec![],
            extension_packs: vec![],
        },
    )
}

#[test]
fn validates_full_binding_and_rejects_base_or_mixed_release() {
    let (index, env) = setup();
    let scope = PublicScope::default();
    let mut a = release(1, "Project.A");
    assert!(a.verify(&index, "env", &env, &scope).is_ok());
    assert!(a.verify(&index, "other", &env, &scope).is_err());
    assert!(release(1, "Mathlib.Test")
        .verify(&index, "env", &env, &scope)
        .is_err());
    let b = release(2, "Project.A");
    a.pack = b.pack;
    assert!(a.verify(&index, "env", &env, &scope).is_err());
    let mut signed = STANDARD.decode(&a.signed_ltoc_b64).unwrap();
    *signed.last_mut().unwrap() ^= 1;
    a.signed_ltoc_b64 = STANDARD.encode(signed);
    a.pack = release(1, "Project.A").pack;
    assert!(a.verify(&index, "env", &env, &scope).is_err());
}

#[test]
fn signed_release_missing_required_sidecars_never_replaces_the_journal() {
    let temp = tempfile::tempdir().unwrap();
    let folder = temp.path();
    let (index, env) = setup();
    let scope = PublicScope::default();
    let a = release(1, "Project.A");
    let mut b = release(2, "Project.A");
    let verified = b.verify(&index, "env", &env, &scope).unwrap();
    let mut incomplete = (*verified.manifest).clone();
    incomplete.modules[0].layout = ModuleLayout::WithSidecars;
    let signed = sign_manifest(&incomplete, &[signer()]).unwrap();
    b.pack.manifest_size = signed.len() as u32;
    b.signed_ltoc_b64 = STANDARD.encode(signed);
    let next = folder.join("next.json");
    std::fs::write(&next, serde_json::to_vec(&a).unwrap()).unwrap();
    let first = activate(folder, &index, "env", &env, None, &scope).unwrap();
    let committed = std::fs::read(folder.join("active.json")).unwrap();
    std::fs::write(&next, serde_json::to_vec(&b).unwrap()).unwrap();
    for cached in [Some(&first), None] {
        assert!(activate(folder, &index, "env", &env, cached, &scope).is_err());
        assert_eq!(
            std::fs::read(folder.join("active.json")).unwrap(),
            committed
        );
    }
}

#[test]
fn incompatible_module_or_url_is_refused_before_publication() {
    let (index, env) = setup();
    let scope = PublicScope::default();
    for name in ["Project.Bad-Name", "Project.0Bad", "Project.λ"] {
        assert!(release(1, name)
            .verify(&index, "env", &env, &scope)
            .is_err());
    }
    let mut a = release(1, "Project.A");
    for url in [
        "https://packs.example.org/../private/file",
        "https://packs.example.org/a?token=unused",
        "https://packs.example.org/a#fragment",
        "http://127.0.0.1/public",
    ] {
        a.pack.r2_url = url.into();
        assert!(a.verify(&index, "env", &env, &scope).is_err());
    }
}

#[test]
fn cannot_register_another_environments_private_id_root_or_path() {
    use crate::config::Env;
    use std::collections::BTreeMap;
    let (index, env) = setup();
    let a = release(1, "Project.A");
    let base = format!("https://{}.r2.cloudflarestorage.com", "1".repeat(32));
    let mut other = env.clone();
    let mut pack = a.pack.clone();
    pack.pack_id = "private".into();
    pack.r2_url = format!("{base}/pilot/packs/a.lcas");
    pack.manifest_url = format!("{base}/pilot/packs/a.ltoc");
    pack.outboard_url = format!("{base}/pilot/packs/a.obao");
    other.base_packs.push(pack);
    let envs = BTreeMap::from([("other".into(), other)]);
    let vars = Env {
        lookup: &|key| {
            Ok(Some(match key {
                "PM_VERIFY_R2_ENDPOINT" => base.clone(),
                "PM_VERIFY_R2_BUCKET" => "pilot".into(),
                "PM_VERIFY_R2_ACCESS_KEY_ID" => "A".repeat(32),
                "PM_VERIFY_R2_SECRET_ACCESS_KEY" => "s".repeat(64),
                "PM_VERIFY_R2_PACK_IDS" => "private".into(),
                _ => return Ok(None),
            }))
        },
    };
    let r2 = PrivateR2::load(&vars, &envs, true, std::time::Duration::from_secs(10)).unwrap();
    let scope = PublicScope::new(r2.as_ref(), envs.values());
    assert!(a.verify(&index, "env", &env, &scope).is_err());
    let b = release(2, "Project.A");
    assert!(b.verify(&index, "env", &env, &scope).is_ok());
    let mut alias = b.pack.clone();
    alias.pack_id = "private".into();
    assert!(!scope.permits(&alias));
    let mut alias = b.pack;
    alias.dictionary_url = Some(format!("{base}/pilot/packs/dict"));
    assert!(!scope.permits(&alias));
}

#[test]
fn activation_pins_lease_and_survives_interruption_restart_and_rollback() {
    let temp = tempfile::tempdir().unwrap();
    let folder = temp.path().join("edge/extensions").join(hex::encode("env"));
    std::fs::create_dir_all(&folder).unwrap();
    let next = folder.join("next.json");
    let (index, env) = setup();
    let hot = Extensions::with_scope(temp.path(), PublicScope::default());
    let a = release(1, "Project.A");
    let b = release(2, "Project.A");
    let payload: pmev_contract::pm_v1::LeanPayload = serde_json::from_value(serde_json::json!({
        "request":{"schema_version":1,"request_id":"req1","project_id":"p","bench_id":"b",
            "manifest_version":"v1","work_id":"w","work_version":1,"delivery_id":"d",
            "capability":"lean4:l1","environment_id":"env","content_sha256":"0".repeat(64)},
        "source":"", "signatures":[], "required_modules":["Project.A"]
    }))
    .unwrap();
    let assigned = |hot: &Extensions, id: &str, now: u64| {
        let lease = pmev_store::JobLease {
            lease_id: id.into(),
            request_id: "req1".into(),
            worker_id: "worker".into(),
            epoch: 1,
            attempt: 1,
            acquired_at_ms: now,
            expires_at_ms: now + 100,
        };
        hot.plan(Some(&index), &env, &payload, &lease, now)
            .unwrap()
            .unwrap()
            .precompiled_modules[0]
            .pack
            .bao_root
            .clone()
    };
    std::fs::write(&next, serde_json::to_vec(&a).unwrap()).unwrap();
    assert_eq!(assigned(&hot, "old", 1), a.pack.bao_root);
    assert_eq!(assigned(&hot, "same", 1), a.pack.bao_root);
    {
        let pins = hot.pinned.lock().unwrap();
        assert!(Arc::ptr_eq(&pins["old"].1, &pins["same"].1));
    }
    hot.renew("old", 500);
    std::fs::write(&next, b"{").unwrap();
    assert_eq!(assigned(&hot, "during", 2), a.pack.bao_root);
    std::fs::write(&next, serde_json::to_vec(&b).unwrap()).unwrap();
    assert_eq!(assigned(&hot, "new", 3), b.pack.bao_root);
    assert_eq!(assigned(&hot, "old", 105), a.pack.bao_root);
    let restarted = Extensions::with_scope(temp.path(), PublicScope::default());
    assert_eq!(assigned(&restarted, "after", 110), b.pack.bao_root);
    std::fs::write(&next, serde_json::to_vec(&a).unwrap()).unwrap();
    assert_eq!(assigned(&restarted, "stale", 111), b.pack.bao_root);
    let rollback =
        serde_json::json!({"rollback_from":b.pack.bao_root,"rollback_to":a.pack.bao_root});
    std::fs::write(&next, serde_json::to_vec(&rollback).unwrap()).unwrap();
    assert_eq!(assigned(&restarted, "back", 112), a.pack.bao_root);
    assert_eq!(assigned(&restarted, "after", 113), b.pack.bao_root);
    assert_eq!(assigned(&restarted, "later", 300), a.pack.bao_root);
    assert_eq!(restarted.pinned.lock().unwrap().len(), 1);
    // A valid but stale command after loss of the journal cannot reset
    // the in-memory watermark or flip the selected release.
    std::fs::rename(folder.join("active.json"), folder.join("saved.json")).unwrap();
    std::fs::write(&next, serde_json::to_vec(&b).unwrap()).unwrap();
    assert_eq!(
        assigned(&restarted, "still-rolled-back", 301),
        a.pack.bao_root
    );
    assert!(!folder.join("active.json").exists());
}
