#[test]
fn idle_formal_probation_requires_explicit_opt_in() {
    let dir = tempfile::tempdir().unwrap();
    let (mut vars, _) = edge_fixture(&dir);
    let key = "PM_VERIFY_EDGE_IDLE_FORMAL_PROBATION";
    assert!(!load(&vars).unwrap().edge.unwrap().idle_formal_probation);
    vars.insert(key.into(), "yes".into());
    rejects(&vars, "0 or 1");
    vars.insert(key.into(), "1".into());
    let edge = load(&vars).unwrap().edge.unwrap();
    assert!(edge.idle_formal_probation);
    assert!(!edge.draft_probation && !edge.formal_compute);
}

#[test]
fn formal_compute_is_separate_and_requires_draft_probation() {
    let dir = tempfile::tempdir().unwrap();
    let (mut vars, _) = edge_fixture(&dir);
    let key = "PM_VERIFY_EDGE_FORMAL_COMPUTE";
    assert!(!load(&vars).unwrap().edge.unwrap().formal_compute);
    vars.insert(key.into(), "yes".into());
    rejects(&vars, "0 or 1");
    vars.insert(key.into(), "1".into());
    rejects(&vars, "requires PM_VERIFY_EDGE_DRAFT_PROBATION");
    vars.insert("PM_VERIFY_EDGE_DRAFT_PROBATION".into(), "1".into());
    let edge = load(&vars).unwrap().edge.unwrap();
    assert!(edge.formal_compute && edge.formal_callback.is_some());
    assert!(edge.formal_reviewer_worker.is_none());
    let reviewer = "PM_VERIFY_FORMAL_REVIEWER_WORKER";
    vars.insert(reviewer.into(), "other".into());
    rejects(&vars, "must be a PMEV device id");
    vars.insert(reviewer.into(), "draft-abcdef123456".into());
    assert_eq!(
        load(&vars)
            .unwrap()
            .edge
            .unwrap()
            .formal_reviewer_worker
            .as_deref(),
        Some("draft-abcdef123456")
    );
}

#[test]
fn draft_probation_is_explicit() {
    let dir = tempfile::tempdir().unwrap();
    let (mut vars, _) = edge_fixture(&dir);
    let key = "PM_VERIFY_EDGE_DRAFT_PROBATION";
    assert!(!load(&vars).unwrap().edge.unwrap().draft_probation);
    vars.insert(key.into(), "yes".into());
    rejects(&vars, "0 or 1");
    vars.insert(key.into(), "1".into());
    assert!(load(&vars).unwrap().edge.unwrap().draft_probation);
}

#[test]
fn draft_cohorts_are_stable_nested_and_opt_in() {
    let dir = tempfile::tempdir().unwrap();
    let (mut vars, _) = edge_fixture(&dir);
    let percent = "PM_VERIFY_EDGE_DRAFT_PROBATION_PERCENT";
    vars.insert(percent.into(), "101".into());
    rejects(&vars, "between 0 and 100");
    vars.insert(percent.into(), "100".into());
    assert!(!load(&vars)
        .unwrap()
        .edge
        .unwrap()
        .draft_probation_for("Ada"));
    vars.insert("PM_VERIFY_EDGE_DRAFT_PROBATION".into(), "1".into());
    vars.remove(percent);
    let all = load(&vars).unwrap().edge.unwrap();
    assert_eq!(all.draft_probation_percent, 100);
    let cohort = |value: &str| {
        let mut vars = vars.clone();
        vars.insert(percent.into(), value.into());
        load(&vars).unwrap().edge.unwrap()
    };
    let (none, first, more) = (cohort("0"), cohort("10"), cohort("50"));
    let mut hits = 0;
    for n in 0..256 {
        let member = format!("Member-{n}");
        assert!(all.draft_probation_for(&member));
        assert!(!none.draft_probation_for(&member));
        let included = first.draft_probation_for(&member);
        assert_eq!(
            included,
            first.draft_probation_for(&member.to_ascii_lowercase())
        );
        if included {
            hits += 1;
            assert!(more.draft_probation_for(&member));
        }
    }
    assert!((1..256).contains(&hits));
}

#[test]
fn dag_requires_explicit_enablement_and_isolated_review_configuration() {
    let dir = tempfile::tempdir().unwrap();
    let (mut vars, trust_file) = edge_fixture(&dir);
    for (key, value) in [
        ("PM_VERIFY_DAG_ENVIRONMENT", "env-v1"),
        ("PM_VERIFY_DAG_BIND", "127.0.0.1:8793"),
        ("PM_VERIFY_DAG_SUBMIT_TOKEN", AX_SUBMIT),
        ("PM_VERIFY_DAG_RECEIPT_KEY", AX_RECEIPT),
        ("PM_VERIFY_DAG_WORKER_ID", "dag-center"),
    ] {
        vars.insert(key.into(), value.into());
    }
    assert!(load(&vars).unwrap().dag.is_none());
    vars.insert("PM_VERIFY_DAG_ENABLED".into(), "yes".into());
    rejects(&vars, "0 or 1");
    vars.insert("PM_VERIFY_DAG_ENABLED".into(), "1".into());
    rejects(&vars, "trusted edge environment");
    vars.insert(
        "PM_VERIFY_EDGE_PACK_TRUST_ROOT".into(),
        trust_file.display().to_string(),
    );
    rejects(&vars, "PM_VERIFY_CENTRAL_REVIEW");

    let central = dir.path().join("central.json");
    vars.insert(
        "PM_VERIFY_CENTRAL_REVIEW".into(),
        central.display().to_string(),
    );
    std::fs::write(&central, "{}").unwrap();
    rejects(&vars, "PM_VERIFY_DAG_ENVIRONMENT");
    let program =
        serde_json::json!({"program": dir.path().join("fake"), "sha256": "ab".repeat(32)});
    std::fs::write(
        &central,
        serde_json::json!({"env-v1": {
            "lean": dir.path().join("lean"),
            "native": {"bin/lean": "ab".repeat(32)},
            "exporter": program,
            "replay": program,
            "library": [{"dir":dir.path().join("lib"),"manifests":[]}],
            "preload":["Init"]
        }})
        .to_string(),
    )
    .unwrap();
    let config = load(&vars).unwrap();
    assert_eq!(config.lanes.len(), 1);
    assert_eq!(config.dag.as_ref().unwrap().lane, LeanLane::DagL2);
    for (key, value, reason) in [
        ("PM_VERIFY_CAPABILITY", "lean4:dag-l2", "supported lane"),
        ("PM_VERIFY_CAPABILITY", "lean4:dag-module", "supported lane"),
        ("PM_VERIFY_LANES", "DAG_L2", "unknown lane"),
        ("PM_VERIFY_DAG_BIND", "127.0.0.1:8791", "reuses the address"),
        (
            "PM_VERIFY_DAG_SUBMIT_TOKEN",
            SUBMIT,
            "more than one purpose",
        ),
        (
            "PM_VERIFY_DAG_RECEIPT_KEY",
            RECEIPT,
            "more than one purpose",
        ),
        ("PM_VERIFY_DAG_WORKER_ID", "", "required"),
    ] {
        let mut bad = vars.clone();
        bad.insert(key.into(), value.into());
        rejects(&bad, reason);
    }

    // Well-shaped but non-existent compiler files must fail before the DAG listener starts.
    let (_tx, shutdown) = tokio::sync::watch::channel(false);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    assert!(matches!(
        runtime.block_on(crate::app::start(config, shutdown)),
        Err(crate::app::StartError::Dag(_))
    ));
}

#[test]
fn private_storage_requires_an_edge_listener_and_independent_credentials() {
    let dir = tempfile::tempdir().unwrap();
    let mut host_only = base(dir.path());
    host_only.insert("PM_VERIFY_R2_UPLOADS_ENABLED".into(), "1".into());
    rejects(&host_only, "PM_VERIFY_EDGE_BIND");
    let (mut vars, _) = edge_fixture(&dir);
    for (name, value) in [
        ("ENDPOINT", "http://127.0.0.1:9000"),
        ("BUCKET", "pilot"),
        ("UPLOADS_ENABLED", "1"),
        ("ACCESS_KEY_ID", &"a".repeat(32)),
        ("SECRET_ACCESS_KEY", &"b".repeat(64)),
    ] {
        vars.insert(format!("PM_VERIFY_R2_{name}"), value.to_owned());
    }
    assert!(load(&vars).unwrap().edge.unwrap().r2.is_some());
    for name in ["ACCESS_KEY_ID", "SECRET_ACCESS_KEY"] {
        for secret in [SUBMIT, RECEIPT, OTHER] {
            let mut reused = vars.clone();
            reused.insert(format!("PM_VERIFY_R2_{name}"), secret.into());
            rejects(&reused, "more than one purpose");
        }
    }
    let mut public = vars.clone();
    public.insert("PM_VERIFY_ALLOW_NON_LOOPBACK".into(), "1".into());
    public.insert("PM_VERIFY_EDGE_BIND".into(), "0.0.0.0:8792".into());
    rejects(&public, "loopback edge listener");

    // 947-byte prefix, one slash and a 76-byte staging key fit exactly.
    vars.insert("PM_VERIFY_R2_CERT_PREFIX".into(), "z".repeat(947));
    assert!(load(&vars).is_ok());
    vars.insert("PM_VERIFY_R2_CERT_PREFIX".into(), "z".repeat(948));
    rejects(&vars, "PM_VERIFY_R2_CERT_PREFIX");
}

#[test]
fn trust_root_rotation_env_vars_require_pack_trust_and_validate() {
    let dir = tempfile::tempdir().unwrap();
    let (mut edge_vars, trust_file) = edge_fixture(&dir);
    // Without PM_VERIFY_EDGE_PACK_TRUST_ROOT both new vars must be refused.
    let mut missing_root = edge_vars.clone();
    missing_root.insert(
        "PM_VERIFY_EDGE_TRUST_ROOT_BASE_URL".into(),
        "https://packs.example.org/roots".into(),
    );
    rejects(&missing_root, "PM_VERIFY_EDGE_PACK_TRUST_ROOT");

    let mut missing_root_min = edge_vars.clone();
    missing_root_min.insert("PM_VERIFY_EDGE_MIN_TRUST_ROOT_VERSION".into(), "2".into());
    rejects(&missing_root_min, "PM_VERIFY_EDGE_PACK_TRUST_ROOT");

    // With pack trust root configured: valid HTTPS and loopback HTTP succeed.
    edge_vars.insert(
        "PM_VERIFY_EDGE_PACK_TRUST_ROOT".into(),
        trust_file.to_str().unwrap().into(),
    );
    let mut valid = edge_vars.clone();
    valid.insert(
        "PM_VERIFY_EDGE_TRUST_ROOT_BASE_URL".into(),
        "https://packs.example.org/roots/".into(),
    );
    valid.insert("PM_VERIFY_EDGE_MIN_TRUST_ROOT_VERSION".into(), "3".into());
    let loaded = load(&valid).unwrap();
    let edge = loaded.edge.unwrap();
    assert_eq!(
        edge.trust_root_base_url.as_deref(),
        Some("https://packs.example.org/roots")
    );
    assert_eq!(edge.min_trust_root_version, Some(3));

    let mut loopback = edge_vars.clone();
    loopback.insert(
        "PM_VERIFY_EDGE_TRUST_ROOT_BASE_URL".into(),
        "http://127.0.0.1:9000/roots".into(),
    );
    assert_eq!(
        load(&loopback)
            .unwrap()
            .edge
            .unwrap()
            .trust_root_base_url
            .as_deref(),
        Some("http://127.0.0.1:9000/roots")
    );

    // Invalid values are refused.
    for (key, value, needle) in [
        (
            "PM_VERIFY_EDGE_TRUST_ROOT_BASE_URL",
            "http://packs.example.org/roots",
            "PM_VERIFY_EDGE_TRUST_ROOT_BASE_URL",
        ),
        (
            "PM_VERIFY_EDGE_TRUST_ROOT_BASE_URL",
            "https://user:pw@packs.example.org/roots",
            "PM_VERIFY_EDGE_TRUST_ROOT_BASE_URL",
        ),
        (
            "PM_VERIFY_EDGE_TRUST_ROOT_BASE_URL",
            "https://packs.example.org/roots?token=secret",
            "PM_VERIFY_EDGE_TRUST_ROOT_BASE_URL",
        ),
        (
            "PM_VERIFY_EDGE_MIN_TRUST_ROOT_VERSION",
            "0",
            "PM_VERIFY_EDGE_MIN_TRUST_ROOT_VERSION",
        ),
        (
            "PM_VERIFY_EDGE_MIN_TRUST_ROOT_VERSION",
            "abc",
            "PM_VERIFY_EDGE_MIN_TRUST_ROOT_VERSION",
        ),
        (
            "PM_VERIFY_EDGE_MAX_UNSTARTED_SECS",
            "59",
            "PM_VERIFY_EDGE_MAX_UNSTARTED_SECS",
        ),
        (
            "PM_VERIFY_EDGE_MAX_UNSTARTED_SECS",
            "7201",
            "PM_VERIFY_EDGE_MAX_UNSTARTED_SECS",
        ),
    ] {
        let mut bad = edge_vars.clone();
        bad.insert(key.into(), value.into());
        rejects(&bad, needle);
    }

    let default_cfg = load(&edge_vars).unwrap();
    assert_eq!(
        default_cfg.edge.as_ref().unwrap().max_unstarted,
        Duration::from_secs(600)
    );
    let mut extended = edge_vars.clone();
    extended.insert("PM_VERIFY_EDGE_MAX_UNSTARTED_SECS".into(), "1800".into());
    let extended_cfg = load(&extended).unwrap();
    assert_eq!(
        extended_cfg.edge.as_ref().unwrap().max_unstarted,
        Duration::from_secs(1800)
    );
}

#[test]
fn edge_module_indexes_validation_and_loading() {
    let dir = tempfile::tempdir().unwrap();
    let envs_file = dir.path().join("environments.json");
    let base_pack = serde_json::json!({
        "pack_id": "base-0000",
        "bao_root": "a".repeat(64),
        "size": 4096,
        "r2_url": "https://packs.example.org/base-0000.lcas",
        "manifest_url": "https://packs.example.org/base-0000.ltoc",
        "manifest_size": 512,
        "outboard_url": "https://packs.example.org/base-0000.obao",
        "p2p_peers": [],
    });
    let ext_pack = serde_json::json!({
        "pack_id": "ext-bsd-0000",
        "bao_root": "b".repeat(64),
        "size": 8192,
        "r2_url": "https://packs.example.org/ext-bsd-0000.lcas",
        "manifest_url": "https://packs.example.org/ext-bsd-0000.ltoc",
        "manifest_size": 512,
        "outboard_url": "https://packs.example.org/ext-bsd-0000.obao",
        "p2p_peers": [],
    });
    std::fs::write(
        &envs_file,
        serde_json::json!({
            "env-v1": {
                "toolchain": "leanprover/lean4:v4.36.0",
                "base_packs": [base_pack],
                "extension_packs": [ext_pack],
            }
        })
        .to_string(),
    )
    .unwrap();

    let trust_file = dir.path().join("trust.json");
    let key_hex = hex::encode(
        ed25519_dalek::SigningKey::from_bytes(&[9; 32])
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

    let idx_dir = dir.path().join("indexes");
    std::fs::create_dir_all(&idx_dir).unwrap();
    let idx_file = idx_dir.join("ext-bsd-0000.index.json");
    let valid_doc = serde_json::json!({
        "schema": "pmev-module-index-v1",
        "environment_id": "env-v1",
        "pack_id": "ext-bsd-0000",
        "toolchain": "leanprover/lean4:v4.36.0",
        "epoch": 2,
        "bao_root_hash": "b".repeat(64),
        "lcas_len": 8192,
        "r2_object_url": "https://packs.example.org/ext-bsd-0000.lcas",
        "modules": [{
            "module_key": "c".repeat(64),
            "module_name": "Conjectures.Bsd.Demo",
            "layout": "plain",
            "packfile_offset": 0,
            "public_olean_bytes": 4096,
            "source_bytes": 42,
            "median_compile_ms": 0,
            "median_peak_rss_mb": 0,
            "expected_file_digests": { ".olean": "d".repeat(64) },
            "depends_on": ["Mathlib"],
        }],
    });
    std::fs::write(&idx_file, valid_doc.to_string()).unwrap();
    // Non-JSON files in directory are ignored.
    std::fs::write(idx_dir.join("README.txt"), "ignored").unwrap();

    let mut edge_vars = base(dir.path());
    edge_vars.insert("PM_VERIFY_HOST_URL".into(), "http://127.0.0.1:8787".into());
    edge_vars.insert("PM_VERIFY_HOST_CALLBACK_TOKEN".into(), OTHER.into());
    edge_vars.insert("PM_VERIFY_EDGE_BIND".into(), "127.0.0.1:8792".into());
    edge_vars.insert(
        "PM_VERIFY_EDGE_ENVIRONMENTS".into(),
        envs_file.to_str().unwrap().into(),
    );

    // Refused without PM_VERIFY_EDGE_PACK_TRUST_ROOT.
    let mut without_trust = edge_vars.clone();
    without_trust.insert(
        "PM_VERIFY_EDGE_MODULE_INDEXES".into(),
        idx_dir.to_str().unwrap().into(),
    );
    rejects(&without_trust, "PM_VERIFY_EDGE_PACK_TRUST_ROOT");

    edge_vars.insert(
        "PM_VERIFY_EDGE_PACK_TRUST_ROOT".into(),
        trust_file.to_str().unwrap().into(),
    );

    // Loads directory cleanly.
    let mut with_dir = edge_vars.clone();
    with_dir.insert(
        "PM_VERIFY_EDGE_MODULE_INDEXES".into(),
        idx_dir.to_str().unwrap().into(),
    );
    let loaded = load(&with_dir).unwrap();
    let edge = loaded.edge.unwrap();
    assert_eq!(edge.module_indexes.len(), 1);
    assert_eq!(edge.module_indexes[0].pack_id, "ext-bsd-0000");
    assert_eq!(
        edge.module_indexes[0].modules[0].depends_on,
        vec!["Mathlib"]
    );

    // Loads explicit file cleanly.
    let mut with_file = edge_vars.clone();
    with_file.insert(
        "PM_VERIFY_EDGE_MODULE_INDEXES".into(),
        idx_file.to_str().unwrap().into(),
    );
    assert_eq!(
        load(&with_file).unwrap().edge.unwrap().module_indexes.len(),
        1
    );

    // Duplicate pack index is refused.
    let mut duplicate = edge_vars.clone();
    duplicate.insert(
        "PM_VERIFY_EDGE_MODULE_INDEXES".into(),
        format!(
            "{},{}",
            idx_file.to_str().unwrap(),
            idx_file.to_str().unwrap()
        ),
    );
    rejects(&duplicate, "duplicate module index");

    // Mismatched bao_root_hash is refused.
    let bad_bao = dir.path().join("bad-bao.index.json");
    let mut tampered = valid_doc.clone();
    tampered["bao_root_hash"] = serde_json::json!("e".repeat(64));
    std::fs::write(&bad_bao, tampered.to_string()).unwrap();
    let mut with_bad = edge_vars.clone();
    with_bad.insert(
        "PM_VERIFY_EDGE_MODULE_INDEXES".into(),
        bad_bao.to_str().unwrap().into(),
    );
    rejects(&with_bad, "metadata does not match");

    // Unknown pack_id is refused.
    let unknown_pack = dir.path().join("unknown-pack.index.json");
    let mut unknown = valid_doc;
    unknown["pack_id"] = serde_json::json!("ext-missing-0000");
    std::fs::write(&unknown_pack, unknown.to_string()).unwrap();
    let mut with_unknown = edge_vars;
    with_unknown.insert(
        "PM_VERIFY_EDGE_MODULE_INDEXES".into(),
        unknown_pack.to_str().unwrap().into(),
    );
    rejects(&with_unknown, "not configured in environment");
}
