#[test]
fn import_rejects_tampered_file_digests_and_mismatched_source_sha256() {
    let dir = TempDir::new().unwrap();
    let store = Store::open(dir.path(), StoreOptions::default()).unwrap();
    let base_key = signing_key(1);
    let ext_key = signing_key(2);
    let olean = fake_olean(0, 64 * 1024, 7);
    let server = fake_olean(128 * 1024, 64 * 1024, 8);
    let private = fake_olean(256 * 1024, 64 * 1024, 9);
    let ext_built = build_pack(
        &PackSpec {
            pack_id: "comm-d7",
            toolchain: TOOLCHAIN,
            epoch: 1,
            zstd_level: 3,
        },
        &[ModuleInput {
            name: "Community.SidecarMod",
            layout: ModuleLayout::WithSidecars,
            files: vec![
                FileInput {
                    kind: FileKind::Olean,
                    data: &olean,
                },
                FileInput {
                    kind: FileKind::OleanServer,
                    data: &server,
                },
                FileInput {
                    kind: FileKind::OleanPrivate,
                    data: &private,
                },
            ],
        }],
        None,
    )
    .unwrap();
    let ext_ltoc = sign_manifest(&ext_built.manifest, std::slice::from_ref(&ext_key)).unwrap();
    let ext_url = serve_bytes(ext_ltoc.clone());
    let ext_ref = pack_ref(&ext_built, ext_url, ext_ltoc.len() as u32);
    let pack_index = make_pack_index(trust_store(&base_key, &ext_key));
    assert_eq!(
        pack_index.refresh(&BTreeMap::from([(
            ENV_ID.to_owned(),
            EdgeEnvironment {
                toolchain: TOOLCHAIN.into(),
                base_packs: vec![ext_ref.clone()],
                extension_packs: Vec::new(),
            },
        )])),
        0
    );
    let manifest = pack_index.manifest(&ext_ref.bao_root).unwrap();

    // 1. Tampered `.olean.private` hash rejected by D38 store check.
    let mut bad_private = make_index_doc(&ext_built, ENV_ID, &BTreeMap::new(), &BTreeMap::new());
    bad_private.modules[0]
        .expected_file_digests
        .insert(".olean.private".into(), "0".repeat(64));
    assert!(import_index_into_store(&store, &bad_private, &manifest, None, true).is_err());

    // 2. Omitting `.olean.private` on a `WithSidecars` module rejected by D7 check.
    let mut missing_private =
        make_index_doc(&ext_built, ENV_ID, &BTreeMap::new(), &BTreeMap::new());
    missing_private.modules[0]
        .expected_file_digests
        .remove(".olean.private");
    assert!(import_index_into_store(&store, &missing_private, &manifest, None, true).is_err());

    // 3. Mismatched `source_sha256` rejected during JSON parse.
    let mut bad_sha = make_index_doc(
        &ext_built,
        ENV_ID,
        &BTreeMap::new(),
        &BTreeMap::from([(
            "Community.SidecarMod",
            ("theorem x : True := trivial\n", vec![]),
        )]),
    );
    bad_sha.modules[0].source_sha256 = Some("f".repeat(64));
    let bad_json = serde_json::to_vec(&bad_sha).unwrap();
    assert!(ModuleIndexCatalog::parse_index_json(&bad_json).is_err());
}

#[test]
fn grouped_d7_keeps_private_sidecar_and_bills_a_missing_follower_once() {
    use pmev_cas::packfile::{Codec, FileEntry, BASE_ALIGN};
    let mut entry = ModuleEntry {
        name: "Community.Group".into(),
        layout: ModuleLayout::WithSidecars,
        files: FileKind::ALL[..3]
            .iter()
            .enumerate()
            .map(|(i, &kind)| FileEntry {
                kind,
                codec: if i == 0 {
                    Codec::OleanzS11
                } else {
                    Codec::OleanzGroupMember
                },
                offset: 0,
                stored_len: if i == 0 { 2048 } else { 0 },
                raw_len: 4096,
                hash: pmev_cas::Hash::from_bytes([i as u8; 32]),
                target_base_addr: BASE_WINDOW.start + i as u64 * BASE_ALIGN,
            })
            .collect(),
    };
    assert_eq!(
        verify_d7_manifest_entry(&entry).unwrap(),
        entry.files[0].hash.to_hex().to_string()
    );
    let missing = digest_key(entry.files[2].hash.as_bytes());
    let costs = file_costs(&entry, |key| key != missing);
    let decision = ArtifactFetchPolicy::default().decide(
        &CompileProfile {
            compile_ms: 1_000,
            peak_rss_mb: 512,
        },
        &costs,
    );
    assert_eq!(decision.missing_zst_bytes, 2048);
    assert_eq!(decision.missing_raw_bytes, 4096);
    assert_eq!(decision.decode_raw_bytes, 3 * 4096);
    entry.files.pop();
    assert!(verify_d7_manifest_entry(&entry).is_err());
}

#[test]
fn whole_pack_bao_root_key_marks_all_module_files_already_cached() {
    let dir = TempDir::new().unwrap();
    let store = Store::open(dir.path(), StoreOptions::default()).unwrap();
    let base_key = signing_key(1);
    let ext_key = signing_key(2);
    let olean = fake_olean(0, 2 * 1024 * 1024, 15);
    let server = fake_olean(2 * 1024 * 1024 + 64 * 1024, 128 * 1024, 16);
    let private = fake_olean(3 * 1024 * 1024, 256 * 1024, 17);
    let ext_built = build_pack(
        &PackSpec {
            pack_id: "comm-whole-pack",
            toolchain: TOOLCHAIN,
            epoch: 1,
            zstd_level: 3,
        },
        &[ModuleInput {
            name: "Community.InWholePack",
            layout: ModuleLayout::WithSidecars,
            files: vec![
                FileInput {
                    kind: FileKind::Olean,
                    data: &olean,
                },
                FileInput {
                    kind: FileKind::OleanServer,
                    data: &server,
                },
                FileInput {
                    kind: FileKind::OleanPrivate,
                    data: &private,
                },
            ],
        }],
        None,
    )
    .unwrap();
    let ext_ltoc = sign_manifest(&ext_built.manifest, std::slice::from_ref(&ext_key)).unwrap();
    let ext_url = serve_bytes(ext_ltoc.clone());
    let ext_ref = pack_ref(&ext_built, ext_url, ext_ltoc.len() as u32);

    let pack_index = make_pack_index(trust_store(&base_key, &ext_key));
    assert_eq!(
        pack_index.refresh(&BTreeMap::from([(
            ENV_ID.to_owned(),
            EdgeEnvironment {
                toolchain: TOOLCHAIN.into(),
                base_packs: vec![ext_ref.clone()],
                extension_packs: Vec::new(),
            },
        )])),
        0
    );
    let manifest = pack_index.manifest(&ext_ref.bao_root).unwrap();
    let doc = make_index_doc(
        &ext_built,
        ENV_ID,
        &BTreeMap::from([("Community.InWholePack", (1_000, 512))]),
        &BTreeMap::from([(
            "Community.InWholePack",
            ("theorem wp : True := trivial\n", vec![]),
        )]),
    );
    let index_path = dir.path().join("index.json");
    std::fs::write(&index_path, serde_json::to_vec_pretty(&doc).unwrap()).unwrap();
    let loaded = ModuleIndexCatalog::load_index_file(&index_path).unwrap();
    import_index_into_store(&store, &loaded, &manifest, None, true).unwrap();
    let mut catalog = ModuleIndexCatalog::new();
    catalog.register_doc(&loaded).unwrap();

    let pack_key = module_key64(&ext_ref.bao_root).unwrap();
    let env = EdgeEnvironment {
        toolchain: TOOLCHAIN.into(),
        base_packs: Vec::new(),
        extension_packs: Vec::new(),
    };
    let req = PlanRequest {
        store: &store,
        environment_id: ENV_ID,
        environment: &env,
        extension_packs: std::slice::from_ref(&ext_ref),
        required_modules: &BTreeSet::from(["Community.InWholePack".to_owned()]),
        pack_index: Some(&pack_index),
        catalog: Some(&catalog),
        policy: ArtifactFetchPolicy::default(),
        allow_source_compile: true,
    };
    // Worker only reported the whole pack's bao_root key (not individual file keys).
    let resolved = plan_dependencies(&req, |k| k == pack_key).unwrap();
    assert!(resolved.compile_from_source_modules.is_empty());
    assert_eq!(resolved.precompiled_modules.len(), 1);
    assert_eq!(resolved.decisions[0].delivery, Delivery::AlreadyCached);
    assert_eq!(resolved.decisions[0].reason, Reason::Complete);
    assert_eq!(resolved.decisions[0].missing_zst_bytes, 0);
}

#[test]
fn pending_catalog_module_returns_manifests_pending_until_synced_across_multipack() {
    let dir = TempDir::new().unwrap();
    let store = Store::open(&dir.path().join("store"), StoreOptions::default()).unwrap();
    let base_key = signing_key(41);
    let ext_key = signing_key(42);

    let base_olean = fake_olean(0, 64 * 1024, 10);
    let base_built = build_pack(
        &PackSpec {
            pack_id: "base-0000",
            toolchain: TOOLCHAIN,
            epoch: 1,
            zstd_level: 3,
        },
        &[ModuleInput {
            name: "Mathlib.Base",
            layout: ModuleLayout::Plain,
            files: vec![FileInput {
                kind: FileKind::Olean,
                data: &base_olean,
            }],
        }],
        None,
    )
    .unwrap();
    let base_ltoc = sign_manifest(&base_built.manifest, std::slice::from_ref(&base_key)).unwrap();
    let base_url = serve_bytes(base_ltoc.clone());
    let base_ref = pack_ref(&base_built, base_url, base_ltoc.len() as u32);

    let dep_olean = fake_olean(64 * 1024, 64 * 1024, 20);
    let ext0_built = build_pack(
        &PackSpec {
            pack_id: "ext-0000",
            toolchain: TOOLCHAIN,
            epoch: 2,
            zstd_level: 3,
        },
        &[ModuleInput {
            name: "Conjectures.Bsd.Dep",
            layout: ModuleLayout::Plain,
            files: vec![FileInput {
                kind: FileKind::Olean,
                data: &dep_olean,
            }],
        }],
        None,
    )
    .unwrap();
    let ext0_ltoc = sign_manifest(&ext0_built.manifest, std::slice::from_ref(&ext_key)).unwrap();
    let ext0_url = serve_bytes(ext0_ltoc.clone());
    let ext0_ref = pack_ref(&ext0_built, ext0_url, ext0_ltoc.len() as u32);

    let top_olean = fake_olean(128 * 1024, 64 * 1024, 30);
    let ext1_built = build_pack(
        &PackSpec {
            pack_id: "ext-0001",
            toolchain: TOOLCHAIN,
            epoch: 2,
            zstd_level: 3,
        },
        &[ModuleInput {
            name: "Conjectures.Bsd.Top",
            layout: ModuleLayout::Plain,
            files: vec![FileInput {
                kind: FileKind::Olean,
                data: &top_olean,
            }],
        }],
        None,
    )
    .unwrap();
    let ext1_ltoc = sign_manifest(&ext1_built.manifest, std::slice::from_ref(&ext_key)).unwrap();
    let ext1_url = serve_bytes(ext1_ltoc.clone());
    let ext1_ref = pack_ref(&ext1_built, ext1_url, ext1_ltoc.len() as u32);

    let environment = EdgeEnvironment {
        toolchain: TOOLCHAIN.into(),
        base_packs: vec![base_ref],
        extension_packs: vec![ext0_ref.clone(), ext1_ref.clone()],
    };
    let envs = BTreeMap::from([(ENV_ID.to_owned(), environment.clone())]);

    let doc0 = make_index_doc(&ext0_built, ENV_ID, &BTreeMap::new(), &BTreeMap::new());
    let doc1 = make_index_doc(
        &ext1_built,
        ENV_ID,
        &BTreeMap::new(),
        &BTreeMap::from([(
            "Conjectures.Bsd.Top",
            (
                "import Conjectures.Bsd.Dep\nimport Mathlib.Base\n",
                vec!["Conjectures.Bsd.Dep", "Mathlib.Base"],
            ),
        )]),
    );
    let mut catalog = ModuleIndexCatalog::new();
    catalog.register_doc(&doc0).unwrap();
    catalog.register_doc(&doc1).unwrap();

    let pack_index = make_pack_index(trust_store(&base_key, &ext_key));
    assert_eq!(pack_index.refresh(&envs), 0);

    // Before `sync_module_indexes` imports into store, a known catalog module returns
    // `ManifestsPending` instead of permanently failing with `DependencyUnavailable`.
    let req = PlanRequest {
        store: &store,
        environment_id: ENV_ID,
        environment: &environment,
        extension_packs: &environment.extension_packs,
        required_modules: &BTreeSet::from(["Conjectures.Bsd.Top".to_owned()]),
        pack_index: Some(&pack_index),
        catalog: Some(&catalog),
        policy: ArtifactFetchPolicy::default(),
        allow_source_compile: false,
    };
    assert!(matches!(
        plan_dependencies(&req, |_| false),
        Err(StrategyBError::ManifestsPending(_))
    ));

    // After `sync_module_indexes` reconciles both packs, transitive closure resolves
    // across both extension packs in topological order (`Dep` then `Top`).
    let mut synced = std::collections::HashSet::new();
    let mut reconciled = std::collections::HashSet::new();
    let (imported, pending) = crate::edge_api::sync_module_indexes(
        &pack_index,
        &store,
        &envs,
        &[doc0, doc1],
        &mut synced,
        &mut reconciled,
    );
    assert_eq!(imported, 2);
    assert_eq!(pending, 0);
    assert!(reconciled.contains(ENV_ID));

    let resolved = plan_dependencies(&req, |_| false).unwrap();
    let mods: Vec<(&str, &str)> = resolved
        .precompiled_modules
        .iter()
        .map(|m| (m.module.as_str(), m.pack.pack_id.as_str()))
        .collect();
    assert_eq!(
        mods,
        vec![
            ("Conjectures.Bsd.Dep", "ext-0000"),
            ("Conjectures.Bsd.Top", "ext-0001"),
        ]
    );
}

#[cfg(unix)]
#[test]
fn load_index_file_refuses_symlinks() {
    let dir = TempDir::new().unwrap();
    let real = dir.path().join("real.json");
    let link = dir.path().join("link.json");
    std::fs::write(&real, b"{}").unwrap();
    std::os::unix::fs::symlink(&real, &link).unwrap();
    assert!(matches!(
        ModuleIndexCatalog::load_index_file(&link),
        Err(StrategyBError::DependencyUnavailable(_))
    ));
}
