#[test]
fn missing_module_cycle_and_excessive_depth_fail_closed() {
    let dir = TempDir::new().unwrap();
    let store = Store::open(dir.path(), StoreOptions::default()).unwrap();

    let base_key = signing_key(1);
    let ext_key = signing_key(2);
    let blob_a = fake_olean(0, 64 * 1024, 3);
    let blob_b = fake_olean(128 * 1024, 64 * 1024, 4);
    let ext_built = build_pack(
        &PackSpec {
            pack_id: "comm-0001",
            toolchain: TOOLCHAIN,
            epoch: 1,
            zstd_level: 3,
        },
        &[
            ModuleInput {
                name: "Community.A",
                layout: ModuleLayout::Plain,
                files: vec![FileInput {
                    kind: FileKind::Olean,
                    data: &blob_a,
                }],
            },
            ModuleInput {
                name: "Community.B",
                layout: ModuleLayout::Plain,
                files: vec![FileInput {
                    kind: FileKind::Olean,
                    data: &blob_b,
                }],
            },
        ],
        None,
    )
    .unwrap();
    let ext_ltoc = sign_manifest(&ext_built.manifest, std::slice::from_ref(&ext_key)).unwrap();
    let ext_url = serve_bytes(ext_ltoc.clone());
    let ext_ref = pack_ref(&ext_built, ext_url, ext_ltoc.len() as u32);

    let pack_index = make_pack_index(trust_store(&base_key, &ext_key));
    let environment = EdgeEnvironment {
        toolchain: TOOLCHAIN.into(),
        base_packs: vec![ext_ref.clone()],
        extension_packs: Vec::new(),
    };
    assert_eq!(
        pack_index.refresh(&BTreeMap::from([(ENV_ID.to_owned(), environment.clone())])),
        0
    );
    let manifest = pack_index.manifest(&ext_ref.bao_root).unwrap();

    // Import Community.A and Community.B with a cycle A -> B -> A.
    let doc = make_index_doc(
        &ext_built,
        ENV_ID,
        &BTreeMap::from([("Community.A", (1_000, 512)), ("Community.B", (1_000, 512))]),
        &BTreeMap::from([
            ("Community.A", ("import Community.B\n", vec!["Community.B"])),
            ("Community.B", ("import Community.A\n", vec!["Community.A"])),
        ]),
    );
    import_index_into_store(&store, &doc, &manifest, None, true).unwrap();
    let mut catalog = ModuleIndexCatalog::new();
    catalog.register_doc(&doc).unwrap();

    // Use an environment whose base_packs does NOT carry Community.* so they are resolved as community modules.
    let empty_base_env = EdgeEnvironment {
        toolchain: TOOLCHAIN.into(),
        base_packs: Vec::new(),
        extension_packs: Vec::new(),
    };

    // 1. Missing module -> DependencyUnavailable.
    let missing_req = PlanRequest {
        store: &store,
        environment_id: ENV_ID,
        environment: &empty_base_env,
        extension_packs: std::slice::from_ref(&ext_ref),
        required_modules: &BTreeSet::from(["Community.DoesNotExist".to_owned()]),
        pack_index: Some(&pack_index),
        catalog: Some(&catalog),
        policy: ArtifactFetchPolicy::default(),
        allow_source_compile: true,
    };
    assert!(matches!(
        plan_dependencies(&missing_req, |_| false),
        Err(StrategyBError::DependencyUnavailable(_))
    ));

    // 2. Cycle A -> B -> A -> DependencyUnavailable.
    let cycle_req = PlanRequest {
        required_modules: &BTreeSet::from(["Community.A".to_owned()]),
        ..missing_req
    };
    let err = plan_dependencies(&cycle_req, |_| false).unwrap_err();
    assert!(
        err.to_string().contains("cycle"),
        "expected cycle error, got: {err}"
    );

    // 3. Depth > MAX_DEPENDENCY_DEPTH (1025-node chain) -> DependencyUnavailable.
    let mut deep_artifacts = BTreeMap::new();
    let mut deep_edges = BTreeMap::new();
    let count = MAX_DEPENDENCY_DEPTH + 1;
    for i in 0..count {
        let name = format!("Chain.M{i}");
        let deps = if i + 1 < count {
            vec![format!("Chain.M{}", i + 1)]
        } else {
            Vec::new()
        };
        deep_artifacts.insert(
            name.clone(),
            ModuleArtifact {
                module_key: format!("{i:064x}"),
                module_name: name.clone(),
                environment_id: ENV_ID.into(),
                source_zst_bytes: 100,
                public_olean_bytes: 1000,
                bao_root_hash: "a".repeat(64),
                packfile: Some(("comm-0001".into(), 0)),
                r2_object_url: "https://packs.example.org/comm-0001.lcas".into(),
                median_compile_ms: 100,
                median_peak_rss_mb: 128,
            },
        );
        deep_edges.insert(name, deps);
    }
    let err = topological_sort(&deep_artifacts, &deep_edges).unwrap_err();
    assert!(
        err.to_string().contains("depth"),
        "expected depth error, got: {err}"
    );

    // Exact boundary (MAX_DEPENDENCY_DEPTH nodes) succeeds and is strictly topological.
    deep_artifacts.remove(&format!("Chain.M{}", MAX_DEPENDENCY_DEPTH));
    deep_edges.insert(format!("Chain.M{}", MAX_DEPENDENCY_DEPTH - 1), Vec::new());
    deep_edges.remove(&format!("Chain.M{}", MAX_DEPENDENCY_DEPTH));
    let ok_order = topological_sort(&deep_artifacts, &deep_edges).unwrap();
    assert_eq!(ok_order.len(), MAX_DEPENDENCY_DEPTH);
    assert_eq!(
        ok_order.first().unwrap(),
        &format!("Chain.M{}", MAX_DEPENDENCY_DEPTH - 1)
    );
    assert_eq!(ok_order.last().unwrap(), "Chain.M0");
}

#[test]
fn missing_source_or_unloaded_manifest_safely_falls_back_to_precompiled() {
    let dir = TempDir::new().unwrap();
    let store = Store::open(dir.path(), StoreOptions::default()).unwrap();

    let base_key = signing_key(1);
    let ext_key = signing_key(2);
    let blob = fake_olean(0, 2 * 1024 * 1024, 9);
    let ext_built = build_pack(
        &PackSpec {
            pack_id: "comm-fallback",
            toolchain: TOOLCHAIN,
            epoch: 1,
            zstd_level: 3,
        },
        &[ModuleInput {
            name: "Community.NoSource",
            layout: ModuleLayout::Plain,
            files: vec![FileInput {
                kind: FileKind::Olean,
                data: &blob,
            }],
        }],
        None,
    )
    .unwrap();
    let ext_ltoc = sign_manifest(&ext_built.manifest, std::slice::from_ref(&ext_key)).unwrap();
    let ext_url = serve_bytes(ext_ltoc.clone());
    let ext_ref = pack_ref(&ext_built, ext_url, ext_ltoc.len() as u32);

    let pack_index = make_pack_index(trust_store(&base_key, &ext_key));
    let refresh_env = EdgeEnvironment {
        toolchain: TOOLCHAIN.into(),
        base_packs: vec![ext_ref.clone()],
        extension_packs: Vec::new(),
    };
    assert_eq!(
        pack_index.refresh(&BTreeMap::from([(ENV_ID.to_owned(), refresh_env)])),
        0
    );
    let manifest = pack_index.manifest(&ext_ref.bao_root).unwrap();

    // Cheap compile profile, but NO source_text supplied in catalog.
    let doc = make_index_doc(
        &ext_built,
        ENV_ID,
        &BTreeMap::from([("Community.NoSource", (1_000, 512))]),
        &BTreeMap::new(),
    );
    import_index_into_store(&store, &doc, &manifest, None, true).unwrap();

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
        required_modules: &BTreeSet::from(["Community.NoSource".to_owned()]),
        pack_index: Some(&pack_index),
        catalog: None,
        policy: ArtifactFetchPolicy::default(),
        allow_source_compile: true,
    };
    let resolved = plan_dependencies(&req, |_| false).unwrap();
    assert!(resolved.compile_from_source_modules.is_empty());
    assert_eq!(resolved.precompiled_modules.len(), 1);
    assert_eq!(resolved.precompiled_modules[0].module, "Community.NoSource");
    assert!(resolved.decisions[0].fell_back_to_precompiled);

    // Also with `pack_index: None` -> Unmeasured -> safely Precompiled.
    let req_no_index = PlanRequest {
        pack_index: None,
        ..req
    };
    let resolved_no_index = plan_dependencies(&req_no_index, |_| false).unwrap();
    assert!(resolved_no_index.compile_from_source_modules.is_empty());
    assert_eq!(resolved_no_index.precompiled_modules.len(), 1);
    assert_eq!(resolved_no_index.decisions[0].reason, Reason::Unmeasured);
}

#[test]
fn pack_not_in_allowed_environment_packs_is_rejected() {
    let dir = TempDir::new().unwrap();
    let store = Store::open(dir.path(), StoreOptions::default()).unwrap();
    let base_key = signing_key(1);
    let ext_key = signing_key(2);
    let blob = fake_olean(0, 64 * 1024, 5);
    let ext_built = build_pack(
        &PackSpec {
            pack_id: "unlisted-pack",
            toolchain: TOOLCHAIN,
            epoch: 1,
            zstd_level: 3,
        },
        &[ModuleInput {
            name: "Community.Secret",
            layout: ModuleLayout::Plain,
            files: vec![FileInput {
                kind: FileKind::Olean,
                data: &blob,
            }],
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
    let doc = make_index_doc(&ext_built, ENV_ID, &BTreeMap::new(), &BTreeMap::new());
    import_index_into_store(&store, &doc, &manifest, None, true).unwrap();

    let env = EdgeEnvironment {
        toolchain: TOOLCHAIN.into(),
        base_packs: Vec::new(),
        extension_packs: Vec::new(),
    };
    let req = PlanRequest {
        store: &store,
        environment_id: ENV_ID,
        environment: &env,
        extension_packs: &[], // NOT allowed!
        required_modules: &BTreeSet::from(["Community.Secret".to_owned()]),
        pack_index: Some(&pack_index),
        catalog: None,
        policy: ArtifactFetchPolicy::default(),
        allow_source_compile: true,
    };
    assert!(matches!(
        plan_dependencies(&req, |_| false),
        Err(StrategyBError::DependencyUnavailable(_))
    ));
}

#[test]
fn required_modules_all_in_base_packs_resolve_empty_and_encode_cleanly() {
    let dir = TempDir::new().unwrap();
    let store = Store::open(dir.path(), StoreOptions::default()).unwrap();
    let base_key = signing_key(1);
    let ext_key = signing_key(2);
    let base_olean = fake_olean(0, 64 * 1024, 2);
    let base_built = build_pack(
        &PackSpec {
            pack_id: "base-only-0000",
            toolchain: TOOLCHAIN,
            epoch: 1,
            zstd_level: 3,
        },
        &[ModuleInput {
            name: "Mathlib.OnlyBase",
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
    let environment = EdgeEnvironment {
        toolchain: TOOLCHAIN.into(),
        base_packs: vec![base_ref],
        extension_packs: Vec::new(),
    };
    let pack_index = make_pack_index(trust_store(&base_key, &ext_key));
    assert_eq!(
        pack_index.refresh(&BTreeMap::from([(ENV_ID.to_owned(), environment.clone())])),
        0
    );

    let required = BTreeSet::from(["Mathlib.OnlyBase".to_owned()]);
    let req = PlanRequest {
        store: &store,
        environment_id: ENV_ID,
        environment: &environment,
        extension_packs: &[],
        required_modules: &required,
        pack_index: Some(&pack_index),
        catalog: None,
        policy: ArtifactFetchPolicy::default(),
        allow_source_compile: true,
    };
    let resolved = plan_dependencies(&req, |_| false).unwrap();
    assert!(resolved.precompiled_modules.is_empty());
    assert!(resolved.compile_from_source_modules.is_empty());
    assert!(resolved.decisions.is_empty());

    let profile = worker_profile();
    store.register_worker(profile.clone(), 1_000).unwrap();
    let payload = sample_payload(required.clone(), required);
    store
        .enqueue(
            NewJob {
                lane_id: "lane-l1".into(),
                payload: payload.clone(),
                request_envelope: None,
                schedule: JobSchedule::default(),
            },
            1_000,
        )
        .unwrap();
    let claimed = store
        .claim(
            ClaimFilter {
                lane_id: "lane-l1".into(),
                worker_id: WORKER_ID.into(),
                capabilities: vec!["lean4:l1".into()],
                ip_prefix_16: "198.51".into(),
                environment_ids: vec![ENV_ID.into()],
                start_ttl_ms: 120_000,
                trusted: false,
                memory_cap_mb: 16_384,
                request_id: None,
            },
            1_000,
        )
        .unwrap()
        .unwrap();
    let wire = assemble_with_dependencies(
        &claimed,
        format!("job-{}", "b".repeat(48)),
        &payload,
        &environment,
        &profile,
        16_384,
        Some(resolved),
    )
    .unwrap();
    let decoded = ClaimAssignment::decode(&wire).unwrap();
    assert_eq!(decoded.dependency_plan.base_packs.len(), 1);
    assert!(decoded.dependency_plan.precompiled_modules.is_empty());
    assert!(decoded
        .dependency_plan
        .compile_from_source_modules
        .is_empty());
}
