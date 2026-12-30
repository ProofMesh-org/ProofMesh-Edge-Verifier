// Keep the test in strategy_b::tests for exact test filters.
include!("packs.rs");
include!("catalog.rs");

/// End-to-end integration test covering:
/// - Real signed base & extension `.ltoc` packs (`pmev-cas::packfile::build_pack` + `sign_manifest`)
/// - `StrategyBIndexDoc` JSON round-trip + `import_index_into_store` (`Store::import_verified_modules`)
/// - `PackIndex::refresh` loading real signed manifests over loopback HTTP
/// - `Scheduler::heartbeat` + `Scheduler::worker_has_key` reporting cached community files
/// - `plan_dependencies` deciding:
///   - Base pack module (`Mathlib.Base`) skipped (satisfied by `base_packs`)
///   - Cheap-to-compile chain (`Community.LeafA` -> `Community.MidB`) emitted in topological order
///     in `compile_from_source_modules` with verified `.olean` BLAKE3 from `.ltoc`
///   - Slow (`Community.Slow`), heavy-RAM (`Community.Heavy`), and unmeasured (`Community.Unmeasured`)
///     emitted in `precompiled_modules`
///   - Already-cached (`Community.Cached`) STILL emitted in `precompiled_modules` with `Delivery::AlreadyCached`
///     so `LeanEngine::fetch` resolves it from local CAS without downloading
/// - `assemble_with_dependencies` producing a wire JSON accepted by `ClaimAssignment::decode`!
#[test]
fn end_to_end_signed_ltoc_store_pack_index_scheduler_and_claim_assignment() {
    let dir = TempDir::new().unwrap();
    let store = Store::open(dir.path(), StoreOptions::default()).unwrap();

    let base_key = signing_key(1);
    let ext_key = signing_key(2);

    // 1. Build a signed base pack (`Mathlib.Base`).
    let base_ref = signed_base_pack(&base_key);

    // 2. Build a signed extension pack containing 6 community modules (D7 sidecars included!).
    let (ext_built, ext_ref) = signed_community_pack(&ext_key);

    // 3. Load both manifests into PackIndex.
    let trust = trust_store(&base_key, &ext_key);
    let pack_index = make_pack_index(trust);
    let refresh_envs = BTreeMap::from([(
        ENV_ID.to_owned(),
        EdgeEnvironment {
            toolchain: TOOLCHAIN.into(),
            base_packs: vec![base_ref.clone(), ext_ref.clone()],
            extension_packs: Vec::new(),
        },
    )]);
    assert_eq!(pack_index.refresh(&refresh_envs), 0);
    let verified_ext_manifest = pack_index.manifest(&ext_ref.bao_root).unwrap();

    // 4. Build offline Strategy-B index JSON, parse via ModuleIndexCatalog, and import into Store.
    let catalog = import_assignment_catalog(&store, &ext_built, &verified_ext_manifest);

    // 5. Register worker in Store + Scheduler and report `Community.Cached`'s 3 D7 file keys via heartbeat.
    let environment = EdgeEnvironment {
        toolchain: TOOLCHAIN.into(),
        base_packs: vec![base_ref.clone()],
        extension_packs: Vec::new(),
    };
    let scheduler = Scheduler::new(
        store.clone(),
        &BTreeMap::from([(ENV_ID.to_owned(), environment.clone())]),
        Arc::new(|| 1_000),
        Arc::new(|buf| {
            buf.fill(7);
            true
        }),
    );
    let profile = worker_profile();
    store.register_worker(profile.clone(), 1_000).unwrap();

    let cached_entry = verified_ext_manifest.module("Community.Cached").unwrap();
    let cached_keys: Vec<u64> = cached_entry
        .files
        .iter()
        .map(|f| digest_key(f.hash.as_bytes()))
        .collect();
    assert_eq!(cached_keys.len(), 3);

    let baseline_filter = BaselineFilter::build(&cached_keys).unwrap();
    let hb = HeartbeatRequest {
        protocol_version: EDGE_PROTOCOL_VERSION,
        worker_id: WORKER_ID.into(),
        free_ram_mb: 24_000,
        sandbox_slots_free: 4,
        p2p: P2pStatus {
            iroh_node_id: None,
            listen_port: None,
            nat_type: NatType::Cone,
            uplink_kbps: 30_000,
            upload_limit_kbps: 0,
        },
        cache: CacheReport {
            incarnation: 1,
            delta_seq: 0,
            delta_added: Vec::new(),
            delta_evicted: Vec::new(),
            baseline: Some(BaselineDigest {
                generation: 1,
                covers_seq: 0,
                filter_b64: STANDARD.encode(baseline_filter.encode()),
            }),
        },
        profile: Some(NodeProfile {
            display_name: Some("home-node".into()),
            client_version: "0.1.0".into(),
            memory_tier: MemoryTier::T2_32G,
            total_ram_mb: 32_768,
            sandbox_cap_ram_mb: 16_384,
            zram_cap_mb: 8_192,
            cpu_logical_cores: 8,
            isp_region_tag: "CN-East".into(),
        }),
        custody_response: None,
        trust_root_version: Some(1),
    };
    scheduler.heartbeat(false, &hb).unwrap();
    for &k in &cached_keys {
        assert!(scheduler.worker_has_key(WORKER_ID, k));
    }

    // 6. Plan dependencies for a job requiring MidB (which pulls LeafA + Mathlib.Base),
    //    Slow, Heavy, Unmeasured, Cached, and Mathlib.Base directly.
    let required: BTreeSet<String> = [
        "Mathlib.Base",
        "Community.MidB",
        "Community.Slow",
        "Community.Heavy",
        "Community.Unmeasured",
        "Community.Cached",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    let req = PlanRequest {
        store: &store,
        environment_id: ENV_ID,
        environment: &environment,
        extension_packs: std::slice::from_ref(&ext_ref),
        required_modules: &required,
        pack_index: Some(&pack_index),
        catalog: Some(&catalog),
        policy: ArtifactFetchPolicy::default(),
        allow_source_compile: true,
    };
    let resolved = plan_dependencies(&req, |key| scheduler.worker_has_key(WORKER_ID, key)).unwrap();

    // Check `compile_from_source_modules` topological order: LeafA MUST come before MidB!
    let source_names: Vec<&str> = resolved
        .compile_from_source_modules
        .iter()
        .map(|m| m.module.as_str())
        .collect();
    assert_eq!(source_names, vec!["Community.LeafA", "Community.MidB"]);
    // Verify expected_public_olean_blake3 matches signed `.ltoc` exactly.
    let leaf_expected = verified_ext_manifest
        .module("Community.LeafA")
        .unwrap()
        .files
        .iter()
        .find(|f| f.kind == FileKind::Olean)
        .unwrap()
        .hash
        .to_hex()
        .to_string();
    assert_eq!(
        resolved.compile_from_source_modules[0].expected_public_olean_blake3,
        leaf_expected
    );

    // Check `precompiled_modules` contains Slow, Heavy, Unmeasured, AND Cached (NOT Mathlib.Base!).
    let precompiled_names: BTreeSet<&str> = resolved
        .precompiled_modules
        .iter()
        .map(|m| m.module.as_str())
        .collect();
    assert_eq!(
        precompiled_names,
        BTreeSet::from([
            "Community.Slow",
            "Community.Heavy",
            "Community.Unmeasured",
            "Community.Cached",
        ])
    );

    // Check exact `ArtifactFetchPolicy` reasons recorded.
    let by_mod: BTreeMap<&str, &ModuleDecisionRecord> = resolved
        .decisions
        .iter()
        .map(|d| (d.module.as_str(), d))
        .collect();
    assert_eq!(
        by_mod["Community.LeafA"].delivery,
        Delivery::CompileFromSource
    );
    assert_eq!(
        by_mod["Community.MidB"].delivery,
        Delivery::CompileFromSource
    );
    assert_eq!(by_mod["Community.Slow"].reason, Reason::CompileTooSlow);
    assert_eq!(by_mod["Community.Heavy"].reason, Reason::TooMuchMemory);
    assert_eq!(by_mod["Community.Unmeasured"].reason, Reason::Unmeasured);
    assert_eq!(by_mod["Community.Cached"].delivery, Delivery::AlreadyCached);
    assert_eq!(by_mod["Community.Cached"].reason, Reason::Complete);
    assert_eq!(by_mod["Community.Cached"].missing_zst_bytes, 0);

    // 7. Enqueue + claim a real job and verify `assemble_with_dependencies` produces
    //    a valid `ClaimAssignment` accepted by `ClaimAssignment::decode`!
    let allowed_imports = required.clone();
    let payload = sample_payload(required, allowed_imports);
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
        .expect("job should be claimed");

    let handle = format!("job-{}", "a".repeat(48));
    // Without a resolved plan, non-empty required_modules is still refused!
    assert_eq!(
        assemble_with_dependencies(
            &claimed,
            handle.clone(),
            &payload,
            &environment,
            &profile,
            16_384,
            None,
        ),
        Err(Refusal::Fault("dependency_unavailable".into()))
    );

    // With the Strategy-B plan, `ClaimAssignment::decode` succeeds and preserves order!
    let wire = assemble_with_dependencies(
        &claimed,
        handle,
        &payload,
        &environment,
        &profile,
        16_384,
        Some(resolved),
    )
    .unwrap();
    let decoded = ClaimAssignment::decode(&wire).unwrap();
    assert_eq!(decoded.dependency_plan.base_packs.len(), 1);
    assert_eq!(decoded.dependency_plan.precompiled_modules.len(), 4);
    assert_eq!(decoded.dependency_plan.compile_from_source_modules.len(), 2);
    assert_eq!(
        decoded.dependency_plan.compile_from_source_modules[0].module,
        "Community.LeafA"
    );
    assert_eq!(
        decoded.dependency_plan.compile_from_source_modules[1].module,
        "Community.MidB"
    );
}
