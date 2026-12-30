#[test]
fn peers_capped_at_four_and_rotated_fairly() {
    let dir = P2pDirectory::new();
    let pack_root = hex64(0x55);
    let pack_key = module_key64(&pack_root).unwrap();
    for n in 1..=10u8 {
        dir.record_heartbeat(
            &worker_id(u32::from(n)),
            ip(&format!("93.184.216.{n}")),
            &seeder_status(n, 41200 + u16::from(n), 8_000),
            &[pack_key],
            1_000,
        );
    }
    dir.record_heartbeat(
        &worker_id(99),
        ip("1.1.1.1"),
        &download_only_status(99),
        &[],
        1_000,
    );

    // Repeated calls within the same time bucket return the exact same 4 peers
    // (anti-scraping), while distinct requesters cover the full seeder pool.
    let first = dir.peers_for_pack(&worker_id(99), &pack_root, 1_000, |_, _| false);
    assert_eq!(first.len(), MAX_PEERS_PER_PACK);
    let second = dir.peers_for_pack(&worker_id(99), &pack_root, 1_000, |_, _| false);
    assert_eq!(first, second);

    let mut seen = HashSet::new();
    for req_id in 100..130u32 {
        dir.record_heartbeat(
            &worker_id(req_id),
            ip("1.1.1.1"),
            &download_only_status(req_id as u8),
            &[],
            1_000,
        );
        let peers = dir.peers_for_pack(&worker_id(req_id), &pack_root, 1_000, |_, _| false);
        assert_eq!(peers.len(), MAX_PEERS_PER_PACK);
        for peer in peers {
            assert!(peer.validate().is_ok());
            seen.insert(peer.node_id);
        }
    }
    assert_eq!(seen.len(), 10);
}

#[test]
fn excludes_self_duplicate_node_ids_and_non_holders() {
    let dir = P2pDirectory::new();
    let pack_a = hex64(0x61);
    let pack_b = hex64(0x62);
    let key_a = module_key64(&pack_a).unwrap();
    let key_b = module_key64(&pack_b).unwrap();

    // Worker 1 holds pack A via heartbeat keys; worker 2 holds pack B via external predicate.
    dir.record_heartbeat(
        &worker_id(1),
        ip("93.184.216.1"),
        &seeder_status(1, 41234, 8_000),
        &[key_a],
        1_000,
    );
    dir.record_heartbeat(
        &worker_id(2),
        ip("2606:4700:4700::1111"),
        &seeder_status_v6(2, 41235, 8_000),
        &[],
        1_000,
    );
    // Worker 3 duplicates worker 1's node_id; must not cause duplicate node_id in output.
    dir.record_heartbeat(
        &worker_id(3),
        ip("93.184.216.3"),
        &seeder_status(1, 41236, 8_000),
        &[key_a],
        1_000,
    );

    // Worker 1 asking for pack A excludes itself AND worker 3 (same node_id).
    let for_1 = dir.peers_for_pack(&worker_id(1), &pack_a, 1_000, |_, _| false);
    assert!(for_1.is_empty());

    // Worker 2 asking for pack A gets exactly 1 peer for node_id(1) (deduplicated).
    let for_2 = dir.peers_for_pack(&worker_id(2), &pack_a, 1_000, |_, _| false);
    assert_eq!(for_2.len(), 1);
    assert_eq!(for_2[0].node_id, hex64(1));

    // Worker 1 asking for pack B uses external `has_pack` predicate and gets IPv6 peer 2.
    let w2 = worker_id(2);
    let for_1_b =
        dir.peers_for_pack(&worker_id(1), &pack_b, 1_000, |w, k| w == w2 && k == key_b);
    assert_eq!(for_1_b.len(), 1);
    assert_eq!(for_1_b[0].node_id, hex64(2));
    assert_eq!(for_1_b[0].addrs, vec!["[2606:4700:4700::1111]:41235"]);
    assert!(for_1_b[0].validate().is_ok());

    // `record_pack_holder` also advertises pack B without needing `has_pack`.
    dir.record_pack_holder(&worker_id(2), key_b);
    let for_1_b2 = dir.peers_for_pack(&worker_id(1), &pack_b, 1_000, |_, _| false);
    assert_eq!(for_1_b2.len(), 1);

    // Audit MEDIUM #8: mismatched NAT IP family or Symmetric NAT is never advertised as seeder.
    let mut sym = seeder_status(4, 41237, 8_000);
    sym.nat_type = NatType::Symmetric;
    dir.record_heartbeat(&worker_id(4), ip("93.184.216.4"), &sym, &[key_b], 1_000);
    // PublicV4 over IPv6 and PublicV6 over IPv4 are also rejected as seeders.
    dir.record_heartbeat(
        &worker_id(5),
        ip("2606:4700:4700::2222"),
        &seeder_status(5, 41238, 8_000),
        &[key_b],
        1_000,
    );
    dir.record_heartbeat(
        &worker_id(6),
        ip("93.184.216.6"),
        &seeder_status_v6(6, 41239, 8_000),
        &[key_b],
        1_000,
    );
    let for_1_b3 = dir.peers_for_pack(&worker_id(1), &pack_b, 1_000, |_, _| false);
    assert_eq!(for_1_b3.len(), 1);
    assert_eq!(for_1_b3[0].node_id, hex64(2));
}

#[test]
fn opt_out_and_staleness_immediately_remove_peers() {
    let dir = P2pDirectory::with_stale_ttl_ms(90_000);
    let pack_root = hex64(0x77);
    let pack_key = module_key64(&pack_root).unwrap();

    dir.record_heartbeat(
        &worker_id(1),
        ip("93.184.216.1"),
        &seeder_status(1, 41234, 8_000),
        &[pack_key],
        10_000,
    );
    dir.record_heartbeat(
        &worker_id(2),
        ip("93.184.216.2"),
        &seeder_status(2, 41235, 8_000),
        &[pack_key],
        10_000,
    );
    dir.record_heartbeat(
        &worker_id(3),
        ip("1.1.1.1"),
        &download_only_status(3),
        &[],
        10_000,
    );

    // Fresh at boundary (10_000 + 90_000 = 100_000).
    assert_eq!(
        dir.peers_for_pack(&worker_id(3), &pack_root, 100_000, |_, _| false)
            .len(),
        2
    );

    // Worker 1 opts out -> immediately removed.
    dir.record_heartbeat(
        &worker_id(1),
        ip("93.184.216.1"),
        &disabled_status(),
        &[],
        50_000,
    );
    assert!(!dir.is_opted_in(&worker_id(1), 50_000));
    let peers = dir.peers_for_pack(&worker_id(3), &pack_root, 50_000, |_, _| false);
    assert_eq!(peers.len(), 1);
    assert_eq!(peers[0].node_id, hex64(2));

    // Refresh requester 3 at 105_000; worker 2 (last seen 10_000) is now stale (> 90_000ms).
    dir.record_heartbeat(
        &worker_id(3),
        ip("1.1.1.1"),
        &download_only_status(3),
        &[],
        105_000,
    );
    assert!(dir
        .peers_for_pack(&worker_id(3), &pack_root, 105_000, |_, _| false)
        .is_empty());
    assert_eq!(dir.evict_stale(105_000), 1);
    assert_eq!(dir.active_peer_counts(105_000), (1, 0));

    // Stale requester also receives empty list even if a fresh seeder exists.
    dir.record_heartbeat(
        &worker_id(4),
        ip("93.184.216.4"),
        &seeder_status(4, 41236, 8_000),
        &[pack_key],
        250_000,
    );
    assert!(!dir.is_opted_in(&worker_id(3), 250_000));
    assert!(dir
        .peers_for_pack(&worker_id(3), &pack_root, 250_000, |_, _| false)
        .is_empty());
}

#[test]
fn enrich_dependency_plan_populates_base_and_precompiled_packs() {
    let dir = P2pDirectory::new().allow_loopback();
    let base_pack = sample_pack(0x81);
    let mod_pack = sample_pack(0x82);
    let base_key = module_key64(&base_pack.bao_root).unwrap();
    let mod_key = module_key64(&mod_pack.bao_root).unwrap();

    dir.record_heartbeat(
        &worker_id(1),
        ip("127.0.0.1"),
        &seeder_status(1, 41234, 8_000),
        &[base_key, mod_key],
        1_000,
    );
    dir.record_heartbeat(
        &worker_id(2),
        ip("127.0.0.1"),
        &download_only_status(2),
        &[],
        1_000,
    );

    let mut plan = DependencyPlan {
        base_packs: vec![base_pack],
        precompiled_modules: vec![
            PrecompiledModule {
                module: "Proj.A".into(),
                pack: mod_pack.clone(),
            },
            PrecompiledModule {
                module: "Proj.B".into(),
                pack: mod_pack,
            },
        ],
        compile_from_source_modules: Vec::new(),
    };

    dir.enrich_dependency_plan(&worker_id(2), &mut plan, 1_000, |_, _| false);
    assert_eq!(plan.base_packs[0].p2p_peers.len(), 1);
    assert_eq!(plan.precompiled_modules[0].pack.p2p_peers.len(), 1);
    assert_eq!(plan.precompiled_modules[1].pack.p2p_peers.len(), 1);
    assert_eq!(
        plan.precompiled_modules[0].pack.p2p_peers,
        plan.precompiled_modules[1].pack.p2p_peers
    );

    // A signed sidecar in an older deployment configuration is private
    // even if the requester and a seeder have opted in.
    let mut private = plan.clone();
    private.base_packs[0]
        .manifest_url
        .push_str("?X-Amz-Signature=fixture");
    for module in &mut private.precompiled_modules {
        module.pack.dictionary_url =
            Some("https://pack.example/dict?x-amz-signature=fixture".into());
    }
    dir.enrich_packs(&worker_id(2), &mut private.base_packs, 1_000, |_, _| true);
    assert!(private.base_packs[0].p2p_peers.is_empty());
    dir.enrich_dependency_plan(&worker_id(2), &mut private, 1_000, |_, _| true);
    assert!(private.base_packs[0].p2p_peers.is_empty());
    assert!(private
        .precompiled_modules
        .iter()
        .all(|module| module.pack.p2p_peers.is_empty()));

    // Non-opted-in requester clears everything.
    dir.enrich_dependency_plan(&worker_id(99), &mut plan, 1_000, |_, _| true);
    assert!(plan.base_packs[0].p2p_peers.is_empty());
    assert!(plan.precompiled_modules[0].pack.p2p_peers.is_empty());
    assert!(plan.precompiled_modules[1].pack.p2p_peers.is_empty());
}
