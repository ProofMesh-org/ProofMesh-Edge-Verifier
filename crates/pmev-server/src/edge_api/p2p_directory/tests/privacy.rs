#[test]
fn debug_redacts_all_ip_addresses() {
    let dir = P2pDirectory::new();
    let pack_root = hex64(0xaa);
    let pack_key = module_key64(&pack_root).unwrap();
    let secret_ip = "93.184.216.34";
    let secret_v6 = "2606:4700:4700::1111";
    dir.record_heartbeat(
        &worker_id(1),
        ip(secret_ip),
        &seeder_status(1, 41234, 8_000),
        &[pack_key],
        1_000,
    );
    dir.record_heartbeat(
        &worker_id(2),
        ip(secret_v6),
        &seeder_status_v6(2, 41235, 8_000),
        &[pack_key],
        1_000,
    );

    let rendered = format!("{dir:?}");
    assert!(!rendered.contains(secret_ip), "{rendered}");
    assert!(!rendered.contains("93.184"), "{rendered}");
    assert!(!rendered.contains("2606:4700"), "{rendered}");
    assert!(!rendered.contains("41234"), "{rendered}");
    assert!(rendered.contains("opted_in_peers: 2"), "{rendered}");
    assert!(rendered.contains("active_seeders: 2"), "{rendered}");

    let state = dir.lock();
    for entry in state.peers.values() {
        let entry_debug = format!("{entry:?}");
        assert!(!entry_debug.contains(secret_ip), "{entry_debug}");
        assert!(!entry_debug.contains("2606:4700"), "{entry_debug}");
        if let Some(seeder) = &entry.seeder {
            let seeder_debug = format!("{seeder:?}");
            assert!(!seeder_debug.contains(secret_ip), "{seeder_debug}");
            assert!(!seeder_debug.contains("2606:4700"), "{seeder_debug}");
            assert!(seeder_debug.contains("<redacted>"), "{seeder_debug}");
        }
    }
}

#[test]
fn non_opted_in_requester_never_receives_peers() {
    let dir = P2pDirectory::new();
    let pack_root = hex64(0x11);
    let pack_key = module_key64(&pack_root).unwrap();
    dir.record_heartbeat(
        &worker_id(1),
        ip("93.184.216.34"),
        &seeder_status(1, 41234, 8_000),
        &[pack_key],
        1_000,
    );
    // Unregistered requester gets empty list.
    assert!(dir
        .peers_for_pack(&worker_id(99), &pack_root, 1_000, |_, _| true)
        .is_empty());

    // Explicitly disabled requester gets empty list and clears pre-existing peers.
    dir.record_heartbeat(&worker_id(2), ip("1.1.1.1"), &disabled_status(), &[], 1_000);
    assert!(!dir.is_opted_in(&worker_id(2), 1_000));
    assert!(dir
        .peers_for_pack(&worker_id(2), &pack_root, 1_000, |_, _| true)
        .is_empty());

    let mut pack = sample_pack(0x11);
    pack.p2p_peers.push(P2pPeer {
        node_id: hex64(1),
        addrs: vec!["93.184.216.34:41234".into()],
    });
    dir.enrich_packs(
        &worker_id(2),
        std::slice::from_mut(&mut pack),
        1_000,
        |_, _| true,
    );
    assert!(pack.p2p_peers.is_empty());
}

#[test]
fn download_only_opted_in_worker_receives_peers_but_is_not_advertised() {
    let dir = P2pDirectory::new();
    let pack_root = hex64(0x22);
    let pack_key = module_key64(&pack_root).unwrap();
    dir.record_heartbeat(
        &worker_id(1),
        ip("93.184.216.34"),
        &seeder_status(1, 41234, 8_000),
        &[pack_key],
        1_000,
    );
    dir.record_heartbeat(
        &worker_id(2),
        ip("8.8.8.8"),
        &download_only_status(2),
        &[pack_key],
        1_000,
    );
    assert!(dir.is_opted_in(&worker_id(2), 1_000));
    assert_eq!(dir.active_peer_counts(1_000), (2, 1));

    // Download-only worker receives seeder 1.
    let peers = dir.peers_for_pack(&worker_id(2), &pack_root, 1_000, |_, _| false);
    assert_eq!(peers.len(), 1);
    assert_eq!(peers[0].node_id, hex64(1));
    assert_eq!(peers[0].addrs, vec!["93.184.216.34:41234"]);
    assert!(peers[0].validate().is_ok());

    // Seeder 1 does NOT receive download-only worker 2.
    let peers_for_1 = dir.peers_for_pack(&worker_id(1), &pack_root, 1_000, |_, _| true);
    assert!(peers_for_1.is_empty());
}

#[test]
fn private_and_non_public_ips_are_never_advertised_as_seeders() {
    let dir = P2pDirectory::new();
    let pack_root = hex64(0x33);
    let pack_key = module_key64(&pack_root).unwrap();
    for (idx, addr) in [
        "10.0.0.5",
        "172.16.0.5",
        "192.168.1.5",
        "100.64.0.5",
        "127.0.0.1",
        "169.254.1.5",
        "192.0.2.5",
        "198.51.100.5",
        "203.0.113.5",
        "224.0.0.1",
        "255.255.255.255",
        "0.0.0.0",
        "::1",
        "fc00::1",
        "fe80::1",
        "2001:db8::1",
    ]
    .into_iter()
    .enumerate()
    {
        dir.record_heartbeat(
            &worker_id(idx as u32 + 1),
            ip(addr),
            &seeder_status(idx as u8 + 1, 41234, 8_000),
            &[pack_key],
            1_000,
        );
    }
    // Requester is opted in.
    dir.record_heartbeat(
        &worker_id(100),
        ip("1.1.1.1"),
        &download_only_status(100),
        &[],
        1_000,
    );
    assert_eq!(dir.active_peer_counts(1_000), (17, 0));
    assert!(dir
        .peers_for_pack(&worker_id(100), &pack_root, 1_000, |_, _| true)
        .is_empty());

    // Port 0 and upload_limit_kbps == 0 are also never advertised even on public IP.
    dir.record_heartbeat(
        &worker_id(101),
        ip("93.184.216.34"),
        &seeder_status(101, 0, 8_000),
        &[pack_key],
        1_000,
    );
    dir.record_heartbeat(
        &worker_id(102),
        ip("93.184.216.35"),
        &seeder_status(102, 41234, 0),
        &[pack_key],
        1_000,
    );
    assert_eq!(dir.active_peer_counts(1_000), (19, 0));
    assert!(dir
        .peers_for_pack(&worker_id(100), &pack_root, 1_000, |_, _| true)
        .is_empty());
}

#[test]
fn trusted_proxy_accepted_and_untrusted_proxy_xff_ignored() {
    let dir = P2pDirectory::new();
    let pack_root = hex64(0x44);
    let pack_key = module_key64(&pack_root).unwrap();
    let trusted_proxies = [ip("10.0.0.1")];

    let mut headers = HeaderMap::new();
    headers.append("x-forwarded-for", "93.184.216.34".parse().unwrap());

    // Behind a trusted proxy: public client IP extracted and accepted.
    let trusted_ip = p2p_source_ip(ip("10.0.0.1"), &headers, &trusted_proxies);
    dir.record_heartbeat(
        &worker_id(1),
        trusted_ip,
        &seeder_status(1, 41234, 8_000),
        &[pack_key],
        1_000,
    );

    // Behind an untrusted proxy: XFF ignored, private peer yields None -> not a seeder.
    let untrusted_ip = p2p_source_ip(ip("10.0.0.99"), &headers, &trusted_proxies);
    assert_eq!(untrusted_ip, None);
    dir.record_heartbeat(
        &worker_id(2),
        untrusted_ip,
        &seeder_status(2, 41235, 8_000),
        &[pack_key],
        1_000,
    );

    dir.record_heartbeat(
        &worker_id(3),
        ip("1.1.1.1"),
        &download_only_status(3),
        &[],
        1_000,
    );

    let peers = dir.peers_for_pack(&worker_id(3), &pack_root, 1_000, |_, _| false);
    assert_eq!(peers.len(), 1);
    assert_eq!(peers[0].node_id, hex64(1));
    assert_eq!(peers[0].addrs, vec!["93.184.216.34:41234"]);
}
