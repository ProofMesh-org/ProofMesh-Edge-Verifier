#[test]
fn packs_spread_between_peers_without_using_the_origin() {
    let fixture = Fixture::new();
    let (server, pack) = pack_server(&fixture);
    let names: Vec<_> = fixture.modules.iter().map(|m| m.name.as_str()).collect();
    let toolchain = &fixture.pack.manifest.toolchain;
    let install = |node: &Node, peers: &[Peer]| {
        let http = node.fetcher(peers);
        let installed = http.install_pack(&pack, toolchain, &names, &trust(), &node.store);
        for (module, expected) in installed.unwrap().iter().zip(&fixture.modules) {
            for (file, (_, data)) in module.files.iter().zip(&expected.files) {
                assert_eq!(&std::fs::read(file.file.path()).unwrap(), data);
            }
        }
    };
    let seed = Node::seeding(&fixture.pack);
    let second = Node::new(open_policy());
    install(&second, &[seed.peer()]);
    let len = fixture.pack.lcas.len() as u64;
    assert_eq!(second.swarm.stats().downloaded_bytes, len);
    assert_eq!(seed.swarm.stats().uploaded_bytes, len);

    // 装完的节点接着分享给第三个。
    drop(seed);
    assert_eq!(second.swarm.refresh_shared(&trust()).unwrap(), 1);
    let third = Node::new(UploadPolicy::default());
    install(&third, &[second.peer()]);
    assert_eq!(third.swarm.stats().downloaded_bytes, len);
    // 包内容全程没有走 HTTPS。
    assert_eq!(server.ranges(), []);
}

#[test]
fn poisoned_byte_is_caught_in_its_group_and_the_rest_comes_over_https() {
    let (data, outboard) = sample(GROUP_LEN * 10 + 7);
    for bad_byte in [0, G * 4 + 9, data.len() as u64 - 1] {
        let mut forged = data.clone();
        forged[bad_byte as usize] ^= 1;
        let rogue = Rogue::start(move |range| (ok(&slice(&forged, &range)), Then::Finish));
        let server = http_server(&data);
        let node = Node::new(UploadPolicy::default());
        let http = node.fetcher(std::slice::from_ref(&rogue.peer));
        let url = server.url("/p");
        let pinned = http.fetch_object(&url, &outboard, &node.store).unwrap();
        assert_eq!(std::fs::read(pinned.path()).unwrap(), data);
        assert_eq!(node.swarm.stats().poisoned, 1);
        assert_eq!(node.swarm.stats().downloaded_bytes, 0);
        assert_eq!(server.ranges(), [0..data.len() as u64]);
        // 换一个来源也不会再找被封禁的对端。
        let http = node.fetcher(std::slice::from_ref(&rogue.peer));
        http.fetch_ranges(&url, &outboard, &[0..1]).unwrap();
        assert_eq!((rogue.hits(), server.ranges().len()), (1, 2));
    }
}

#[test]
fn poisoning_peer_is_replaced_by_an_honest_one() {
    let pack = big_pack(3 * MIB);
    let mut forged = pack.lcas.clone();
    forged[2 * MIB + 5] ^= 0x80;
    let rogue = Rogue::start(move |range| (ok(&slice(&forged, &range)), Then::Finish));
    let honest = Node::seeding(&pack);
    let server = http_server(&pack.lcas);
    let node = Node::new(UploadPolicy::default());
    let http = node.fetcher(&[rogue.peer.clone(), honest.peer()]);
    let url = server.url("/p");
    let pinned = http
        .fetch_object(&url, &pack.outboard, &node.store)
        .unwrap();
    assert_eq!(std::fs::read(pinned.path()).unwrap(), pack.lcas);
    assert_eq!(server.ranges(), []);
}

#[test]
fn broken_or_lying_peers_fall_back_to_https() {
    let (data, outboard) = sample(GROUP_LEN * 6);
    type Answer = fn(Vec<u8>) -> (Vec<u8>, Then);
    let cases: [(&str, Answer); 7] = [
        ("disconnect", |block| {
            (ok(&block[..GROUP_LEN * 2 + 5]), Then::Close)
        }),
        ("truncated", |block| {
            (ok(&block[..GROUP_LEN * 2]), Then::Finish)
        }),
        ("too long", |block| {
            (ok(&[&block[..], b"x"].concat()), Then::Finish)
        }),
        ("claims to have it", |_| {
            (vec![STATUS_NOT_FOUND], Then::Finish)
        }),
        ("always busy", |_| (vec![STATUS_BUSY], Then::Finish)),
        ("unknown status", |_| (vec![0xff], Then::Finish)),
        ("empty", |_| (Vec::new(), Then::Finish)),
    ];
    for (name, answer) in cases {
        let body = data.clone();
        let rogue = Rogue::start(move |range| answer(slice(&body, &range)));
        let server = http_server(&data);
        let node = Node::new(UploadPolicy::default());
        let http = node.fetcher(std::slice::from_ref(&rogue.peer));
        let pinned = http.fetch_object(&server.url("/p"), &outboard, &node.store);
        assert_eq!(
            std::fs::read(pinned.unwrap().path()).unwrap(),
            data,
            "{name}"
        );
        // 忙的对端在等待期内会反复询问，其余只问一次。
        let hits = rogue.hits() as u128;
        let most = if name == "always busy" {
            BUSY_PATIENCE.as_millis() / BUSY_RETRY.as_millis() + 2
        } else {
            1
        };
        assert!((1..=most).contains(&hits), "{name} {hits}");
        assert_eq!(server.ranges(), [0..G * 6], "{name}");
    }
}

#[test]
fn https_continues_where_the_peer_stopped() {
    let (data, outboard) = sample(3 * MIB);
    let body = data.clone();
    // 只有前 2 MiB。
    let rogue = Rogue::start(move |range| {
        if range.start < 2 * BLOCK_LEN {
            (ok(&slice(&body, &range)), Then::Finish)
        } else {
            (vec![STATUS_NOT_FOUND], Then::Finish)
        }
    });
    let server = http_server(&data);
    let node = Node::new(UploadPolicy::default());
    let http = node.fetcher(std::slice::from_ref(&rogue.peer));
    let pinned = http.fetch_object(&server.url("/p"), &outboard, &node.store);
    assert_eq!(std::fs::read(pinned.unwrap().path()).unwrap(), data);
    // 答复“没有”可能先于前两块到达，此时 HTTPS 会多补一些，但不会从头再来。
    let ranges = server.ranges();
    assert_eq!(ranges.len(), 1);
    assert_eq!(ranges[0].end, data.len() as u64);
    assert_eq!(ranges[0].start % BLOCK_LEN, 0);
    assert!(node.swarm.stats().downloaded_bytes >= ranges[0].start);
}

#[test]
fn silent_and_unreachable_peers_time_out() {
    let (data, outboard) = sample(GROUP_LEN);
    let silent = Rogue::start(|_| (Vec::new(), Then::Hang));
    let gone = Rogue::start(|_| (Vec::new(), Then::Hang));
    let gone = gone.peer.clone();
    let server = http_server(&data);
    let node = Node::new(UploadPolicy::default());
    let started = std::time::Instant::now();
    let http = node.fetcher(&[silent.peer.clone(), gone]);
    let ranges = http.fetch_ranges(&server.url("/p"), &outboard, &[0..G]);
    assert_eq!(ranges.unwrap()[0].data(), data);
    // 静默对端约 5 秒，失联对端 3 秒。
    assert!(started.elapsed() < Duration::from_secs(15));
    assert_eq!(server.ranges(), [0..G]);
}

#[test]
fn cancelling_does_not_wait_for_a_silent_peer() {
    let (data, outboard) = sample(GROUP_LEN);
    let silent = Rogue::start(|_| (Vec::new(), Then::Hang));
    let server = http_server(&data);
    let node = Node::new(UploadPolicy::default());
    let cancel = Arc::new(AtomicBool::new(false));
    let http = node
        .fetcher(std::slice::from_ref(&silent.peer))
        .with_cancel(cancel.clone());
    let url = server.url("/p");
    std::thread::scope(|scope| {
        let job = scope.spawn(|| http.fetch_ranges(&url, &outboard, &[0..G]));
        wait_until(|| silent.hits() > 0);
        let cancelled_at = std::time::Instant::now();
        cancel.store(true, Ordering::Relaxed);
        assert!(matches!(job.join().unwrap(), Err(FetchError::Cancelled)));
        assert!(cancelled_at.elapsed() < Duration::from_secs(1));
    });
    assert_eq!(server.ranges(), []);
}

#[test]
fn source_is_inert_after_the_node_stops() {
    let pack = big_pack(MIB);
    let seed = Node::seeding(&pack);
    let node = Node::new(UploadPolicy::default());
    let source = node.swarm.source(&[seed.peer()]);
    drop(node);
    let cancel = AtomicBool::new(false);
    source
        .stream(&pack.outboard, 0..G, &cancel, &mut |_| panic!("served"))
        .unwrap();
}

/// 多节点压力测试：`PMEV_SWARM_NODES`（默认 100）个节点同时拉取同一个包，
/// `PMEV_SWARM_SEEDS`（默认 100）个节点已有该包，每个节点只认识其中 16 个。
/// 每个来源最多上传 2 MB/s。来源少于下载者时，一部分节点等不到名额，会按设计改走 HTTPS。
#[test]
#[ignore = "starts 200 nodes and moves 1 GB over loopback"]
fn many_nodes_fetch_concurrently() {
    let env = |name, default: usize| {
        let value = std::env::var(name).ok();
        value.map_or(default, |value| value.parse().unwrap())
    };
    let count = env("PMEV_SWARM_NODES", 100);
    let seeds = env("PMEV_SWARM_SEEDS", 100);
    let pack = big_pack(env("PMEV_SWARM_PACK_MIB", 10) * MIB);
    let server = http_server(&pack.lcas);
    let seeds: Vec<_> = (0..seeds).map(|_| Node::seeding(&pack)).collect();
    let peers: Vec<_> = seeds.iter().map(Node::peer).collect();
    // 单机上所有节点同一个 IP，按来源 IP 的限制要靠不同的回环地址绕开。
    let nodes: Vec<_> = (0..count)
        .map(|n| {
            let addr = SocketAddr::from(([127, 0, 1, n as u8 + 1], 0));
            Node::bound(addr, UploadPolicy::default())
        })
        .collect();
    let url = server.url("/p");
    let started = std::time::Instant::now();
    std::thread::scope(|scope| {
        for (index, node) in nodes.iter().enumerate() {
            let known: Vec<_> = (0..MAX_P2P_PEERS)
                .map(|step| peers[(index + step * 7) % peers.len()].clone())
                .collect();
            let (url, pack) = (&url, &pack);
            scope.spawn(move || {
                let http = node.fetcher(&known);
                let pinned = http.fetch_object(url, &pack.outboard, &node.store);
                assert_eq!(std::fs::read(pinned.unwrap().path()).unwrap(), pack.lcas);
            });
        }
    });
    let elapsed = started.elapsed().as_secs_f64();
    let peer_bytes: u64 = nodes.iter().map(|n| n.swarm.stats().downloaded_bytes).sum();
    let origin_bytes: u64 = server.ranges().iter().map(|r| r.end - r.start).sum();
    println!("{count} nodes, {elapsed:.1} s, peers {peer_bytes} B, origin {origin_bytes} B");
    assert_eq!(origin_bytes, 0);
}
