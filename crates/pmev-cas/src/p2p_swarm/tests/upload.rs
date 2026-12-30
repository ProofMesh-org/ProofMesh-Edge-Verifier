#[tokio::test(flavor = "multi_thread")]
async fn only_packs_with_a_trusted_manifest_are_served() {
    let fixture = Fixture::new();
    let pack = &fixture.pack;
    let root = pack.manifest.lcas_root;
    let node = Node::new(open_policy());
    node.add(pack);
    let private = node
        .store
        .put_bytes(blake3::hash(b"secret"), b"secret")
        .unwrap();
    let client = bind_open().await;
    let connection = dial(&client, &node).await.unwrap();
    let get = |root: Hash, end| {
        let connection = connection.clone();
        async move { ask(&connection, &request(&root, 0, end)).await.unwrap() }
    };
    let missing = vec![STATUS_NOT_FOUND];

    // 刷新之前、信任根不认、对象不是包，一律答“没有”。
    assert_eq!(get(root, G).await, missing);
    let stranger = TrustStore::new(trust_root(1, 1, &[key(9)]));
    assert_eq!(node.swarm.refresh_shared(&stranger).unwrap(), 0);
    assert_eq!(get(root, G).await, missing);
    assert_eq!(node.swarm.refresh_shared(&trust()).unwrap(), 1);
    assert_eq!(get(root, G).await, ok(&pack.lcas[..GROUP_LEN]));
    assert_eq!(get(private.hash(), 6).await, missing);
    assert_eq!(get(blake3::hash(b"unknown"), G).await, missing);

    // 信任根轮转后不再分享旧密钥签的包。
    assert_eq!(node.swarm.refresh_shared(&stranger).unwrap(), 0);
    assert_eq!(get(root, G).await, missing);
    // 包被淘汰后同样答“没有”。
    assert_eq!(node.swarm.refresh_shared(&trust()).unwrap(), 1);
    node.store.shrink_to(0);
    assert_eq!(get(root, G).await, missing);
    assert_eq!(node.swarm.refresh_shared(&trust()).unwrap(), 0);
}

#[test]
fn corrupted_pack_is_not_shared() {
    let fixture = Fixture::new();
    let node = Node::new(open_policy());
    node.add(&fixture.pack);
    let pack = node.store.get(&fixture.pack.manifest.lcas_root).unwrap();
    let mut bytes = std::fs::read(pack.path()).unwrap();
    bytes[100] ^= 1;
    let path = pack.path();
    drop(pack);
    std::fs::rename(&path, path.with_extension("old")).unwrap();
    std::fs::write(&path, bytes).unwrap();
    assert_eq!(node.swarm.refresh_shared(&trust()).unwrap(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn private_assignment_withdraws_an_already_offered_pack_without_refresh() {
    // 单文件、不可压缩且页对齐时，解包所得 .olean 就是完整 .lcas。
    let mut data = sample(GROUP_LEN * 2).0;
    data[..5].copy_from_slice(b"olean");
    data[80..88].copy_from_slice(&BASE_WINDOW.start.to_le_bytes());
    let module = Module {
        name: "Mathlib.Single".to_owned(),
        layout: ModuleLayout::Plain,
        files: vec![(FileKind::Olean, data)],
    };
    let pack = build(&[module], None).unwrap();
    let root = pack.manifest.lcas_root;
    assert_eq!(root, pack.manifest.modules[0].files[0].hash);
    let node = Node::seeding(&pack);
    let client = bind_open().await;
    let connection = dial(&client, &node).await.unwrap();
    let query = request(&root, 0, G);
    assert_eq!(
        ask(&connection, &query).await.unwrap(),
        ok(&pack.lcas[..GROUP_LEN])
    );
    let reference = pmev_contract::edge_v2::PackRef {
        pack_id: pack.manifest.pack_id.clone(),
        bao_root: root.to_string(),
        size: pack.manifest.lcas_len,
        r2_url: "https://example.invalid/p.lcas?X-Amz-Signature=example".into(),
        manifest_url: "https://example.invalid/p.ltoc?X-Amz-Signature=example".into(),
        manifest_size: signed(&pack).len() as u32,
        outboard_url: "https://example.invalid/p.obao?X-Amz-Signature=example".into(),
        dictionary_url: None,
        p2p_peers: Vec::new(),
    };
    node.fetcher(&[])
        .install_whole_pack(&reference, &pack.manifest.toolchain, &trust(), &node.store)
        .unwrap();
    assert_eq!(ask(&connection, &query).await.unwrap(), [STATUS_NOT_FOUND]);
    assert_eq!(node.swarm.refresh_shared(&trust()).unwrap(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn abusive_clients_are_refused_and_disconnected() {
    let fixture = Fixture::new();
    let root = fixture.pack.manifest.lcas_root;
    let len = fixture.pack.lcas.len() as u64;
    let node = Node::seeding(&fixture.pack);
    let client = bind_open().await;
    let connection = dial(&client, &node).await.unwrap();
    let mut refused = 0;
    for (start, end) in [
        (0, u64::MAX),
        (0, BLOCK_LEN + G),
        (5, G),
        (len - len % G, len + G),
        (0, 100),
        (u64::MAX - 1, u64::MAX),
        (0, 0),
        (G, 0),
    ] {
        let answer = ask(&connection, &request(&root, start, end)).await;
        assert_eq!(answer, Some(vec![STATUS_REFUSED]), "{start}..{end}");
        refused += 1;
    }
    assert_eq!(refused, MAX_REJECTED);
    // 第九次违规（请求不完整）后断开。
    assert_ne!(ask(&connection, b"short").await, Some(vec![STATUS_OK]));
    let closed = timeout(Duration::from_secs(5), connection.closed()).await;
    assert!(closed.is_ok());
    assert_eq!(node.swarm.stats().uploaded_bytes, 0);
    // 另起连接仍能正常使用，名额已归还。
    for _ in 0..MAX_INBOUND_PER_IP + 1 {
        let connection = dial(&client, &node).await.unwrap();
        let answer = ask(&connection, &request(&root, 0, G)).await.unwrap();
        assert_eq!(answer.len(), GROUP_LEN + 1);
        connection.close(0u32.into(), b"");
        timeout(Duration::from_secs(5), async {
            while !lock(&node.swarm.shared.inbound_ips).is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn connections_per_address_are_limited() {
    let fixture = Fixture::new();
    let node = Node::seeding(&fixture.pack);
    let mut open = Vec::new();
    for index in 0..MAX_INBOUND_PER_IP + 1 {
        // 每次换身份，限制只看来源 IP。
        let client = bind_open().await;
        let connection = timeout(Duration::from_secs(5), dial(&client, &node)).await;
        let connected = matches!(connection, Ok(Some(_)));
        assert_eq!(connected, index < MAX_INBOUND_PER_IP, "{index}");
        open.push((client, connection));
    }
}

#[test]
fn upload_rate_stays_within_the_limit() {
    let pack = big_pack(3 * MIB);
    let seed = Node::seeding(&pack);
    let node = Node::new(UploadPolicy::default());
    let source = node.swarm.source(&[seed.peer()]);
    let len = pack.lcas.len() as u64;
    let started = std::time::Instant::now();
    let mut received = 0;
    let cancel = AtomicBool::new(false);
    source
        .stream(&pack.outboard, 0..len, &cancel, &mut |group| {
            received += group.data().len() as u64;
            Ok(())
        })
        .unwrap();
    let elapsed = started.elapsed().as_secs_f64();
    assert_eq!(received, len);
    // 含八分之一的开销，理想时长约 1.77 秒；机器繁忙时只会更慢。
    let ideal = (len - G) as f64 * 1.125 / MAX_UPLOAD_CAP as f64;
    println!("{len} bytes in {elapsed:.3} s, ideal {ideal:.3} s");
    assert!(elapsed >= ideal * 0.98, "{elapsed} {ideal}");
    assert!(elapsed < ideal * 3.0 + 1.0, "{elapsed} {ideal}");
}

#[test]
fn switching_uploads_off_stops_transfers_in_progress() {
    let pack = big_pack(6 * MIB);
    let seed = Node::seeding(&pack);
    assert_eq!(seed.swarm.status().iroh_node_id, Some(seed.swarm.node_id()));
    assert_eq!(seed.swarm.status().upload_limit_kbps, 16_000);
    let server = http_server(&pack.lcas);
    let node = Node::new(UploadPolicy::default());
    let http = node.fetcher(&[seed.peer()]);
    let url = server.url("/p");
    std::thread::scope(|scope| {
        let job = scope.spawn(|| http.fetch_object(&url, &pack.outboard, &node.store));
        wait_until(|| seed.swarm.stats().uploaded_bytes > 0);
        seed.swarm.set_upload_policy(UploadPolicy {
            max_bytes_per_sec: 0,
            ..open_policy()
        });
        std::thread::sleep(Duration::from_millis(100));
        let sent = seed.swarm.stats().uploaded_bytes;
        let pinned = job.join().unwrap().unwrap();
        assert_eq!(std::fs::read(pinned.path()).unwrap(), pack.lcas);
        assert_eq!(seed.swarm.stats().uploaded_bytes, sent);
        assert!(sent < pack.lcas.len() as u64);
    });
    assert_eq!(server.ranges().len(), 1);
    assert_eq!(seed.swarm.status().iroh_node_id, None);
    assert_eq!(seed.swarm.status().upload_limit_kbps, 0);
    // 关闭上传后也不再接受连接。
    let late = Node::new(UploadPolicy::default());
    let source = late.swarm.source(&[seed.peer()]);
    let cancel = AtomicBool::new(false);
    source
        .stream(&pack.outboard, 0..G, &cancel, &mut |_| panic!("served"))
        .unwrap();
    // 明确拒绝不算对端故障，换个来源仍可再试。
    assert!(lock(&late.swarm.shared.penalties).0.is_empty());
}

/// 在两端之间转发 UDP 并附加可调的单程延迟。
fn delay_proxy(target: SocketAddr, delay_ms: Arc<AtomicU64>) -> (SocketAddr, Background) {
    let runtime = Runtime::new().unwrap();
    let (front, back) = runtime.block_on(async {
        let front = tokio::net::UdpSocket::bind(loopback()).await.unwrap();
        let local = SocketAddr::from((Ipv6Addr::LOCALHOST, 0));
        let back = tokio::net::UdpSocket::bind(local).await.unwrap();
        back.connect(target).await.unwrap();
        (Arc::new(front), Arc::new(back))
    });
    let addr = front.local_addr().unwrap();
    runtime.spawn(async move {
        let (mut a, mut b) = ([0; 2048], [0; 2048]);
        let mut client = None;
        loop {
            let delay = || Duration::from_millis(delay_ms.load(Ordering::Relaxed));
            tokio::select! {
                Ok((len, from)) = front.recv_from(&mut a) => {
                    client = Some(from);
                    let (packet, back, delay) = (a[..len].to_vec(), back.clone(), delay());
                    tokio::spawn(async move {
                        tokio::time::sleep(delay).await;
                        let _ = back.send(&packet).await;
                    });
                }
                Ok(len) = back.recv(&mut b), if client.is_some() => {
                    let (packet, front, delay) = (b[..len].to_vec(), front.clone(), delay());
                    let Some(to) = client else { continue };
                    tokio::spawn(async move {
                        tokio::time::sleep(delay).await;
                        let _ = front.send_to(&packet, to).await;
                    });
                }
            }
        }
    });
    (addr, Background(Some(runtime)))
}

#[test]
fn added_latency_on_the_wire_slows_uploads_down() {
    let pack = big_pack(8 * MIB);
    // 上传方只有 IPv6，下载方只有 IPv4，iroh 找不到绕过代理的直连路径。
    let seed = Node::bound(SocketAddr::from((Ipv6Addr::LOCALHOST, 0)), open_policy());
    seed.add(&pack);
    seed.swarm.refresh_shared(&trust()).unwrap();
    let delay = Arc::new(AtomicU64::new(0));
    let (proxy, _runtime) = delay_proxy(seed.swarm.local_addrs()[0], delay.clone());
    let peer = Peer::new(&seed.swarm.node_id(), &[proxy]).unwrap();
    let node = Node::new(UploadPolicy::default());
    let source = node.swarm.source(&[peer]);
    let rate = || lock(&seed.swarm.shared.limiter.0).rate;
    let cancel = AtomicBool::new(false);
    let len = pack.lcas.len() as u64;
    std::thread::scope(|scope| {
        scope.spawn(|| {
            source
                .stream(&pack.outboard, 0..len, &cancel, &mut |_| Ok(()))
                .unwrap();
        });
        std::thread::sleep(Duration::from_millis(1200));
        let before = rate();
        delay.store(60, Ordering::Relaxed);
        let started = std::time::Instant::now();
        while rate() > before / 2 && started.elapsed() < Duration::from_secs(10) {
            std::thread::sleep(Duration::from_millis(20));
        }
        let (after, elapsed) = (rate(), started.elapsed());
        cancel.store(true, Ordering::Relaxed);
        println!("{before} -> {after} B/s in {elapsed:?}");
        assert!(after <= before / 2);
    });
}
