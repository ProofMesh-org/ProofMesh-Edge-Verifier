#[test]
fn upload_limit_follows_the_uplink_cap_and_nat() {
    let limit = |nat_type, uplink_kbps, max_bytes_per_sec| {
        UploadPolicy {
            nat_type,
            uplink_kbps,
            max_bytes_per_sec,
        }
        .limit()
    };
    assert_eq!(UploadPolicy::default().limit(), 0);
    assert_eq!(limit(NatType::Cone, 19_999, u64::MAX), 0);
    assert_eq!(limit(NatType::Cone, 20_000, u64::MAX), 500_000);
    assert_eq!(limit(NatType::Cone, 20_000, 400_000), 400_000);
    assert_eq!(limit(NatType::PublicV6, u32::MAX, u64::MAX), 2_000_000);
    assert_eq!(
        limit(NatType::PublicV4, u32::MAX, DEFAULT_UPLOAD_CAP),
        1_000_000
    );
    assert_eq!(limit(NatType::PublicV4, u32::MAX, 0), 0);
    assert_eq!(limit(NatType::Symmetric, u32::MAX, u64::MAX), 0);
}

#[tokio::test(start_paused = true)]
async fn limiter_paces_shares_and_stops() {
    let limiter = Arc::new(Limiter::new(1_000_000));
    let start = Instant::now();
    // 两个发送方合计仍不超过限额。
    let mut senders = JoinSet::new();
    for _ in 0..2 {
        let limiter = limiter.clone();
        senders.spawn(async move {
            for _ in 0..50 {
                assert!(limiter.acquire(GROUP_LEN).await);
            }
        });
    }
    while let Some(done) = senders.join_next().await {
        done.unwrap();
    }
    // 第一组立即发出，之后 99 组各占 16384 * 1.125 微秒。
    let expected = 99.0 * GROUP_LEN as f64 * 1.125 / 1e6;
    let elapsed = start.elapsed().as_secs_f64();
    assert!((elapsed - expected).abs() < 0.12, "{elapsed} {expected}");

    // 空闲不攒额度。
    tokio::time::sleep(Duration::from_secs(60)).await;
    let start = Instant::now();
    for _ in 0..11 {
        limiter.acquire(GROUP_LEN).await;
    }
    assert!(start.elapsed() > Duration::from_millis(180));

    // 排队期间关闭上传，等到时刻后不再放行。
    let queued = tokio::spawn({
        let limiter = limiter.clone();
        async move { limiter.acquire(GROUP_LEN).await }
    });
    tokio::task::yield_now().await;
    limiter.set_ceiling(0);
    assert!(!queued.await.unwrap());
    assert!(!limiter.acquire(1).await);
    limiter.set_ceiling(500_000);
    assert!(limiter.acquire(1).await);
    assert_eq!(lock(&limiter.0).rate, 500_000);
}

#[tokio::test(start_paused = true)]
async fn rising_delay_halves_the_rate_until_it_recovers() {
    let limiter = Limiter::new(1_000_000);
    let mut baseline = RttBaseline::new();
    let rate = || lock(&limiter.0).rate;
    let step = Duration::from_millis(500);
    let ms = Duration::from_millis;
    assert!(!baseline.is_congested(ms(40)));
    assert!(!baseline.is_congested(ms(65)));
    assert!(baseline.is_congested(ms(66)));
    assert!(!baseline.is_congested(ms(10)));
    assert!(baseline.is_congested(ms(40)));

    tokio::time::advance(step).await;
    limiter.report(true);
    assert_eq!(rate(), 500_000);
    // 半秒内的重复信号只算一次。
    limiter.report(true);
    assert_eq!(rate(), 500_000);
    for _ in 0..10 {
        tokio::time::advance(step).await;
        limiter.report(true);
    }
    assert_eq!(rate(), MIN_UPLOAD_RATE);
    for _ in 0..30 {
        tokio::time::advance(step).await;
        limiter.report(false);
    }
    assert_eq!(rate(), 1_000_000);

    // 路由变化后，基线在两个时间桶内跟上。
    for _ in 0..3 {
        tokio::time::advance(RTT_BUCKET).await;
        baseline.is_congested(ms(200));
    }
    assert!(!baseline.is_congested(ms(210)));
}

#[tokio::test(start_paused = true)]
async fn penalties_expire_and_stay_bounded() {
    let id = |n: u64| {
        let seed = *blake3::hash(&n.to_le_bytes()).as_bytes();
        iroh::SecretKey::from_bytes(&seed).public()
    };
    let mut penalties = Penalties::default();
    assert!(penalties.add(id(0), POISON_BAN));
    assert!(!penalties.add(id(0), COOLDOWN));
    for n in 1..=MAX_PENALTIES as u64 + 50 {
        assert!(penalties.add(id(n), COOLDOWN));
    }
    assert_eq!(penalties.0.len(), MAX_PENALTIES);
    tokio::time::advance(COOLDOWN).await;
    assert!(!penalties.is_active(&id(MAX_PENALTIES as u64)));
    // 投毒的封禁更久，不会被较短的冷却挤掉或缩短。
    assert!(penalties.is_active(&id(0)));
}

#[test]
fn requests_are_bounded_and_aligned() {
    let root = blake3::hash(b"x");
    let parse = |start, end| {
        parse_request(&request(&root, start, end).try_into().unwrap()).map(|(_, range)| range)
    };
    assert_eq!(parse(G, G + 5), Some(G..G + 5));
    assert_eq!(parse(0, BLOCK_LEN), Some(0..BLOCK_LEN));
    for (start, end) in [
        (0, 0),
        (G, 0),
        (1, G),
        (0, BLOCK_LEN + 1),
        (0, u64::MAX),
        (u64::MAX, 0),
    ] {
        assert_eq!(parse(start, end), None, "{start}..{end}");
    }
}

#[test]
fn only_public_or_lan_unicast_addresses_are_dialed() {
    let dialable = |addr: &str| is_dialable(&addr.parse().unwrap(), false);
    for addr in ["8.8.8.8:1", "192.168.1.2:1", "[2001:db8::1]:1"] {
        assert!(dialable(addr), "{addr}");
    }
    for addr in [
        "8.8.8.8:0",
        "0.0.0.0:1",
        "127.0.0.1:1",
        "[::1]:1",
        "[::ffff:127.0.0.1]:1",
        "224.0.0.1:1",
        "255.255.255.255:1",
        "169.254.169.254:1",
        "[ff02::1]:1",
    ] {
        assert!(!dialable(addr), "{addr}");
    }
    assert_eq!(Peer::new("nonsense", &[]), None);
    let node = Node::new(UploadPolicy::default());
    // 没有地址的对端和本机都不会成为来源。
    let other = iroh::SecretKey::generate().public().to_string();
    let unreachable = Peer::new(&other, &[]).unwrap();
    let source = node.swarm.source(&[unreachable, node.peer()]);
    assert!(source.inner.peers.is_empty());
}
