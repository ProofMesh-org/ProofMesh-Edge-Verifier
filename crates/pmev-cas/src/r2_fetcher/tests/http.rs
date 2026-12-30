#[test]
fn plans_are_aligned_merged_and_bounded() {
    let (_, outboard) = sample(GROUP_LEN * 20 + 10);
    let plan = |needed: &[Range<u64>], gap, max| plan_ranges(needed, &outboard, gap, max).unwrap();
    // 同组的两段合成一个请求，乱序输入也一样。
    assert_eq!(plan(&[100..200, 5..6], 0, G), [0..G]);
    assert_eq!(
        plan(&[0..1, G * 2..G * 2 + 1], G - 1, G * 9),
        [0..G, G * 2..G * 3]
    );
    assert_eq!(plan(&[0..1, G * 2..G * 2 + 1], G, G * 9), [0..G * 3]);
    // 合并受上限约束，单个超限的区间仍保持完整。
    assert_eq!(
        plan(&[0..G * 2, G * 2..G * 3], G, G * 2),
        [0..G * 2, G * 2..G * 3]
    );
    assert_eq!(plan(&[0..G * 5], G, G * 2), [0..G * 5]);
    assert_eq!(plan(&[0..G * 5, G..G * 2], G, G * 2), [0..G * 5]);
    // 末组不足 16 KiB 时止于对象末尾。
    assert_eq!(plan(&[G * 20..G * 20 + 1], 0, G), [G * 20..G * 20 + 10]);
    assert!(plan(&[], G, G).is_empty());
    for bad in [3..3, 0..G * 21, u64::MAX - 1..u64::MAX] {
        assert!(plan_ranges(&[bad], &outboard, u64::MAX, u64::MAX).is_err());
    }
}

#[test]
fn only_https_or_opted_in_loopback_urls_are_accepted() {
    let strict = HttpFetcher::new(FetchConfig::default());
    assert!(strict.parse_url("https://example.com/a").is_ok());
    for url in [
        "http://example.com/a",
        "http://127.0.0.1/a",
        "ftp://example.com/a",
        "file:///etc/passwd",
        "https://user@example.com/a",
        "https://:secret@example.com/a",
        "/relative",
    ] {
        assert!(
            matches!(strict.parse_url(url), Err(FetchError::BadUrl(_))),
            "{url}"
        );
    }
    let test = fetcher();
    assert!(test.parse_url("http://127.0.0.1:81/a").is_ok());
    assert!(test.parse_url("http://[::1]:81/a").is_ok());
    for url in [
        "http://localhost/a",
        "http://10.0.0.1/a",
        "http://example.com/a",
    ] {
        assert!(test.parse_url(url).is_err(), "{url}");
    }
}

#[test]
fn nearby_ranges_share_one_request() {
    let (data, outboard) = sample(GROUP_LEN * 40);
    let body = data.clone();
    let server = Server::start(move |request| serve(&body, request));
    let needed = [10..20, G + 5..G * 2 + 5, G * 30..G * 30 + 1];
    let ranges = fetcher()
        .fetch_ranges(&server.url("/p"), &outboard, &needed)
        .unwrap();
    assert_eq!(server.ranges(), [0..G * 3, G * 30..G * 31]);
    assert_eq!(ranges.len(), 2);
    for range in needed {
        let expected = &data[range.start as usize..range.end as usize];
        assert!(ranges
            .iter()
            .any(|r| r.slice(range.clone()) == Some(expected)));
    }
}

#[test]
fn dropped_connection_resumes_at_the_last_verified_group() {
    let (data, outboard) = sample(GROUP_LEN * 5 + 7);
    let body = data.clone();
    let server = Server::start(move |request| {
        let cut = if request.index == 0 {
            GROUP_LEN * 2 + 100
        } else {
            usize::MAX
        };
        serve_cut(&body, request, cut)
    });
    let (_dir, store) = store();
    let pinned = fetcher()
        .fetch_object(&server.url("/p"), &outboard, &store)
        .unwrap();
    let len = data.len() as u64;
    assert_eq!(server.ranges(), [0..len, G * 2..len]);
    assert_eq!(std::fs::read(pinned.path()).unwrap(), data);
    // 已在本地时不再发请求。
    fetcher()
        .fetch_object(&server.url("/p"), &outboard, &store)
        .unwrap();
    assert_eq!(server.count(), 2);
}

#[test]
fn download_resumes_across_fetchers_and_store_reopen() {
    let (data, outboard) = sample(GROUP_LEN * 4);
    let body = data.clone();
    let server = Server::start(move |request| {
        let cut = if request.index == 0 {
            GROUP_LEN * 3
        } else {
            usize::MAX
        };
        serve_cut(&body, request, cut)
    });
    let dir = tempfile::tempdir().unwrap();
    let store = LocalStore::open(dir.path(), 1 << 20).unwrap();
    let once = HttpFetcher::new(FetchConfig {
        max_attempts: 1,
        ..config()
    });
    let error = once
        .fetch_object(&server.url("/p"), &outboard, &store)
        .unwrap_err();
    assert!(matches!(error, FetchError::Transport { .. }));
    assert!(!store.contains(&outboard.root()));
    drop(store);
    let store = LocalStore::open(dir.path(), 1 << 20).unwrap();
    once.fetch_object(&server.url("/p"), &outboard, &store)
        .unwrap();
    assert_eq!(server.ranges(), [0..G * 4, G * 3..G * 4]);
}

#[test]
fn tampered_byte_is_rejected_in_its_group_without_retry() {
    let (data, outboard) = sample(GROUP_LEN * 4);
    for at in [0, GROUP_LEN - 1, GROUP_LEN * 2 + 9, GROUP_LEN * 4 - 1] {
        let mut body = data.clone();
        body[at] ^= 0x80;
        let server = Server::start(move |request| serve(&body, request));
        let (_dir, store) = store();
        let error = fetcher()
            .fetch_object(&server.url("/p"), &outboard, &store)
            .unwrap_err();
        let group = (at / GROUP_LEN * GROUP_LEN) as u64;
        assert!(
            matches!(error, FetchError::Bao(BaoError::GroupMismatch { offset }) if offset == group)
        );
        assert_eq!(server.count(), 1);
        assert!(!store.contains(&outboard.root()));
        // 磁盘上只留下坏组之前的字节。
        assert_eq!(store.usage().used, group);
    }
}

#[test]
fn redirects_keep_the_range_and_are_checked_at_every_hop() {
    let (data, outboard) = sample(GROUP_LEN * 2);
    let body = data.clone();
    let server = Server::start(move |request| {
        let to = |target: &str| {
            let headers = [
                ("Location", target.to_owned()),
                ("Content-Length", "0".into()),
            ];
            reply(302, &headers, b"")
        };
        match request.path.as_str() {
            "/start" => to("/signed?token=hunter2"),
            "/signed?token=hunter2" => serve(&body, request),
            "/loop" => to("/loop"),
            "/downgrade" => to("http://example.com/x?token=hunter2"),
            "/file" => to("file:///etc/passwd"),
            "/gone" => to("/missing?token=hunter2"),
            "/nowhere" => sized(302, b""),
            _ => sized(404, b""),
        }
    });
    let get = |path: &str| fetcher().fetch_ranges(&server.url(path), &outboard, &[G..G + 1]);
    assert_eq!(get("/start").unwrap()[0].data(), &data[GROUP_LEN..]);
    assert_eq!(server.ranges(), [G..G * 2, G..G * 2]);
    assert!(matches!(get("/loop"), Err(FetchError::TooManyRedirects)));
    assert_eq!(server.count(), 2 + 6);
    for path in ["/downgrade", "/file", "/nowhere"] {
        assert!(matches!(get(path), Err(FetchError::BadUrl(_))), "{path}");
    }
    let error = get("/gone").unwrap_err();
    assert!(matches!(error, FetchError::Status { status: 404, .. }));
    assert!(!format!("{error} {error:?}").contains("hunter2"));
}

#[test]
fn malformed_range_responses_are_rejected() {
    let (data, outboard) = sample(GROUP_LEN * 3);
    let total = data.len();
    let body = data.clone();
    let server = Server::start(move |request| {
        let part = &body[GROUP_LEN..GROUP_LEN * 2];
        let range = |value: String, body: &[u8]| {
            let headers = [
                ("Content-Range", value),
                ("Content-Length", body.len().to_string()),
            ];
            reply(206, &headers, body)
        };
        let good = format!("bytes 16384-32767/{total}");
        match request.path.as_str() {
            "/ignored" => sized(200, &body),
            "/absent" => sized(206, part),
            "/shifted" => range(format!("bytes 0-16383/{total}"), part),
            "/total" => range("bytes 16384-32767/99999".into(), part),
            "/unknown-total" => range("bytes 16384-32767/*".into(), part),
            "/length" => range(good, &body[GROUP_LEN..]),
            "/gzip" => reply(
                206,
                &[("Content-Range", good), ("Content-Encoding", "gzip".into())],
                part,
            ),
            _ => sized(416, b""),
        }
    });
    for path in [
        "/ignored",
        "/absent",
        "/shifted",
        "/total",
        "/unknown-total",
        "/length",
        "/gzip",
    ] {
        let result = fetcher().fetch_ranges(&server.url(path), &outboard, &[G..G + 1]);
        assert!(
            matches!(result, Err(FetchError::BadResponse { .. })),
            "{path}: {result:?}"
        );
    }
    assert_eq!(server.count(), 7);
    let result = fetcher().fetch_ranges(&server.url("/416"), &outboard, &[G..G + 1]);
    assert!(matches!(
        result,
        Err(FetchError::Status { status: 416, .. })
    ));
}

#[test]
fn body_without_length_must_end_exactly_where_requested() {
    let (data, outboard) = sample(GROUP_LEN * 2);
    let body = data.clone();
    let server = Server::start(move |request| {
        let range = [("Content-Range", format!("bytes 0-16383/{}", body.len()))];
        match request.path.as_str() {
            "/exact" => reply(206, &range, &body[..GROUP_LEN]),
            _ => reply(206, &range, &body),
        }
    });
    let get = |path: &str| fetcher().fetch_ranges(&server.url(path), &outboard, &[0..1]);
    assert_eq!(get("/exact").unwrap()[0].data(), &data[..GROUP_LEN]);
    assert!(matches!(
        get("/long"),
        Err(FetchError::Bao(BaoError::TrailingData))
    ));
}

#[test]
fn full_response_is_usable_only_from_the_start() {
    let (data, outboard) = sample(GROUP_LEN * 3);
    let body = data.clone();
    let server = Server::start(move |_| sized(200, &body));
    let (_dir, store) = store();
    let url = server.url("/p");
    let part = fetcher().fetch_ranges(&url, &outboard, &[0..1]).unwrap();
    assert_eq!(part[0].data(), &data[..GROUP_LEN]);
    let pinned = fetcher().fetch_object(&url, &outboard, &store).unwrap();
    assert_eq!(std::fs::read(pinned.path()).unwrap(), data);
}

#[test]
fn only_transient_statuses_are_retried() {
    let (data, outboard) = sample(100);
    let body = data.clone();
    let server = Server::start(
        move |request| match (request.path.as_str(), request.index) {
            ("/flaky", 0) => reply(503, &[("Retry-After", "0".into())], b""),
            ("/flaky", 1) => sized(429, b""),
            ("/flaky", _) => serve(&body, request),
            ("/down", _) => sized(500, b""),
            _ => sized(403, b""),
        },
    );
    let get = |path: &str| fetcher().fetch_ranges(&server.url(path), &outboard, &[0..1]);
    assert_eq!(get("/flaky").unwrap()[0].data(), data);
    assert_eq!(server.count(), 3);
    assert!(matches!(
        get("/down"),
        Err(FetchError::Status { status: 500, .. })
    ));
    assert_eq!(server.count(), 6);
    assert!(matches!(
        get("/denied"),
        Err(FetchError::Status { status: 403, .. })
    ));
    assert_eq!(server.count(), 7);
}

#[test]
fn stalled_server_times_out_and_is_retried() {
    let (data, outboard) = sample(100);
    let body = data.clone();
    let server = Server::start(move |request| {
        if request.index == 0 {
            std::thread::sleep(Duration::from_millis(1500));
        }
        serve(&body, request)
    });
    let fetcher = HttpFetcher::new(FetchConfig {
        idle_timeout: Duration::from_millis(300),
        backoff_base: Duration::from_millis(900),
        ..config()
    });
    let ranges = fetcher
        .fetch_ranges(&server.url("/p"), &outboard, &[0..1])
        .unwrap();
    assert_eq!(ranges[0].data(), data);
    assert!(server.count() >= 2);
}

#[test]
fn oversized_objects_and_documents_are_refused() {
    let (_, outboard) = sample(GROUP_LEN * 2);
    let server = Server::start(|request| match request.path.as_str() {
        "/declared" => reply(200, &[("Content-Length", "99999999999".into())], b"x"),
        _ => reply(200, &[], &[7; 5000]),
    });
    let small = HttpFetcher::new(FetchConfig {
        max_object_len: G,
        ..config()
    });
    let (_dir, store) = store();
    let result = small.fetch_object(&server.url("/p"), &outboard, &store);
    assert!(matches!(result, Err(FetchError::TooLarge { limit: G })));
    assert_eq!(server.count(), 0);
    for path in ["/declared", "/endless"] {
        let result = fetcher().document(&server.url(path), 4999);
        assert!(
            matches!(result, Err(FetchError::TooLarge { limit: 4999 })),
            "{path}"
        );
    }
    assert_eq!(
        fetcher().document(&server.url("/p"), 5000).unwrap(),
        [7; 5000]
    );
}

/// 经真实 TLS 访问 GitHub Release（会 302 到带签名的地址），需要外网，默认不跑。
#[test]
#[ignore = "needs internet access"]
fn github_release_asset_over_https() {
    let url = "https://github.com/BLAKE3-team/BLAKE3/releases/download/1.5.0/b3sum_linux_x64_bin";
    let http = HttpFetcher::new(FetchConfig::default());
    let whole = http.document(url, 16 * 1024 * 1024).unwrap();
    assert!(whole.starts_with(b"\x7fELF"));
    let outboard = Outboard::create(&whole).unwrap();
    let part = http
        .fetch_ranges(url, &outboard, &[G * 3..G * 3 + 1])
        .unwrap();
    assert_eq!(part[0].data(), &whole[GROUP_LEN * 3..GROUP_LEN * 4]);
    let (_dir, store) = store();
    let pinned = http.fetch_object(url, &outboard, &store).unwrap();
    assert_eq!(std::fs::read(pinned.path()).unwrap(), whole);
    println!("fetched {} bytes, root {}", whole.len(), outboard.root());
}
