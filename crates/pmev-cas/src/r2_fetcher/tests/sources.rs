/// 从给定对象交出若干组的来源。
struct Scripted {
    data: Vec<u8>,
    outboard: Outboard,
    offsets: Vec<u64>,
}

impl RangeSource for Scripted {
    fn stream(
        &self,
        _: &Outboard,
        _: Range<u64>,
        _: &AtomicBool,
        sink: &mut dyn FnMut(VerifiedGroup<'_>) -> io::Result<()>,
    ) -> io::Result<()> {
        for offset in &self.offsets {
            let start = *offset as usize;
            let group = &self.data[start..start + GROUP_LEN];
            // 忽略 sink 的错误，验证调用方不依赖实现自觉停下。
            let _ = sink(self.outboard.verify_group(*offset, group).unwrap());
        }
        Ok(())
    }
}

#[test]
fn extra_source_cannot_reorder_substitute_or_overrun() {
    let (data, outboard) = sample(GROUP_LEN * 4);
    let other: Vec<u8> = data.iter().map(|byte| !byte).collect();
    let foreign = Outboard::create(&other).unwrap();
    let cases = [
        // (来源用别的对象, 交出的组, HTTPS 应补的起点)
        (false, vec![], Some(0)),
        (false, vec![0, G], Some(G * 2)),
        (false, vec![G, 0, G * 3], Some(G)),
        (false, vec![0, 0, G, G * 2, G * 3], None),
        (true, vec![0, G], Some(0)),
    ];
    for (swap, offsets, resume) in cases {
        let body = data.clone();
        let server = Server::start(move |request| serve(&body, request));
        let source = Scripted {
            data: if swap { other.clone() } else { data.clone() },
            outboard: if swap {
                foreign.clone()
            } else {
                outboard.clone()
            },
            offsets,
        };
        let http = fetcher().with_source(Arc::new(source));
        // 只要前三组，来源多给的第四组必须丢弃。
        let ranges = http.fetch_ranges(&server.url("/p"), &outboard, &[0..G * 3]);
        assert_eq!(ranges.unwrap()[0].data(), &data[..GROUP_LEN * 3]);
        let expected: Vec<_> = resume.map(|start| start..G * 3).into_iter().collect();
        assert_eq!(server.ranges(), expected);
    }
}

#[test]
fn full_store_is_reported_as_such() {
    let fixture = Fixture::new();
    let (_server, pack) = pack_server(&fixture);
    let dir = tempfile::tempdir().unwrap();
    let store = LocalStore::open(dir.path(), 200_000).unwrap();
    let toolchain = &fixture.pack.manifest.toolchain;
    let names = [fixture.modules[0].name.as_str()];
    let result = fetcher().install_pack(&pack, toolchain, &names, &fixture.trust(), &store);
    assert_eq!(result.unwrap_err().kind(), FetchErrorKind::StorageFull);
}

#[test]
fn sink_failures_are_storage_errors() {
    let full = StoreError::Io(io::ErrorKind::StorageFull.into());
    let error = FetchError::from(BaoError::Sink(io::Error::other(full)));
    assert_eq!(error.kind(), FetchErrorKind::StorageFull);
    let error = FetchError::from(BaoError::Sink(io::Error::other("x")));
    assert_eq!(error.kind(), FetchErrorKind::Storage);
}

#[test]
fn cancellation_stops_the_transfer_and_the_backoff() {
    let (data, outboard) = sample(GROUP_LEN * 4);
    let cancel = Arc::new(AtomicBool::new(false));
    let flag = cancel.clone();
    let server = Server::start(move |request| {
        // 第一次响应送出一部分后断开，同时置位取消。
        flag.store(request.index == 0, Ordering::Relaxed);
        serve_cut(&data, request, GROUP_LEN * 2)
    });
    let slow = HttpFetcher::new(FetchConfig {
        backoff_base: Duration::from_secs(20),
        ..config()
    });
    let (_dir, store) = store();
    let started = std::time::Instant::now();
    let result = slow
        .with_cancel(cancel)
        .fetch_object(&server.url("/p"), &outboard, &store);
    assert!(matches!(result, Err(FetchError::Cancelled)));
    assert!(started.elapsed() < Duration::from_secs(10));
    assert_eq!(server.count(), 1);
}

#[test]
fn cancellation_does_not_wait_for_a_silent_server() {
    let (_, outboard) = sample(100);
    let server = Server::start(|_| {
        std::thread::sleep(Duration::from_secs(20));
        sized(404, b"")
    });
    let cancel = Arc::new(AtomicBool::new(false));
    let http = fetcher().with_cancel(cancel.clone());
    let url = server.url("/p");
    std::thread::scope(|scope| {
        let job = scope.spawn(|| http.fetch_ranges(&url, &outboard, &[0..1]));
        while server.count() == 0 {
            std::thread::sleep(Duration::from_millis(5));
        }
        let cancelled_at = std::time::Instant::now();
        cancel.store(true, Ordering::Relaxed);
        assert!(matches!(job.join().unwrap(), Err(FetchError::Cancelled)));
        assert!(cancelled_at.elapsed() < Duration::from_secs(1));
    });
}
