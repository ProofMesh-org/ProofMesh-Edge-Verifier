#[test]
fn write_slots_are_bounded_shared_cancellable_and_released() {
    let budget = SlotBudget::new();
    let cancel = AtomicBool::new(false);
    let one = budget.acquire(1, false, &cancel).unwrap();
    let rest = budget.acquire(usize::MAX, false, &cancel).unwrap();
    assert_eq!(one.count + rest.count, MAX_SLOTS);
    cancel.store(true, Ordering::Relaxed);
    assert!(matches!(
        budget.acquire(1, false, &cancel),
        Err(FetchError::Cancelled)
    ));
    drop((one, rest));
    cancel.store(false, Ordering::Relaxed);
    let large = budget.acquire(1, true, &cancel).unwrap();
    assert_eq!(large.count, MAX_SLOTS);
    drop(large);
    assert_eq!(budget.state.lock().unwrap().free, MAX_SLOTS);
}

const SLOT_TIMEOUT: Duration = Duration::from_secs(2);

fn wait_for_queue(budget: &SlotBudget, len: usize) {
    let start = std::time::Instant::now();
    while budget.state.lock().unwrap().waiting.len() < len {
        assert!(start.elapsed() < SLOT_TIMEOUT, "expected {len} waiters");
        std::thread::yield_now();
    }
}

#[test]
fn queued_large_writer_precedes_later_small_writes() {
    let budget = &SlotBudget::new();
    let cancel = &AtomicBool::new(false);
    std::thread::scope(|scope| {
        let held = budget.acquire(1, false, cancel).unwrap();
        let (small, received) = mpsc::channel();
        let large = small.clone();
        scope.spawn(move || large.send(budget.acquire(1, true, cancel)).unwrap());
        wait_for_queue(budget, 1);
        scope.spawn(move || small.send(budget.acquire(1, false, cancel)).unwrap());
        // 尚有三个空位，后到的小件也必须等。
        wait_for_queue(budget, 2);
        drop(held);
        let first = received.recv_timeout(SLOT_TIMEOUT).unwrap().unwrap();
        assert_eq!(first.count, MAX_SLOTS);
        assert!(received.try_recv().is_err());
        drop(first);
        let next = received.recv_timeout(SLOT_TIMEOUT).unwrap().unwrap();
        assert_eq!(next.count, 1);
    });
    assert_eq!(budget.state.lock().unwrap().free, MAX_SLOTS);
}

#[test]
fn range_slots_bound_buffers_and_cancelling_a_waiter_unblocks_the_next() {
    let budget = &SlotBudget::new();
    let active = &AtomicBool::new(false);
    let cancel = &AtomicBool::new(false);
    let limit = 16 * 1024 * 1024;
    assert_eq!(budget.acquire_range(limit + 1, active).unwrap().count, 4);
    std::thread::scope(|scope| {
        let mut held = Vec::new();
        for _ in 0..4 {
            let slot = budget.acquire_range(limit, active).unwrap();
            assert_eq!(slot.count, 1);
            held.push(slot);
        }
        let (large, result) = mpsc::channel();
        scope.spawn(move || large.send(budget.acquire_range(limit + 1, cancel)).unwrap());
        wait_for_queue(budget, 1);
        drop(held.pop());
        let (small, received) = mpsc::channel();
        scope.spawn(move || small.send(budget.acquire_range(limit, active)).unwrap());
        wait_for_queue(budget, 2);
        // 不归还其余三个区间，检查等待中的取消以及队首移除后的唤醒。
        cancel.store(true, Ordering::Relaxed);
        assert!(matches!(
            result.recv_timeout(SLOT_TIMEOUT).unwrap(),
            Err(FetchError::Cancelled)
        ));
        let next = received.recv_timeout(SLOT_TIMEOUT).unwrap().unwrap();
        assert_eq!(next.count, 1);
        assert_eq!(budget.state.lock().unwrap().free, 0);
    });
    assert_eq!(budget.state.lock().unwrap().free, MAX_SLOTS);
}

#[test]
fn large_objects_get_their_own_batch() {
    let fixture = Fixture::new();
    let mut small = fixture.pack.manifest.modules[0].files[0].clone();
    small.raw_len = SMALL_FILE_BYTES;
    let mut large = small.clone();
    large.raw_len += 1;
    let group = |f| Group::new("", std::slice::from_ref(f)).unwrap();
    let files = [&small, &small, &large, &large, &small, &small].map(group);
    let lengths: Vec<_> = write_batches(&files).map(<[_]>::len).collect();
    assert_eq!(lengths, [2, 1, 1, 2]);

    let mut distant = small.clone();
    distant.offset = small.offset + SMALL_FILE_BYTES;
    let files = [&small, &distant].map(group);
    assert_eq!(write_batches(&files).count(), 2);
}

#[test]
fn one_get_serves_rolling_batches_that_share_a_bao_group() {
    let mut fixture = Fixture::new();
    // 大件压缩后不足一组，下一批的开头也在这一组内。
    let first = &mut fixture.modules[0].files[0].1;
    first.truncate(88);
    let base = crate::packfile::BASE_WINDOW.end - 2 * SMALL_FILE_BYTES;
    first[80..88].copy_from_slice(&base.to_le_bytes());
    first.resize(SMALL_FILE_BYTES as usize + 1, 0);
    fixture.pack =
        crate::packfile::testing::build(&fixture.modules, Some(&fixture.dictionary)).unwrap();
    let manifest = &fixture.pack.manifest;
    assert!(manifest.modules[0].files[1].offset < G);
    let (server, pack) = pack_server(&fixture);
    for local in [false, true] {
        let (_dir, store) = store();
        if local {
            store
                .put_bytes(manifest.lcas_root, &fixture.pack.lcas)
                .unwrap();
        }
        let installed = fetcher()
            .install_whole_pack(&pack, &manifest.toolchain, &fixture.trust(), &store)
            .unwrap();
        assert_eq!(installed.len(), manifest.modules.len());
        assert_eq!(server.ranges(), [0..pack.size]);
    }
}

#[test]
fn a_range_pins_each_hash_once_even_with_repeated_requests_and_exact_capacity() {
    let fixture = Fixture::new();
    let (server, pack) = pack_server(&fixture);
    let manifest = fixture
        .trust()
        .open_manifest(&fixture.signed_toc())
        .unwrap();
    let names: Vec<_> = manifest.modules.iter().map(|m| m.name.as_str()).collect();
    let files: Vec<_> = manifest.modules.iter().flat_map(|m| &m.files).collect();
    assert!(files.len() >= MIN_PARALLEL_FILES);
    let total = files.iter().map(|f| f.raw_len).sum();
    let dir = tempfile::tempdir().unwrap();
    let store = LocalStore::open(dir.path(), total).unwrap();
    let source = PackSource {
        lcas_url: &pack.r2_url,
        manifest: &manifest,
        outboard: &fixture.pack.outboard,
        dictionary: Some(&fixture.dictionary),
    };
    let installed = fetcher()
        .install_modules(source, &store, &names.repeat(2))
        .unwrap();
    assert_eq!(installed.len(), 2 * names.len());
    assert_eq!(server.ranges().len(), 1);
    assert_eq!(store.usage().objects, files.len());
    assert_eq!(store.usage().used, total);
    assert_eq!(store.shrink_to(0), total);
    drop(installed);
    assert_eq!(store.shrink_to(0), 0);
}

#[test]
fn range_writers_preserve_the_original_failure_and_leave_no_pins_or_temporaries() {
    let mut fixture = Fixture::new();
    let bad_hash = blake3::hash(b"wrong file digest");
    fixture.pack.manifest.modules[0].files[0].hash = bad_hash;
    let (_server, pack) = pack_server(&fixture);
    let trust = fixture.trust();
    let toolchain = &fixture.pack.manifest.toolchain;
    let (_dir, store) = store();
    let result = fetcher().install_whole_pack(&pack, toolchain, &trust, &store);
    assert!(matches!(
        result,
        Err(FetchError::Pack(PackError::ContentMismatch))
    ));
    assert!(!store.contains(&bad_hash));
    assert_eq!(store.shrink_to(0), 0);
    assert_eq!(
        std::fs::read_dir(store.root().join(".tmp"))
            .unwrap()
            .count(),
        0
    );
}
