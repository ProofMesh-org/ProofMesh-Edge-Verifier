#[cfg(target_os = "linux")]
thread_local! {
    pub(super) static DIR_SYNCS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(target_os = "linux")]
#[test]
fn installer_syncs_every_rename_in_bounded_batches_and_on_error() {
    let (dir, cas) = store(4096);
    let before = DIR_SYNCS.get();
    let syncs = || DIR_SYNCS.get() - before;
    let batch = ObjectWriter::DIR_BATCH;
    let count = batch * 2 + 1;
    let install = || -> Result<(), StoreError> {
        let mut writer = cas.writer();
        for i in 1..=count {
            let data = i.to_le_bytes();
            let hash = blake3::hash(&data);
            let pin = writer.put_bytes(hash, &data)?;
            assert_eq!(fs::read(pin.path())?, data);
            assert!(fs::metadata(pin.path())?.permissions().readonly());
            // 命中同一个对象不会新增改名，也不应额外同步目录。
            assert!(pin.same_file(&writer.put_bytes(hash, &data)?));
            assert_eq!(syncs(), (i / batch) * batch);
        }
        writer.put_bytes(blake3::hash(b"right"), b"wrong")?;
        Ok(())
    };
    assert!(matches!(install(), Err(StoreError::HashMismatch)));
    assert_eq!(syncs(), count);
    assert_eq!(files_in(&cas.root().join(TMP_DIR)), 0);
    assert_eq!(cas.usage().objects, count);
    drop(cas);
    let cas = LocalStore::open(dir.path().join("cas"), 4096).unwrap();
    for i in 1..=count {
        assert!(cas.scrub(&blake3::hash(&i.to_le_bytes())).unwrap());
    }
    // 单件发布必须在调用返回前完成目录同步。
    let pin = put(&cas, b"standalone");
    assert_eq!(syncs(), count + 1);
    drop(pin);
    assert_eq!(syncs(), count + 1);
}

#[cfg(target_os = "linux")]
#[test]
fn installer_syncs_distinct_objects_in_the_same_shard() {
    let objects: Vec<_> = (0..=u16::MAX)
        .map(u16::to_le_bytes)
        .filter(|data| blake3::hash(data).as_bytes()[0] == 0)
        .take(17)
        .collect();
    for count in [15, 16, 17] {
        let (_dir, cas) = store(4096);
        let before = DIR_SYNCS.get();
        let mut writer = cas.writer();
        for data in &objects[..count] {
            writer.put_bytes(blake3::hash(data), data).unwrap();
        }
        assert_eq!(files_in(&cas.root().join("00")), count);
        assert_eq!(DIR_SYNCS.get() - before, count / 16 * 16);
        drop(writer);
        assert_eq!(DIR_SYNCS.get() - before, count);
    }
}

#[cfg(target_os = "linux")]
#[test]
fn installer_continues_after_a_shard_disappears() {
    let (dir, cas) = store(4096);
    let before = DIR_SYNCS.get();
    let mut writer = cas.writer();
    let [first, middle, last] =
        [b"a", b"b", b"c"].map(|data| writer.put_bytes(blake3::hash(data), data).unwrap().path());
    assert_ne!(first.parent(), last.parent());
    fs::rename(middle.parent().unwrap(), dir.path().join("moved")).unwrap();
    assert!(first.exists() && last.exists());
    assert_eq!(DIR_SYNCS.get(), before);
    drop(writer);
    assert_eq!(DIR_SYNCS.get() - before, 2);
}

#[cfg(target_os = "linux")]
#[test]
fn sync_dir_counts_only_real_directories() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("file");
    let link = dir.path().join("link");
    fs::write(&file, b"").unwrap();
    std::os::unix::fs::symlink(dir.path(), &link).unwrap();
    let before = DIR_SYNCS.get();
    assert!(sync_dir(&file).is_err());
    assert!(sync_dir(&link).is_err());
    assert_eq!(DIR_SYNCS.get(), before);
    sync_dir(dir.path()).unwrap();
    assert_eq!(DIR_SYNCS.get() - before, 1);
}

#[test]
fn streamed_object_has_bounded_reads_exact_length_and_atomic_publication() {
    struct CountReads<'a>(&'a [u8], usize);
    impl Read for CountReads<'_> {
        fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
            assert!(bytes.len() <= 128 * 1024);
            self.1 += 1;
            self.0.read(bytes)
        }
    }
    let raw = sample(7, (1 << 20) + 7);
    let len = raw.len() as u64;
    let hash = blake3::hash(&raw);
    let (_, other) = raw.split_at(1);
    let (_dir, cas) = store(len);
    for bytes in [other, &sample(9, raw.len()), &sample(7, raw.len() + 1)] {
        assert!(cas.get_or_put_reader(hash, len, bytes).is_err());
        assert!(!cas.contains(&hash));
        assert_eq!(cas.usage().used, 0);
        assert_eq!(files_in(&cas.root().join(TMP_DIR)), 0);
    }
    let mut reads = CountReads(&raw, 0);
    let pin = cas.get_or_put_reader(hash, len, &mut reads).unwrap();
    assert!(reads.1 > 8);
    assert_eq!(fs::read(pin.path()).unwrap(), raw);
    assert_eq!(cas.usage().used, len);
    let second = cas.get_or_put_reader(hash, len, io::empty()).unwrap();
    assert_eq!(second.path(), pin.path());
    assert!(matches!(
        cas.get_or_put_reader(hash, len + 1, io::empty()),
        Err(StoreError::HashMismatch)
    ));
    assert_eq!(cas.shrink_to(0), len);
    drop((pin, second));
    assert_eq!(cas.shrink_to(0), 0);
}

#[test]
fn streamed_object_reserves_before_reading_and_rolls_back_on_io_error() {
    struct Fail(bool);
    impl Read for Fail {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            self.0 = true;
            Err(io::Error::other("test read failed"))
        }
    }
    let (_dir, cas) = store(3);
    let hash = blake3::hash(b"abc");
    let mut reader = Fail(false);
    assert!(matches!(
        cas.get_or_put_reader(hash, 4, &mut reader),
        Err(StoreError::CapacityExceeded { .. })
    ));
    assert!(!reader.0);
    assert!(matches!(
        cas.get_or_put_reader(hash, 3, &mut reader),
        Err(StoreError::Io(_))
    ));
    assert!(reader.0);
    assert_eq!(cas.usage().used, 0);
    assert_eq!(files_in(&cas.root().join(TMP_DIR)), 0);
    assert_eq!(put(&cas, b"abc").hash(), hash);
}

#[test]
fn objects_are_read_only_and_named_by_hash() {
    let (_dir, store) = store(1 << 20);
    let data = sample(1, 5000);
    let pinned = put(&store, &data);
    let hex = blake3::hash(&data).to_hex();
    assert_eq!(pinned.relative_path(), format!("{}/{hex}", &hex[..2]));
    assert_eq!(pinned.path(), store.root().join(pinned.relative_path()));
    assert_eq!(fs::read(pinned.path()).unwrap(), data);
    assert!(fs::metadata(pinned.path())
        .unwrap()
        .permissions()
        .readonly());
    assert!(OpenOptions::new().write(true).open(pinned.path()).is_err());
    assert_eq!(files_in(&store.root().join(TMP_DIR)), 0);
}

#[test]
fn hashes_run_from_most_to_least_recently_used() {
    let (dir, store) = store(1 << 20);
    let hashes: Vec<_> = (0..5).map(|n| put(&store, &sample(n, 10)).hash()).collect();
    let order = |indexes: [usize; 5]| indexes.map(|index| hashes[index]).to_vec();
    assert_eq!(store.hashes(), order([4, 3, 2, 1, 0]));
    store.get(&hashes[1]).unwrap();
    assert_eq!(store.hashes(), order([1, 4, 3, 2, 0]));
    assert_eq!(store.hashes(), store.hashes());
    drop(store);
    let store = LocalStore::open(dir.path().join("cas"), 1 << 20).unwrap();
    assert_eq!(store.hashes().len(), 5);
}

#[test]
fn cached_packs_are_listed_without_trusting_them() {
    let fixture = crate::packfile::testing::Fixture::new();
    let manifest = &fixture.pack.manifest;
    let (dir, store) = store(1 << 20);
    assert!(store.cached_pack_roots().is_empty());
    assert_eq!(store.pack_files(&manifest.lcas_root), None);

    let garbage = blake3::hash(b"garbage");
    let renamed = blake3::hash(b"renamed");
    let signed = fixture.signed_toc();
    store.cache_manifest(&manifest.lcas_root, &signed).unwrap();
    store.cache_manifest(&renamed, &signed).unwrap();
    store.cache_manifest(&garbage, b"garbage").unwrap();
    fs::write(store.root().join(MANIFEST_DIR).join("x.ltoc"), b"").unwrap();
    drop(store);
    let store = LocalStore::open(dir.path().join("cas"), 1 << 20).unwrap();
    let mut roots = vec![manifest.lcas_root, renamed, garbage];
    roots.sort_unstable_by_key(|root| *root.as_bytes());
    assert_eq!(store.cached_pack_roots(), roots);

    let files = store.pack_files(&manifest.lcas_root).unwrap();
    let listed = manifest.modules.iter().flat_map(|m| &m.files);
    let expected: std::collections::HashSet<_> = listed.map(|file| file.hash).collect();
    assert_eq!(files.len(), expected.len());
    assert!(files.iter().all(|hash| expected.contains(hash)));
    assert_eq!(store.pack_files(&garbage), None);
    assert_eq!(store.pack_files(&renamed), None);
}

#[test]
fn wrong_content_never_reaches_disk() {
    let (_dir, store) = store(1 << 20);
    let mut data = sample(1, 5000);
    let hash = blake3::hash(&data);
    data[17] ^= 1;
    assert!(matches!(
        store.put_bytes(hash, &data),
        Err(StoreError::HashMismatch)
    ));
    assert!(!store.contains(&hash));
    assert_eq!(store.usage().used, 0);
    assert_eq!(files_in(&store.root().join(TMP_DIR)), 0);
}

#[test]
fn eviction_is_lru_and_spares_pinned_objects() {
    let (_dir, store) = store(3000);
    let [a, b, c, d] = [1, 2, 3, 4].map(|seed| sample(seed, 1000));
    let pinned_a = put(&store, &a);
    drop(put(&store, &b));
    drop(put(&store, &c));
    // 重新使用 b，于是 c 成为最久未用且未固定的对象。
    drop(store.get(&blake3::hash(&b)).unwrap());
    drop(put(&store, &d));
    assert!(pinned_a.path().exists());
    assert!(store.contains(&blake3::hash(&b)));
    assert!(!store.contains(&blake3::hash(&c)));
    assert!(store.contains(&blake3::hash(&d)));
    assert_eq!(store.usage().used, 3000);
}

#[test]
fn infeasible_request_evicts_nothing() {
    let (_dir, store) = store(3000);
    let pinned = put(&store, &sample(1, 1500));
    let small = sample(2, 1000);
    drop(put(&store, &small));
    for len in [1501, 3001] {
        let big = sample(3, len);
        let result = store.put_bytes(blake3::hash(&big), &big);
        assert!(matches!(result, Err(StoreError::CapacityExceeded { .. })));
        assert!(store.contains(&blake3::hash(&small)));
        assert_eq!(store.usage().used, 2500);
    }
    drop(pinned);
    drop(put(&store, &sample(3, 3000)));
    assert_eq!(store.usage().objects, 1);
}

#[test]
fn shrink_keeps_pinned_objects() {
    let (_dir, store) = store(10_000);
    let pinned = put(&store, &sample(1, 1000));
    drop(put(&store, &sample(2, 1000)));
    assert_eq!(store.shrink_to(0), 1000);
    assert!(pinned.path().exists());
    drop(pinned);
    assert_eq!(store.shrink_to(0), 0);
}

#[test]
fn truncated_or_missing_file_is_dropped_from_the_index() {
    let (_dir, store) = store(1 << 20);
    let data = sample(1, 5000);
    let hash = blake3::hash(&data);
    let stale = put(&store, &data);
    remove(&stale.path()).unwrap();
    assert!(store.get(&hash).is_none());
    assert_eq!(store.usage().used, 0);
    // 旧句柄释放时不得影响重新放入的对象。
    let fresh = put(&store, &data);
    drop(stale);
    assert_eq!(store.shrink_to(0), 5000);
    assert!(fresh.path().exists());
}

#[test]
fn reopen_rebuilds_index_and_rejects_modified_files() {
    let dir = tempfile::tempdir().unwrap();
    let [good, bad] = [1, 2].map(|seed| sample(seed, 5000));
    let store = LocalStore::open(dir.path(), 1 << 20).unwrap();
    drop(put(&store, &good));
    let bad_path = put(&store, &bad).path();
    assert!(matches!(
        LocalStore::open(dir.path(), 1),
        Err(StoreError::Locked)
    ));
    fs::write(dir.path().join(TMP_DIR).join("left-over"), b"x").unwrap();
    drop(store);
    remove(&bad_path).unwrap();
    fs::write(&bad_path, sample(9, 5000)).unwrap();
    fs::write(dir.path().join("ab"), b"not a directory").unwrap();

    let store = LocalStore::open(dir.path(), 1 << 20).unwrap();
    assert_eq!(store.hashes(), [blake3::hash(&good)]);
    assert_eq!(store.usage().used, 5000);
    assert!(!bad_path.exists());
    assert_eq!(files_in(&dir.path().join(TMP_DIR)), 0);
    drop(store);
    let store = LocalStore::open(dir.path(), 4999).unwrap();
    assert_eq!(store.usage().used, 0);
}

#[test]
fn scrub_removes_silently_corrupted_objects() {
    let (_dir, store) = store(1 << 20);
    let data = sample(1, 5000);
    let hash = blake3::hash(&data);
    let path = put(&store, &data).path();
    assert!(store.scrub(&hash).unwrap());
    // 长度与只读位都不变，Linux 也可能先在 get 时发现身份变化。
    remove(&path).unwrap();
    fs::write(&path, sample(2, 5000)).unwrap();
    set_read_only(&path).unwrap();
    assert!(store.contains(&hash));
    assert!(!store.scrub(&hash).unwrap());
    assert!(!store.contains(&hash));
    assert!(!path.exists());
}

#[cfg(unix)]
#[test]
fn metadata_writes_do_not_follow_preexisting_links() {
    let (dir, store) = store(1 << 20);
    let hash = blake3::hash(b"pack");
    let unrelated = dir.path().join("unrelated");
    fs::write(&unrelated, b"unchanged").unwrap();
    for temp in ["1.ltoc", "2.obao"] {
        std::os::unix::fs::symlink(&unrelated, store.root().join(TMP_DIR).join(temp)).unwrap();
    }
    assert!(store.cache_manifest(&hash, b"manifest").is_err());
    assert!(store.cache_outboard(&hash, b"tree").is_err());
    assert_eq!(fs::read(&unrelated).unwrap(), b"unchanged");
}

#[test]
fn reopened_readonly_object_is_verified_before_a_cache_hit() {
    let (dir, store) = store(1 << 20);
    let data = sample(1, GROUP_LEN);
    let outboard = Outboard::create(&data).unwrap();
    let path = put(&store, &data).path();
    drop(store);
    remove(&path).unwrap();
    fs::write(&path, sample(2, data.len())).unwrap();
    set_read_only(&path).unwrap();
    let store = LocalStore::open(dir.path().join("cas"), 1 << 20).unwrap();
    let download = partial(&store, &outboard);
    assert_eq!(download.position(), 0);
    assert!(!store.contains(&outboard.root()));
    assert!(!path.exists());
}

#[test]
fn concurrent_puts_keep_accounting_consistent() {
    let (_dir, store) = store(1 << 20);
    let data: Vec<_> = (0..4).map(|seed| sample(seed, 3000)).collect();
    std::thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| {
                for data in &data {
                    let pinned = put(&store, data);
                    assert_eq!(&fs::read(pinned.path()).unwrap(), data);
                }
            });
        }
    });
    assert_eq!(store.usage().objects, 4);
    assert_eq!(store.usage().used, 12_000);
    assert_eq!(files_in(&store.root().join(TMP_DIR)), 0);
    assert_eq!(store.shrink_to(0), 0);
}

#[cfg(unix)]
#[test]
fn hard_linked_objects_and_symlinked_prefixes_are_respected() {
    let (dir, store) = store(1 << 20);
    let linked = put(&store, &sample(1, 1000));
    fs::hard_link(linked.path(), dir.path().join("workspace")).unwrap();
    drop(linked);
    drop(put(&store, &sample(2, 1000)));
    assert_eq!(store.shrink_to(0), 1000);

    let data = sample(3, 1000);
    let hash = blake3::hash(&data);
    let prefix = store.0.object_path(&hash);
    let prefix = prefix.parent().unwrap();
    let _ = fs::remove_dir(prefix);
    std::os::unix::fs::symlink(dir.path(), prefix).unwrap();
    assert!(matches!(
        store.put_bytes(hash, &data),
        Err(StoreError::UnsafeLayout(_))
    ));
    assert_eq!(store.usage().used, 1000);
}
