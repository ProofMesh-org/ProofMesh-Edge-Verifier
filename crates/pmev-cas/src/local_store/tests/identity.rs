#[cfg(target_os = "linux")]
#[test]
fn pinned_link_identity_tracks_the_store_generation() {
    let (dir, store) = store(1024);
    let hash = put(&store, b"data").hash();
    let first = store.get(&hash).unwrap();
    let link = dir.path().join("held");
    fs::hard_link(first.path(), &link).unwrap();
    assert!(first.same_file(&store.get(&hash).unwrap()));
    assert!(first.matches_link(&fs::symlink_metadata(&link).unwrap()));
    fs::remove_file(first.path()).unwrap();
    assert!(store.get(&hash).is_none());
    drop(put(&store, b"data"));
    let second = store.get(&hash).unwrap();
    assert!(!first.same_file(&second));
    assert!(!second.matches_link(&fs::symlink_metadata(&link).unwrap()));
    drop(first);
    assert_eq!(store.shrink_to(0), 4);
}

#[cfg(target_os = "linux")]
fn replace_read_only(path: &Path, bytes: &[u8]) {
    // 先建新文件再改名，保证 inode 不同，长度、只读位和 mtime 均相同。
    let original = fs::metadata(path).unwrap();
    assert_eq!(original.len(), bytes.len() as u64);
    let next = path.with_extension("replacement");
    let mut file = File::create_new(&next).unwrap();
    file.write_all(bytes).unwrap();
    file.set_modified(original.modified().unwrap()).unwrap();
    drop(file);
    set_read_only(&next).unwrap();
    fs::rename(next, path).unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn same_length_replacement_is_rejected_without_a_live_pin() {
    let (_dir, store) = store(4);
    let hash = blake3::hash(b"data");
    let path = put(&store, b"data").path();
    // 首次 get 前就发生替换，不得把替换物作为这一代的身份基线。
    replace_read_only(&path, b"oops");
    assert!(store.get(&hash).is_none());
    assert_eq!(store.usage().used, 0);
    assert!(!path.exists());

    drop(put(&store, b"data"));
    let link = path.with_extension("workspace");
    fs::hard_link(store.get(&hash).unwrap().path(), &link).unwrap();
    fs::remove_file(link).unwrap();
    // 旧版工作区、旧 pin 都已释放，再次替换也应检出。
    replace_read_only(&path, b"oops");
    std::thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| assert!(store.get(&hash).is_none()));
        }
    });
    assert!(!store.contains(&hash));
    assert_eq!(store.usage().used, 0);
    let rebuilt = put(&store, b"data");
    assert_eq!(fs::read(rebuilt.path()).unwrap().as_slice(), b"data");
}

#[cfg(target_os = "linux")]
#[test]
fn scan_records_identity_before_the_first_pin_and_put_repairs_a_replacement() {
    let (dir, store) = store(4);
    let path = put(&store, b"data").path();
    drop(store);
    let store = LocalStore::open(dir.path().join("cas"), 4).unwrap();
    replace_read_only(&path, b"oops");
    // put_bytes 的已存在分支也必须检查身份，不能丢掉刚校验过的正确内容。
    let rebuilt = put(&store, b"data");
    assert_eq!(fs::read(rebuilt.path()).unwrap().as_slice(), b"data");
    assert_eq!(store.usage().used, 4);
    assert!(store.scrub(&rebuilt.hash()).unwrap());
}

#[cfg(target_os = "linux")]
#[test]
fn concurrent_old_pins_cannot_read_or_unpin_a_rebuilt_generation() {
    let (_dir, store) = store(4);
    let published = put(&store, b"data");
    let hash = published.hash();
    let old: Vec<_> = (0..8).map(|_| store.get(&hash).unwrap()).collect();
    replace_read_only(&published.path(), b"oops");
    assert!(published.open().is_err());
    assert!(store.get(&hash).is_none());
    drop(put(&store, b"data"));
    let fresh = store.get(&hash).unwrap();
    std::thread::scope(|scope| {
        let store = &store;
        let fresh = &fresh;
        for stale in old {
            scope.spawn(move || {
                assert!(!stale.same_file(fresh));
                assert!(stale.open().is_err());
                drop(stale);
                assert!(store.get(&hash).unwrap().same_file(fresh));
            });
        }
    });
    drop(published);
    assert_eq!(store.shrink_to(0), 4);
    assert!(fresh.open().is_ok());
    drop(fresh);
    assert_eq!(store.shrink_to(0), 0);
}

#[cfg(target_os = "linux")]
#[test]
fn partial_commit_records_identity_and_changed_mtime_invalidates_the_object() {
    let (_dir, store) = store(4);
    let data = b"data";
    let outboard = Outboard::create(data).unwrap();
    let mut first = partial(&store, &outboard);
    append(&mut first, &outboard, data, 1);
    let path = first.commit().unwrap().path();
    replace_read_only(&path, b"oops");
    let mut next = partial(&store, &outboard);
    append(&mut next, &outboard, data, 1);
    let valid = next.commit().unwrap();
    assert_eq!(fs::read(valid.path()).unwrap().as_slice(), data);
    File::open(&path)
        .unwrap()
        .set_modified(SystemTime::UNIX_EPOCH)
        .unwrap();
    assert!(store.get(&outboard.root()).is_none());
    assert_eq!(store.usage().used, 0);
}

#[cfg(target_os = "linux")]
#[test]
fn partial_commit_refuses_a_replaced_staging_file() {
    let (_dir, store) = store(4);
    let outboard = Outboard::create(b"data").unwrap();
    let mut pending = partial(&store, &outboard);
    append(&mut pending, &outboard, b"data", 1);
    replace_read_only(&pending.path(), b"oops");
    assert!(matches!(pending.commit(), Err(StoreError::HashMismatch)));
    assert!(!store.contains(&outboard.root()));
    let retry = partial(&store, &outboard);
    assert_eq!(retry.position(), 0);
    drop(retry);
    assert_eq!(store.usage().used, 0);
}

#[cfg(target_os = "linux")]
#[test]
fn invalidating_a_replaced_shard_preserves_the_external_file() {
    let (dir, store) = store(4);
    let pin = put(&store, b"data");
    let path = pin.path();
    let shard = path.parent().unwrap();
    fs::rename(shard, dir.path().join("original")).unwrap();
    let foreign = dir.path().join("foreign");
    fs::create_dir(&foreign).unwrap();
    let external = foreign.join(path.file_name().unwrap());
    fs::write(&external, b"oops").unwrap();
    set_read_only(&external).unwrap();
    std::os::unix::fs::symlink(&foreign, shard).unwrap();
    assert!(store.get(&pin.hash()).is_none());
    assert_eq!(fs::read(external).unwrap().as_slice(), b"oops");
}

#[cfg(target_os = "linux")]
#[test]
fn rechecking_a_cached_pin_preserves_lru_and_invalidates_only_its_generation() {
    let (dir, store) = store(16);
    let old = put(&store, b"data");
    let other = put(&store, b"next").hash();
    let link = dir.path().join("workspace");
    fs::hard_link(old.path(), &link).unwrap();
    assert!(old.is_current());
    assert!(old.matches_link(&fs::symlink_metadata(&link).unwrap()));
    assert_eq!(store.hashes(), [other, old.hash()]);

    // 旧硬链接仍然正确，CAS 正式文件却已被替换。两者必须分别检查。
    replace_read_only(&old.path(), b"oops");
    assert!(old.matches_link(&fs::symlink_metadata(&link).unwrap()));
    assert!(!old.is_current());
    assert_eq!(store.hashes(), [other]);
    assert_eq!(store.usage().used, 4);

    let rebuilt = put(&store, b"data");
    assert!(!old.is_current());
    assert!(rebuilt.is_current());
    assert!(!rebuilt.matches_link(&fs::symlink_metadata(&link).unwrap()));
    assert!(rebuilt.same_file(&store.get(&old.hash()).unwrap()));
    assert_eq!(store.hashes(), [old.hash(), other]);
    drop(old);
    assert_eq!(store.shrink_to(0), 4);
}
