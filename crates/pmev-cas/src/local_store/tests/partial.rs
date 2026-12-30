#[test]
fn partial_download_resumes_after_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let data = sample(1, GROUP_LEN * 3 + 100);
    let outboard = Outboard::create(&data).unwrap();
    let store = LocalStore::open(dir.path(), 1 << 20).unwrap();
    let mut first = partial(&store, &outboard);
    assert_eq!(store.usage().used, data.len() as u64);
    append(&mut first, &outboard, &data, 2);
    assert!(matches!(
        store.begin_partial(&outboard),
        Err(StoreError::Busy)
    ));
    assert!(!store.contains(&outboard.root()));
    drop(first);
    assert_eq!(store.usage().used, 2 * GROUP_LEN as u64);
    drop(store);

    let store = LocalStore::open(dir.path(), 1 << 20).unwrap();
    let mut second = partial(&store, &outboard);
    assert_eq!(second.position(), 2 * GROUP_LEN as u64);
    append(&mut second, &outboard, &data, 2);
    let pinned = second.commit().unwrap();
    assert_eq!(fs::read(pinned.path()).unwrap(), data);
    assert!(fs::metadata(pinned.path())
        .unwrap()
        .permissions()
        .readonly());
    assert_eq!(store.usage().used, data.len() as u64);
    assert_eq!(files_in(&dir.path().join(PARTIAL_DIR)), 0);
    assert!(matches!(
        store.begin_partial(&outboard),
        Ok(Begin::Cached(_))
    ));
}

#[test]
fn tampered_partial_is_cut_back_to_the_last_good_group() {
    let (_dir, store) = store(1 << 20);
    let data = sample(1, GROUP_LEN * 4);
    let outboard = Outboard::create(&data).unwrap();
    let mut first = partial(&store, &outboard);
    append(&mut first, &outboard, &data, 3);
    let path = first.path();
    drop(first);
    let mut bytes = fs::read(&path).unwrap();
    bytes[GROUP_LEN + 5] ^= 1;
    fs::write(&path, bytes).unwrap();
    let second = partial(&store, &outboard);
    assert_eq!(second.position(), GROUP_LEN as u64);
    assert_eq!(fs::metadata(&path).unwrap().len(), GROUP_LEN as u64);
}

#[test]
fn changed_prefix_cannot_be_published_even_after_all_groups_arrive() {
    let (_dir, store) = store(1 << 20);
    let data = sample(1, GROUP_LEN * 3);
    let outboard = Outboard::create(&data).unwrap();
    let mut first = partial(&store, &outboard);
    append(&mut first, &outboard, &data, 3);
    let mut other = OpenOptions::new().write(true).open(first.path()).unwrap();
    other.seek(SeekFrom::Start(GROUP_LEN as u64)).unwrap();
    other.write_all(&[data[GROUP_LEN] ^ 1]).unwrap();
    drop(other);
    assert!(matches!(first.commit(), Err(StoreError::HashMismatch)));
    assert!(!store.contains(&outboard.root()));
    let mut resumed = partial(&store, &outboard);
    assert_eq!(resumed.position(), GROUP_LEN as u64);
    append(&mut resumed, &outboard, &data, 2);
    assert_eq!(fs::read(resumed.commit().unwrap().path()).unwrap(), data);
}

#[cfg(unix)]
#[test]
fn resuming_a_hard_link_never_truncates_the_other_file() {
    let (dir, store) = store(1 << 20);
    let data = sample(1, GROUP_LEN * 2);
    let outboard = Outboard::create(&data).unwrap();
    let unrelated = dir.path().join("unrelated");
    fs::write(&unrelated, b"unchanged").unwrap();
    fs::hard_link(&unrelated, store.0.partial_path(&outboard.root())).unwrap();
    let mut download = partial(&store, &outboard);
    append(&mut download, &outboard, &data, 2);
    download.commit().unwrap();
    assert_eq!(fs::read(unrelated).unwrap(), b"unchanged");
}

#[cfg(unix)]
#[test]
fn partial_path_replacement_cannot_publish_or_chmod_an_unrelated_file() {
    let (dir, store) = store(1 << 20);
    let data = sample(1, GROUP_LEN);
    let outboard = Outboard::create(&data).unwrap();
    let mut download = partial(&store, &outboard);
    append(&mut download, &outboard, &data, 1);
    let unrelated = dir.path().join("unrelated");
    fs::write(&unrelated, b"unchanged").unwrap();
    remove(&download.path()).unwrap();
    std::os::unix::fs::symlink(&unrelated, download.path()).unwrap();
    assert!(matches!(
        download.commit(),
        Err(StoreError::UnsafeLayout(_))
    ));
    assert!(!store.contains(&outboard.root()));
    assert!(!fs::metadata(&unrelated).unwrap().permissions().readonly());
    assert_eq!(fs::read(&unrelated).unwrap(), b"unchanged");
}

#[test]
fn partial_rejects_foreign_out_of_order_and_incomplete_data() {
    let (_dir, store) = store(1 << 20);
    let data = sample(1, GROUP_LEN * 2);
    let outboard = Outboard::create(&data).unwrap();
    let other = sample(2, GROUP_LEN * 2);
    let other_outboard = Outboard::create(&other).unwrap();
    let mut partial = partial(&store, &outboard);
    let foreign = other_outboard.verify_group(0, &other[..GROUP_LEN]).unwrap();
    assert!(matches!(
        partial.append(&foreign),
        Err(StoreError::WrongObject)
    ));
    let second = outboard
        .verify_group(GROUP_LEN as u64, &data[GROUP_LEN..])
        .unwrap();
    assert!(matches!(
        partial.append(&second),
        Err(StoreError::OutOfOrder {
            expected: 0,
            got: 16384
        })
    ));
    assert!(matches!(
        partial.commit(),
        Err(StoreError::Incomplete {
            have: 0,
            need: 32768
        })
    ));
    // 一个字节都没写进去的半成品不留痕迹。
    assert_eq!(store.usage().used, 0);
    assert_eq!(files_in(&store.root().join(PARTIAL_DIR)), 0);
}

#[test]
fn idle_partials_are_evicted_before_objects() {
    let capacity = 4 * GROUP_LEN as u64;
    let (_dir, store) = store(capacity);
    let data = sample(1, GROUP_LEN * 2);
    let outboard = Outboard::create(&data).unwrap();
    let mut idle = partial(&store, &outboard);
    append(&mut idle, &outboard, &data, 1);
    drop(idle);
    let kept = sample(2, GROUP_LEN);
    drop(put(&store, &kept));
    drop(put(&store, &sample(3, GROUP_LEN * 3)));
    assert!(store.contains(&blake3::hash(&kept)));
    assert_eq!(store.usage().used, capacity);
    assert_eq!(files_in(&store.root().join(PARTIAL_DIR)), 0);
}
