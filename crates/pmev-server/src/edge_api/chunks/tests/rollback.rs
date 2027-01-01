use super::*;

#[test]
fn a_chunk_in_flight_cannot_cross_the_stall_deadline() {
    let dir = tempfile::tempdir().unwrap();
    let start = Instant::now();
    let chunks = Chunks::open(dir.path().join("c"), u64::MAX, STALL, start).unwrap();
    let kproof = report('a');
    let at = |ms| start + Duration::from_millis(ms);
    // A sample taken before waiting for the lock could admit a late chunk.
    let locked_at = |ms| {
        assert!(chunks.state.try_lock().is_err());
        at(ms)
    };
    chunks.check_stall_at("a", start).unwrap();
    chunks
        .begin("a", sender("w"), &kproof, || locked_at(0), |_| true)
        .unwrap();
    chunks.check_stall_at("a", at(99)).unwrap();
    assert_eq!(chunks.remaining_ms_with("a", || locked_at(99)), Some(1));
    let pending = part(dir.path(), b"x");

    // UTC rolls back from 1000 to 900. Compare the former wall-clock
    // calculation with the actual renewal budget at the same sample.
    let old_left = (1_000 + STALL.as_millis()).saturating_sub(900);
    let left = chunks.time_left_ms("a", at(100));
    assert_eq!((old_left, left), (200, Some(0)));
    assert_eq!(
        chunks.put("a", &kproof, 2, pending, || locked_at(100)),
        Err(EdgeError::STALE)
    );
    assert!(!chunks.path("a", 2).exists());
    for ms in [100, 101] {
        chunks.excuse("a", || locked_at(ms));
        assert_eq!(chunks.check_stall_at("a", at(ms)), Err(EdgeError::STALE));
        assert_eq!(chunks.time_left_ms("a", at(ms)), Some(0));
    }
    let late = chunks.assemble_with_clock("a", &kproof, dir.path(), || locked_at(101));
    assert_eq!(late.err(), Some(EdgeError::STALE));
}

#[test]
fn a_stalled_upload_keeps_its_original_files_until_restart() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("c");
    let start = Instant::now();
    let at = |ms| start + Duration::from_millis(ms);
    let chunks = Chunks::open(root.clone(), u64::MAX, STALL, start).unwrap();
    let kproof = report('a');
    let begin =
        |proof: &KproofReport, ms| chunks.begin("a", sender("w"), proof, || at(ms), |_| true);
    let put = |bytes: &[u8], ms| chunks.put("a", &kproof, 2, part(dir.path(), bytes), || at(ms));
    begin(&kproof, 0).unwrap();
    assert_eq!(put(b"x", 99).unwrap(), [0, 1]);
    assert_eq!(put(b"y", 198).unwrap(), [0, 1]);
    assert_eq!(chunks.time_left_ms("a", at(198)), Some(1));
    assert_eq!(begin(&kproof, 199), Err(EdgeError::STALE));
    assert_eq!(begin(&report('b'), 200), Err(EdgeError::STALE));
    assert_eq!(put(b"z", 200), Err(EdgeError::STALE));
    assert_eq!(fs::read(chunks.path("a", 2)).unwrap(), b"y");
    assert_eq!(chunks.time_left_ms("a", at(200)), Some(0));
    drop(chunks);

    // Downtime does not count. The original announcement and its chunk survived.
    let again = Chunks::open(root, u64::MAX, STALL, at(5_000)).unwrap();
    let missing = again
        .begin("a", sender("w"), &kproof, || at(5_099), |_| true)
        .unwrap();
    assert_eq!(missing, [0, 1]);
    assert_eq!(again.time_left_ms("a", at(5_099)), Some(1));
}

#[test]
fn a_bad_join_drops_files_but_not_the_stall_deadline() {
    let dir = tempfile::tempdir().unwrap();
    let start = Instant::now();
    let at = |ms| start + Duration::from_millis(ms);
    let chunks = Chunks::open(dir.path().join("c"), u64::MAX, STALL, start).unwrap();
    let kproof = report('a');
    let begin = |ms| chunks.begin("a", sender("w"), &kproof, || at(ms), |_| true);
    begin(0).unwrap();
    for index in 0..kproof.chunk_count() {
        let block = part(dir.path(), b"");
        block
            .file
            .as_file()
            .set_len(kproof.chunk_len(index).unwrap())
            .unwrap();
        chunks.put("a", &kproof, index, block, || start).unwrap();
    }
    let failed = chunks.assemble_with_clock("a", &kproof, dir.path(), || at(99));
    assert_eq!(failed.err(), Some(EdgeError::INVALID));
    assert!(!chunks.dir.join("a").exists());
    chunks.sweep(|_| true);
    assert_eq!(chunks.time_left_ms("a", at(99)), Some(1));
    assert_eq!(begin(100), Err(EdgeError::STALE));
    assert!(!chunks.dir.join("a").exists());
}

#[test]
fn only_a_timely_disk_failure_gives_the_sender_another_window() {
    let dir = tempfile::tempdir().unwrap();
    let start = Instant::now();
    let at = |ms| start + Duration::from_millis(ms);
    let chunks = Chunks::open(dir.path().join("c"), u64::MAX, STALL, start).unwrap();
    let kproof = report('a');
    chunks
        .begin("a", sender("w"), &kproof, || start, |_| true)
        .unwrap();
    // A file cannot replace a directory, even when running as root.
    fs::create_dir(chunks.path("a", 2)).unwrap();
    let put = |ms| chunks.put("a", &kproof, 2, part(dir.path(), b"x"), || at(ms));
    assert!(is_busy(put(99)));
    assert_eq!(chunks.time_left_ms("a", at(198)), Some(1));
    assert_eq!(put(199), Err(EdgeError::STALE));
    assert_eq!(chunks.time_left_ms("a", at(199)), Some(0));
}
