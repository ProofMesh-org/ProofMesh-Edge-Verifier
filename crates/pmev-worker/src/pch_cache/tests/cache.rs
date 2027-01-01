#[test]
fn single_flight_prevents_duplicate_builds_and_releases_on_drop() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = PchCacheConfig::new(dir.path().join("pch"));
    cfg.min_hits_to_build = 2;
    let cache = PchCache::open(cfg).unwrap();
    let key = blake3::hash(b"import Lean\n");

    // 第 1 次命中仅计数不构建。
    assert!(matches!(cache.lookup_or_plan(key), PchPlan::Skip));
    assert_eq!(cache.stats().in_flight_count, 0);

    // 第 2 次命中进入 Single-Flight 构建。
    let guard = match cache.lookup_or_plan(key) {
        PchPlan::Build(g) => g,
        _ => panic!("expected Build on 2nd hit"),
    };
    assert_eq!(guard.key(), key);
    assert_eq!(cache.stats().in_flight_count, 1);

    // 并发第 3 次命中不得重复构建。
    assert!(matches!(cache.lookup_or_plan(key), PchPlan::Skip));

    // 放弃构建后守卫 Drop 必须释放 in_flight 占位。
    drop(guard);
    assert_eq!(cache.stats().in_flight_count, 0);
    assert!(matches!(cache.lookup_or_plan(key), PchPlan::Build(_)));
}

#[test]
fn atomic_publish_and_drop_only_lru_eviction_prevent_toctou() {
    let dir = tempfile::tempdir().unwrap();
    let scratch = dir.path().join("scratch");
    fs::create_dir_all(&scratch).unwrap();

    let mut cfg = PchCacheConfig::new(dir.path().join("pch"));
    // 仅允许放得下 1 份 ~700 KiB 快照，确保第 2 份发布触发 LRU 淘汰。
    cfg.max_bytes = MIB;
    cfg.min_hits_to_build = 1;
    let cache = PchCache::open(cfg).unwrap();

    let k1 = blake3::hash(b"header-1");
    let k2 = blake3::hash(b"header-2");

    let g1 = match cache.lookup_or_plan(k1) {
        PchPlan::Build(g) => g,
        _ => panic!("expected Build for k1"),
    };
    fs::write(scratch.join(SNAP_OUTPUT_NAME), vec![b'S'; 700 * 1024]).unwrap();
    fs::write(scratch.join(DEPS_OUTPUT_NAME), b"/opt/lean/Init.olean\n").unwrap();
    // 缺少 deps 报告时必须拒绝发布。
    let bad_rep = ok_report(vec![PathBuf::from(SNAP_OUTPUT_NAME)]);
    assert!(g1.publish_from_scratch(&scratch, &bad_rep).is_err());

    // 完整报告发布成功。
    let g1 = match cache.lookup_or_plan(k1) {
        PchPlan::Build(g) => g,
        _ => panic!("expected Build retry for k1"),
    };
    let good_rep = ok_report(vec![
        PathBuf::from(SNAP_OUTPUT_NAME),
        PathBuf::from(DEPS_OUTPUT_NAME),
    ]);
    let active_h1 = g1.publish_from_scratch(&scratch, &good_rep).unwrap();
    let p1_snap = active_h1.snap_path().to_path_buf();
    let p1_deps = active_h1.deps_path().to_path_buf();
    assert!(p1_snap.is_file() && p1_deps.is_file());
    assert!(active_h1.bytes() > 700 * 1024);

    // 在 active_h1 仍被活跃沙箱持有的同时，发布 k2 挤出 k1。
    let g2 = match cache.lookup_or_plan(k2) {
        PchPlan::Build(g) => g,
        _ => panic!("expected Build for k2"),
    };
    let h2 = g2.publish_from_scratch(&scratch, &good_rep).unwrap();
    assert_eq!(cache.stats().entry_count, 1);

    // Drop-only 保证：只要 active_h1 尚未释放，磁盘上的 k1 文件必须仍可读！
    assert!(p1_snap.is_file() && p1_deps.is_file());
    assert!(h2.snap_path().is_file());

    // 活跃任务结束释放最后一份 Arc 后，文件立即清理。
    drop(active_h1);
    assert!(!p1_snap.exists() && !p1_deps.exists());
    assert!(h2.snap_path().is_file());
}

#[test]
fn seen_hits_tracker_is_strictly_bounded() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = PchCacheConfig::new(dir.path().join("pch"));
    cfg.min_hits_to_build = 10;
    cfg.max_tracked_headers = 16;
    let cache = PchCache::open(cfg).unwrap();

    for i in 0u32..200 {
        let key = blake3::hash(&i.to_le_bytes());
        assert!(matches!(cache.lookup_or_plan(key), PchPlan::Skip));
    }
    assert!(cache.stats().tracked_headers_count <= 16);
}

fn conflict_cache(scratch: &Path, min_hits: u32, capacity: usize) -> PchCache {
    fs::write(scratch.join(SNAP_OUTPUT_NAME), b"snapshot").unwrap();
    fs::write(scratch.join(DEPS_OUTPUT_NAME), b"Init.olean\n").unwrap();
    let mut cfg = PchCacheConfig::new(scratch.join("pch"));
    cfg.max_bytes = MIB;
    cfg.min_hits_to_build = min_hits;
    cfg.max_tracked_headers = capacity;
    PchCache::open(cfg).unwrap()
}

fn publish_snapshot(cache: &PchCache, scratch: &Path, key: Hash) -> Arc<SnapHandle> {
    let PchPlan::Build(guard) = cache.lookup_or_plan(key) else {
        panic!("expected fresh build");
    };
    let report = ok_report(vec![SNAP_OUTPUT_NAME.into(), DEPS_OUTPUT_NAME.into()]);
    guard.publish_from_scratch(scratch, &report).unwrap()
}

fn conflict(snap: &SnapHandle) -> ExecReport {
    let mut rep = ok_report(Vec::new());
    rep.termination = Termination::Exited(1);
    rep.stderr.bytes = format!(
        "failed to read '{}': region_reader: dep regions have overlapping `base_addr` ranges\r\n",
        snap.snap_path().display()
    )
    .into_bytes();
    rep
}

#[test]
fn pch_conflict_tracking_is_exact_generation_safe_and_bounded() {
    let dir = tempfile::tempdir().unwrap();
    let cache = conflict_cache(dir.path(), 1, 1);
    let key = blake3::hash(b"header");
    let build = || publish_snapshot(&cache, dir.path(), key);
    let first = build();
    let mut report = conflict(&first);
    assert!(first.has_address_conflict(&report));
    report.termination = Termination::Exited(2);
    assert!(!first.has_address_conflict(&report));
    report.termination = Termination::Exited(1);
    report.stderr.truncated = true;
    assert!(!first.has_address_conflict(&report));
    report.stderr.truncated = false;
    report.stdout.bytes = b"{}".to_vec();
    assert!(!first.has_address_conflict(&report));
    report.stdout.bytes.clear();
    report.stderr.bytes.push(b'!');
    assert!(!first.has_address_conflict(&report));
    cache.poison(&first, &report);
    let next = build();
    assert!(!next.has_address_conflict(&conflict(&first)));
    cache.poison(&first, &conflict(&first));
    assert!(matches!(cache.lookup_or_plan(key), PchPlan::Use(_)));

    let other_key = blake3::hash(b"another base");
    assert!(matches!(cache.lookup_or_plan(other_key), PchPlan::Build(_)));
    cache.poison(&next, &conflict(&next));
    assert_eq!(cache.stats().tracked_headers_count, 1);
    for _ in 0..3 {
        assert!(matches!(cache.lookup_or_plan(key), PchPlan::Skip));
    }
    assert!(matches!(cache.lookup_or_plan(other_key), PchPlan::Build(_)));
    assert_eq!(cache.stats().tracked_headers_count, 1);
    drop(build());
}

#[test]
fn pch_conflict_survives_either_order_of_same_generation_failures() {
    for conflict_first in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let cache = conflict_cache(dir.path(), 1, 1);
        let key = blake3::hash(b"header");
        let snap = publish_snapshot(&cache, dir.path(), key);
        let PchPlan::Use(peer) = cache.lookup_or_plan(key) else {
            panic!("expected a second reader");
        };
        let mut crash = ok_report(Vec::new());
        crash.termination = Termination::Signaled(11);
        let overlap = conflict(&snap);
        let (first, second) = if conflict_first {
            (&overlap, &crash)
        } else {
            (&crash, &overlap)
        };
        cache.poison(&snap, first);
        cache.poison(&peer, second);
        assert!(matches!(cache.lookup_or_plan(key), PchPlan::Skip));
    }
}

#[test]
fn pch_conflict_after_byte_eviction_only_applies_to_the_latest_generation() {
    let dir = tempfile::tempdir().unwrap();
    let cache = conflict_cache(dir.path(), 2, 3);
    // 加上 deps 后，1 MiB 的预算只够保留一份快照。
    fs::write(dir.path().join(SNAP_OUTPUT_NAME), vec![b'S'; 512 * 1024]).unwrap();
    let warm = |key| {
        assert!(matches!(cache.lookup_or_plan(key), PchPlan::Skip));
        publish_snapshot(&cache, dir.path(), key)
    };
    let a = blake3::hash(b"A");
    let b = blake3::hash(b"B");
    let old = warm(a);
    let other = warm(b);
    assert_eq!(cache.stats().entry_count, 1);

    // 重建中的旧报告即使在构建随后放弃时也不得记为冲突。
    let PchPlan::Build(rebuild) = cache.lookup_or_plan(a) else {
        panic!("expected rebuild after byte eviction");
    };
    cache.poison(&old, &conflict(&old));
    drop(rebuild);
    let current = publish_snapshot(&cache, dir.path(), a);
    cache.poison(&old, &conflict(&old));
    assert!(matches!(cache.lookup_or_plan(a), PchPlan::Use(h) if Arc::ptr_eq(&h, &current)));

    // B 被新版 A 挤出，仍是 B 的最近一代。连续两次查询都应跳过。
    cache.poison(&other, &conflict(&other));
    for _ in 0..2 {
        assert!(matches!(cache.lookup_or_plan(b), PchPlan::Skip));
    }

    // 新版 A 也被挤出后，再报旧版 A 的冲突仍不应阻止下一次构建。
    drop(warm(blake3::hash(b"C")));
    cache.poison(&old, &conflict(&old));
    assert!(matches!(cache.lookup_or_plan(a), PchPlan::Build(_)));
}

#[test]
fn pch_conflict_is_newer_than_the_previous_header_lookup() {
    let dir = tempfile::tempdir().unwrap();
    let cache = conflict_cache(dir.path(), 2, 2);
    let a = blake3::hash(b"A");
    let b = blake3::hash(b"B");
    let c = blake3::hash(b"C");
    assert!(matches!(cache.lookup_or_plan(a), PchPlan::Skip));
    let snap = publish_snapshot(&cache, dir.path(), a);
    assert!(matches!(cache.lookup_or_plan(b), PchPlan::Skip));
    let before = cache.state.lock().unwrap().tick;
    cache.poison(&snap, &conflict(&snap));
    assert!(cache.state.lock().unwrap().tick > before);
    assert!(matches!(cache.lookup_or_plan(c), PchPlan::Skip));
    assert_eq!(cache.stats().tracked_headers_count, 2);
    // C 应挤掉 B 的首次命中，保留刚写入的 A 冲突。
    for _ in 0..2 {
        assert!(matches!(cache.lookup_or_plan(a), PchPlan::Skip));
    }
    assert!(matches!(cache.lookup_or_plan(b), PchPlan::Skip));
}

#[test]
fn poison_classifier_distinguishes_crashes_from_user_proof_rejections() {
    let mut report = ok_report(Vec::new());
    assert!(!should_poison_pch_and_retry(&report, GIB));

    // 正常用户证明报错（Exited(1) + JSON error）绝不毒化健康快照。
    report.termination = Termination::Exited(1);
    report.stdout.bytes =
        br#"{"severity":"error","data":"type mismatch","pos":{"line":2,"column":0}}"#.to_vec();
    assert!(!should_poison_pch_and_retry(&report, GIB));

    // 回归护栏：Lean 高频正常证明报错（`failed to synthesize ...` / `failed to rewrite` /
    // `failed to prove`）绝不可误触发快照毒化！
    for normal_err in [
        r#"{"severity":"error","data":"failed to synthesize HAdd Nat String","pos":{"line":4,"column":2}}"#,
        r#"{"severity":"error","data":"failed to rewrite with lemma h","pos":{"line":5,"column":4}}"#,
        r#"{"severity":"error","data":"failed to prove termination","pos":{"line":8,"column":0}}"#,
    ] {
        report.stdout.bytes = normal_err.as_bytes().to_vec();
        assert!(
            !should_poison_pch_and_retry(&report, GIB),
            "normal proof error must never poison PCH: {normal_err}"
        );
    }

    // OOM 资源上限不触发毒化。
    report.termination = Termination::Killed(KillReason::MemoryLimit);
    assert!(!should_poison_pch_and_retry(&report, GIB));

    // Linux SIGSEGV -> 必须毒化冷重试。
    report.termination = Termination::Signaled(11);
    report.stdout.bytes.clear();
    assert!(should_poison_pch_and_retry(&report, GIB));

    // Windows 0xC0000005 (-1073741819) -> 必须毒化冷重试。
    report.termination = Termination::Exited(-1_073_741_819);
    assert!(should_poison_pch_and_retry(&report, GIB));

    // 无有效 JSON 诊断的非零退出 -> 毒化冷重试。
    report.termination = Termination::Exited(1);
    assert!(should_poison_pch_and_retry(&report, GIB));

    // 精确 I/O 与对象文件/快照加载异常 -> 必须毒化冷重试。
    for io_err in [
        r#"{"severity":"error","data":"object file corrupted","pos":{"line":1,"column":0}}"#,
        r#"{"severity":"error","data":"failed to load header.snap","pos":{"line":1,"column":0}}"#,
        r#"{"severity":"error","data":"failed to map compacted region","pos":{"line":1,"column":0}}"#,
    ] {
        report.stdout.bytes = io_err.as_bytes().to_vec();
        assert!(
            should_poison_pch_and_retry(&report, GIB),
            "snapshot/IO error must poison PCH: {io_err}"
        );
    }
}

#[cfg(windows)]
#[test]
fn cleanup_removes_a_readonly_windows_snapshot() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("old.snap");
    fs::write(&path, b"cache").unwrap();
    let mut perms = fs::metadata(&path).unwrap().permissions();
    perms.set_readonly(true);
    fs::set_permissions(&path, perms).unwrap();
    remove_cached_file(&path);
    assert!(!path.try_exists().unwrap());
}
