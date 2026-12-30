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
