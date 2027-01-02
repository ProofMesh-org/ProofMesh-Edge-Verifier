// ---------------------------------------------------------------- 依赖包

mod phase2_rollback;

#[test]
fn prewarm_retries_when_unpack_workspace_recovers() {
    let bench = Bench::new();
    let mut engine = bench.engine(|_, _| proved(), None, Some(test_trust()));
    let pack = publish(make_pack(&[("Dep.A", &olean(1))], 1));
    let limit = Arc::new(AtomicU64::new(0));
    let live = limit.clone();
    let gate =
        InflightRawGate::with_workspace_limit(256 * MIB, move || live.load(Ordering::Relaxed));
    engine.fetcher = HttpFetcher::with_unpack_gate(
        FetchConfig {
            allow_loopback_http: true,
            ..FetchConfig::default()
        },
        UnpackerLimits::default(),
        Arc::new(gate),
    );
    let cancel = Arc::default();
    assert_eq!(
        engine.prewarm_pack(&pack, &cancel),
        PrewarmOutcome::TransientError
    );
    limit.store(GIB, Ordering::Relaxed);
    assert_eq!(
        engine.prewarm_pack(&pack, &cancel),
        PrewarmOutcome::Downloaded
    );
}

#[test]
fn private_pack_is_claim_only_and_uses_fresh_urls_after_a_declined_grant() {
    let mut bytes = vec![0; 40_000];
    blake3::Hasher::new().finalize_xof().fill(&mut bytes);
    bytes[..88].copy_from_slice(&olean(1)[..88]);
    let pack = make_pack(&[("Dep.A", &bytes)], 1);
    let base = serve_files(BTreeMap::from([
        ("/pack?X-Amz-Signature=a%2Fb", pack.lcas),
        ("/manifest?X-Amz-Signature=b%2Fc", pack.manifest),
        ("/outboard?X-Amz-Signature=c%2Fd", pack.outboard),
    ]));
    let fresh = PackRef {
        r2_url: format!("{base}/pack?X-Amz-Signature=a%2Fb"),
        manifest_url: format!("{base}/manifest?X-Amz-Signature=b%2Fc"),
        outboard_url: format!("{base}/outboard?X-Amz-Signature=c%2Fd"),
        ..pack.reference
    };
    let bench = Bench::new();
    let engine = bench.engine(|_, _| proved(), None, Some(test_trust()));
    assert!(matches!(
        engine.prewarm_pack(&fresh, &Arc::default()),
        PrewarmOutcome::Skipped
    ));
    // The first lease declines before start. No stale URLs are retried on the second lease.
    let mut denied = fresh.clone();
    denied.manifest_url = format!("{base}/manifest?X-Amz-Signature=denied");
    let center = Center::new();
    center.with(|inner| {
        inner.jobs.push_back(importing("Dep.A", &denied));
        let mut retry = importing("Dep.A", &fresh);
        retry.lease = job(2).lease;
        inner.jobs.push_back(retry);
    });
    drive(&center, &engine, &FakeHost::default(), quick(), |_| {
        center.wait("freshly granted pack", |s| !s.submissions.is_empty());
    });
    center.with(|s| {
        assert_eq!(s.declines, [DeclineReason::DependencyUnavailable]);
        assert_eq!(s.starts, [job(2).lease.lease_ref()]);
        assert!(matches!(
            s.submissions[0].1.result,
            EdgeResult::DraftPassed(_)
        ));
    });
    assert_eq!(bench.runs().len(), 1);
}

#[test]
fn base_view_key_preserves_private_identity_without_storing_a_grant() {
    let mut pack = publish(make_pack(&[("Dep.A", &olean(1))], 1));
    let key = |p: &PackRef| LeanEngine::base_view_key(1, TOOLCHAIN, std::slice::from_ref(p));
    let public = key(&pack);
    pack.r2_url.push_str("?X-Amz-Signature=first");
    let private = key(&pack);
    assert_ne!(private, public);
    pack.r2_url = pack.r2_url.replace("first", "second");
    assert_eq!(key(&pack), private);
    pack.manifest_size -= 1;
    assert_ne!(key(&pack), private);
    pack.manifest_size += 1;
    pack.dictionary_url = Some("https://example.org/dictionary".into());
    assert_ne!(key(&pack), private);
}

#[test]
fn verified_packs_reach_the_library_directory() {
    let (a, b) = (olean(1), olean(2));
    let pack = publish(make_pack(&[("Dep.A", &a), ("Dep.B", &b)], 1));
    let bench = Bench::new();
    let engine = bench.engine(compile_dependency, None, Some(test_trust()));
    let single = importing("Dep.A", &pack);
    let mut whole = draft("import Dep.A");
    let root = module_key64(&pack.bao_root).unwrap();
    whole.dependency_plan.base_packs = vec![pack];
    let key = |hash: &str| module_key64(hash).unwrap();
    let one_file = key(blake3::hash(&a).to_hex().as_str());
    let mut cache = crate::loop_runner::CacheReporter::new(1);
    for (job, files, reported) in [(single, 1, one_file), (whole, 2, root)] {
        let prepared = engine.prepare(&job, &control()).unwrap();
        let materialized = prepared.files.len()
            + prepared
                .base_view
                .as_ref()
                .map_or(0, |view| view.file_hashes.len());
        assert_eq!(materialized, files);
        // 只有一部分文件时逐个上报，齐了才报整包。
        assert_eq!(
            cache.held(engine.store().unwrap()),
            HashSet::from([reported])
        );
        let result = *engine.execute(prepared, &job, &control()).result;
        assert!(matches!(result, EdgeResult::DraftPassed(_)), "{result:?}");
    }
}

#[test]
fn cached_base_rechecks_requested_modules_and_signed_manifest() {
    let pack = publish(make_pack(&[("Dep.A", &olean(1))], 1));
    let root = Hash::from_hex(&pack.bao_root).unwrap();
    let bench = Bench::new();
    let engine = bench.engine(compile_dependency, None, Some(test_trust()));
    let mut job = importing("Dep.A", &pack);
    job.dependency_plan.base_packs = vec![pack];
    let acquire = || engine.prepare(&job, &control()).unwrap().base_view.unwrap();
    let first = acquire();
    assert!(Arc::ptr_eq(&first, &acquire()));

    let mut absent = job.clone();
    absent.dependency_plan.precompiled_modules[0].module = "Dep.Missing".into();
    assert_eq!(
        engine.prepare(&absent, &control()).err(),
        Some(DeclineReason::DependencyUnavailable)
    );

    let store = engine.store().unwrap();
    let signed = store.cached_manifest(&root).unwrap();
    store.cache_manifest(&root, b"damaged").unwrap();
    let repaired = acquire();
    assert!(!Arc::ptr_eq(&first, &repaired));
    assert_eq!(store.cached_manifest(&root).unwrap(), signed);
    assert!(Arc::ptr_eq(&repaired, &acquire()));
}

#[cfg(target_os = "linux")]
#[test]
fn cached_base_rebuilds_on_unlisted_file_or_replaced_link() {
    let data = olean(1);
    let pack = publish(make_pack(&[("Dep.A", &data)], 1));
    let bench = Bench::new();
    let engine = bench.engine(compile_dependency, None, Some(test_trust()));
    let mut job = draft("import Dep.A");
    job.dependency_plan.base_packs = vec![pack];
    let acquire = || engine.prepare(&job, &control()).unwrap().base_view.unwrap();
    let first = acquire();
    let unlisted = "Dep/Other.olean";
    fs::write(first.workspace.lib_dir().join(unlisted), &data).unwrap();
    let clean = acquire();
    assert!(!Arc::ptr_eq(&first, &clean));
    assert!(!clean.workspace.lib_dir().join(unlisted).exists());

    // Same name, length and number of entries, but no longer the pinned object.
    let target = "Dep/A.olean";
    let path = clean.workspace.lib_dir().join(target);
    fs::remove_file(&path).unwrap();
    fs::write(&path, olean(2)).unwrap();
    let repaired = acquire();
    assert!(!Arc::ptr_eq(&clean, &repaired));
    assert_eq!(
        fs::read(repaired.workspace.lib_dir().join(target)).unwrap(),
        data
    );
    assert!(Arc::ptr_eq(&repaired, &acquire()));
}

#[test]
fn missing_or_altered_packs_are_environment_problems_not_verdicts() {
    let data = olean(1);
    let modules: [(&str, &[u8]); 1] = [("Dep.A", &data)];
    let mut altered = make_pack(&modules, 1);
    altered.lcas[60] ^= 1;
    // 哈希树只在包超过一个 16 KiB 块组时才有内容。
    let mut large = vec![0; 40_000];
    blake3::Hasher::new().finalize_xof().fill(&mut large);
    large[..88].copy_from_slice(&data[..88]);
    let mut truncated = make_pack(&[("Dep.A", &large)], 1);
    assert!(truncated.outboard.len() > 64);
    truncated.outboard.truncate(64);
    let forged = make_pack(&modules, 2);
    let mut missing = publish(make_pack(&modules, 1));
    missing.r2_url.push_str("-gone");
    let good = publish(make_pack(&modules, 1));
    let mut absent = importing("Dep.A", &good);
    absent.dependency_plan.precompiled_modules[0].module = "Dep.Z".into();
    let jobs = [
        importing("Dep.A", &publish(altered)),
        importing("Dep.A", &publish(truncated)),
        importing("Dep.A", &publish(forged)),
        importing("Dep.A", &missing),
        absent,
    ];
    for (case, job) in jobs.iter().enumerate() {
        let bench = Bench::new();
        let engine = bench.engine(|_, _| unreachable!(), None, Some(test_trust()));
        let refused = engine.prepare(job, &control()).err();
        assert_eq!(
            refused,
            Some(DeclineReason::DependencyUnavailable),
            "case {case}"
        );
        assert_eq!(fs::read_dir(bench.jobs()).unwrap().count(), 0);
    }
    // 没有信任根就不能判断真伪，因此不接这类任务。
    let bench = Bench::new();
    let engine = bench.engine(|_, _| unreachable!(), None, None);
    let refused = engine.prepare(&importing("Dep.A", &good), &control()).err();
    assert_eq!(refused, Some(DeclineReason::UnsupportedEnvironment));
}
