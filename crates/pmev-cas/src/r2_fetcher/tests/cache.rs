#[test]
fn cold_restart_partial_hot_hits_and_corruption_recheck_signed_bao() {
    let fixture = grouped_fixture();
    let (server, mut pack) = pack_server(&fixture);
    let manifest = &fixture.pack.manifest;
    let tc = &manifest.toolchain;
    let module = &manifest.modules[0];
    let trust = fixture.trust();
    let dir = TempDir::new().unwrap();
    let open = || LocalStore::open_two_tier(dir.path(), 2 << 20, 1 << 20).unwrap();
    let store = open();
    let http = fetcher();
    http.install_pack(&pack, tc, &[], &trust, &store).unwrap();
    assert!(server.ranges().is_empty());
    let (installed, digest) = http
        .install_whole_pack_with_digest(&pack, tc, &trust, &store)
        .unwrap();
    assert_eq!(digest, blake3::hash(&fixture.signed_toc()));
    assert_eq!(store.cold_usage().unwrap().frames, 2);
    assert_eq!(server.ranges().len(), 1);
    drop(installed);
    let hot_leader = store.get_verified(&module.files[0].hash).unwrap().unwrap();
    assert_eq!(store.shrink_to(0), hot_leader.len());
    let count = server.count();
    let installed = http
        .install_pack(&pack, tc, &[&module.name, &module.name], &trust, &store)
        .unwrap();
    assert_eq!(installed[0].files.len(), 5);
    assert_eq!(server.count(), count);
    drop(installed);
    drop(hot_leader);
    assert_eq!(store.shrink_to(0), 0);
    drop(store);
    let store = open();
    assert!(!http.is_whole_pack_cached(&pack, tc, &trust, &store));
    let (installed, again) = http
        .install_whole_pack_with_digest(&pack, tc, &trust, &store)
        .unwrap();
    assert_eq!(digest, again);
    assert_eq!(server.count(), count);
    for (resolved, (_, raw)) in installed[0].files.iter().zip(&fixture.modules[0].files) {
        assert_eq!(std::fs::read(resolved.file.path()).unwrap(), *raw);
    }
    drop(installed);
    assert_eq!(store.shrink_to(0), 0);
    // Same size and permissions, but one changed authenticated byte.
    let verified = trust.open_manifest(&fixture.signed_toc()).unwrap();
    let key = crate::cold_tier::key(&verified, false, module.storage_groups()[0]);
    let path = dir
        .path()
        .join(".cold")
        .join(format!("{}.pmoz", key.to_hex()));
    let mut corrupt = std::fs::read(&path).unwrap();
    corrupt[0] ^= 1;
    crate::local_store::remove(&path).unwrap();
    std::fs::write(&path, corrupt).unwrap();
    crate::local_store::set_read_only(&path).unwrap();
    http.install_whole_pack(&pack, tc, &trust, &store).unwrap();
    assert_eq!(server.ranges().len(), 2);
    assert_eq!(store.cold_usage().unwrap().frames, 2);
    assert_eq!(store.shrink_to(0), 0);
    let before = server.count();
    http.install_whole_pack(&pack, tc, &trust, &store).unwrap();
    assert_eq!(server.count(), before);
    pack.manifest_url.push_str("?X-Amz-Signature=private");
    http.install_pack(&pack, tc, &[], &trust, &store).unwrap();
    assert!(store.is_private_pack(&manifest.lcas_root));
    assert_eq!(store.shrink_to(0), 0);
    http.install_whole_pack(&pack, tc, &trust, &store).unwrap();
    assert_eq!(server.ranges().len(), 3);
    assert_eq!(store.shrink_cold_to(0), 0);
}

#[test]
fn cloned_fetcher_can_cancel_a_queued_cold_hydration_without_refetching() {
    let fixture = grouped_fixture();
    let (server, pack) = pack_server(&fixture);
    let tc = &fixture.pack.manifest.toolchain;
    let trust = fixture.trust();
    let dir = TempDir::new().unwrap();
    let store = LocalStore::open_two_tier(dir.path(), 2 << 20, 1 << 20).unwrap();
    fetcher()
        .install_whole_pack(&pack, tc, &trust, &store)
        .unwrap();
    assert_eq!(store.shrink_to(0), 0);
    let count = server.count();
    let (tx, rx) = mpsc::channel();
    let gate = Arc::new(InflightRawGate::with_workspace_limit(1 << 20, move || {
        let _ = tx.send(());
        128 << 20
    }));
    let http = HttpFetcher::with_unpack_gate(config(), UnpackerLimits::default(), gate.clone());
    let holder = gate.acquire(1 << 20).unwrap();
    rx.recv().unwrap();
    let cancel = Arc::new(AtomicBool::new(false));
    let queued = http.with_cancel(cancel.clone());
    std::thread::scope(|scope| {
        let task = scope.spawn(|| queued.install_whole_pack(&pack, tc, &trust, &store));
        rx.recv_timeout(SLOT_TIMEOUT).unwrap();
        cancel.store(true, Ordering::Relaxed);
        assert!(matches!(task.join().unwrap(), Err(FetchError::Cancelled)));
    });
    assert_eq!(store.usage().objects, 0);
    assert_eq!(store.cold_usage().unwrap().frames, 2);
    drop(holder);
    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| http.install_whole_pack(&pack, tc, &trust, &store).unwrap());
        }
    });
    assert_eq!(gate.inflight_bytes(), 0);
    assert_eq!(server.count(), count);
}

#[test]
fn group_admission_includes_cached_members_and_releases_on_capacity_error() {
    let fixture = grouped_fixture();
    let (server, pack) = pack_server(&fixture);
    let manifest = &fixture.pack.manifest;
    let tc = &manifest.toolchain;
    let trust = fixture.trust();
    let dir = TempDir::new().unwrap();
    let store = LocalStore::open_two_tier(dir.path(), 2 << 20, 1 << 20).unwrap();
    let http = fetcher();
    http.install_whole_pack(&pack, tc, &trust, &store).unwrap();
    let leader = store.get(&manifest.modules[0].files[0].hash).unwrap();
    store.shrink_to(0);
    let count = server.count();
    let gate = Arc::new(InflightRawGate::with_workspace_limit(1 << 20, || {
        (20 << 20) + 2_900_000
    }));
    let limited = HttpFetcher::with_unpack_gate(config(), UnpackerLimits::default(), gate.clone());
    assert!(matches!(
        limited.install_whole_pack(&pack, tc, &trust, &store),
        Err(FetchError::Pack(PackError::LimitExceeded(_)))
    ));
    assert_eq!(server.count(), count);
    assert_eq!(gate.active_workers(), 0);
    drop(leader);
    drop(store);
    let store = LocalStore::open_two_tier(dir.path(), 1, 1 << 20).unwrap();
    assert!(matches!(
        http.install_whole_pack(&pack, tc, &trust, &store),
        Err(FetchError::Store(StoreError::CapacityExceeded { .. }))
    ));
    assert_eq!(http.gate.inflight_bytes(), 0);
    assert_eq!(server.count(), count);
    assert_eq!(store.cold_usage().unwrap().frames, 2);
}

#[test]
fn pack_reference_is_installed_end_to_end() {
    let fixture = Fixture::new();
    let trust = fixture.trust();
    let (server, pack) = pack_server(&fixture);
    let http = HttpFetcher::new(FetchConfig {
        coalesce_gap: 0,
        ..config()
    });
    let (_dir, store) = store();
    let toolchain = &fixture.pack.manifest.toolchain;
    let wanted = &fixture.modules[1];
    let names = [wanted.name.as_str()];
    let install =
        |pack: &PackRef, names: &[&str]| http.install_pack(pack, toolchain, names, &trust, &store);
    let kind = |pack: &PackRef, names: &[&str]| install(pack, names).unwrap_err().kind();

    let change = |edit: fn(&mut PackRef, &Server)| {
        let mut bad = pack.clone();
        edit(&mut bad, &server);
        bad
    };
    let forged = change(|p, s| p.manifest_url = s.url("/forged.ltoc"));
    assert_eq!(kind(&forged, &names), FetchErrorKind::Untrusted);
    assert_eq!(
        kind(&change(|p, _| p.size += 1), &names),
        FetchErrorKind::Untrusted
    );
    assert_eq!(
        kind(&change(|p, _| p.manifest_size -= 1), &names),
        FetchErrorKind::Untrusted
    );
    assert_eq!(kind(&pack, &["Nope"]), FetchErrorKind::Missing);
    let bad_tree = change(|p, s| p.outboard_url = s.url("/bad.obao"));
    assert_eq!(kind(&bad_tree, &names), FetchErrorKind::Untrusted);
    let gone = change(|p, s| p.r2_url = s.url("/gone"));
    assert_eq!(kind(&gone, &names), FetchErrorKind::Missing);
    // 清单没通过全部核对就不请求包内容，以上只有 /gone 发出过 Range 请求。
    assert_eq!(server.ranges().len(), 1);
    assert!(!store.contains(&fixture.pack.manifest.modules[1].files[0].hash));

    let installed = install(&pack, &names).unwrap();
    assert_eq!(installed.len(), 1);
    assert_eq!(installed[0].name, wanted.name);
    assert_eq!(installed[0].layout, wanted.layout);
    assert_eq!(installed[0].files.len(), wanted.files.len());
    for (resolved, (kind, data)) in installed[0].files.iter().zip(&wanted.files) {
        assert_eq!(resolved.kind, *kind);
        assert_eq!(&std::fs::read(resolved.file.path()).unwrap(), data);
    }
    // 只下载了这一个模块所在的组。
    let entry = fixture.pack.manifest.module(&wanted.name).unwrap();
    let span = entry.files[0].offset..entry.files[4].stored_range().end;
    let span = fixture.pack.outboard.align(span).unwrap();
    assert_eq!(server.ranges()[1..], [span]);

    // 热缓存不发请求；信任根不认的缓存清单不算数。
    let requests = server.count();
    install(&pack, &names).unwrap();
    assert_eq!(server.count(), requests);
    let stranger = TrustStore::new(crate::packfile::testing::trust_root(1, 1, &[key(9)]));
    let result = http.install_pack(&pack, toolchain, &names, &stranger, &store);
    assert_eq!(result.unwrap_err().kind(), FetchErrorKind::Untrusted);

    // 清单列出的侧车不在本地时必须报错，不得当作没有侧车。
    drop(installed);
    let private = store.get(&entry.files[2].hash).unwrap().path();
    store.shrink_to(0);
    assert!(!private.exists());
    assert!(matches!(
        store.resolve_module(entry),
        Err(StoreError::MissingFile(_))
    ));
    install(&pack, &names).unwrap();
    assert!(private.exists());
}

#[test]
fn whole_pack_rechecks_cached_outboard_and_replaces_a_corrupt_tree() {
    let fixture = Fixture::new();
    let (server, pack) = pack_server(&fixture);
    let (_dir, store) = store();
    let manifest = &fixture.pack.manifest;
    let http = fetcher();
    let install = || {
        http.install_whole_pack(&pack, &manifest.toolchain, &fixture.trust(), &store)
            .unwrap();
        assert_eq!(store.shrink_to(0), 0);
    };
    let requests = || {
        server
            .log
            .lock()
            .unwrap()
            .iter()
            .filter(|(path, _)| path == "/p.obao")
            .count()
    };
    install();
    install();
    assert_eq!(requests(), 1);
    let mut tree = fixture.pack.outboard.encode();
    tree[0] ^= 1;
    store.cache_outboard(&manifest.lcas_root, &tree).unwrap();
    install();
    assert_eq!(requests(), 2);
    assert_eq!(
        store
            .cached_outboard(&manifest.lcas_root, tree.len() as u64)
            .unwrap(),
        fixture.pack.outboard.encode()
    );
}

#[test]
fn prewarm_probe_requires_complete_trusted_pack_and_never_downloads() {
    let fixture = Fixture::new();
    let trust = fixture.trust();
    let (server, pack) = pack_server(&fixture);
    let http = fetcher();
    let (_dir, store) = store();
    let toolchain = &fixture.pack.manifest.toolchain;
    let cached = || http.is_whole_pack_cached(&pack, toolchain, &trust, &store);

    assert!(!cached());
    assert_eq!(server.count(), 0);
    http.install_pack(&pack, toolchain, &[], &trust, &store)
        .unwrap();
    let manifest_requests = server.count();
    assert!(!cached());
    assert_eq!(server.count(), manifest_requests);

    http.install_whole_pack(&pack, toolchain, &trust, &store)
        .unwrap();
    let requests = server.count();
    assert!(cached());
    let cancelled = http.with_cancel(Arc::new(AtomicBool::new(true)));
    assert!(!cancelled.is_whole_pack_cached(&pack, toolchain, &trust, &store));
    assert!(!http.is_whole_pack_cached(&pack, "other", &trust, &store));
    let stranger = TrustStore::new(crate::packfile::testing::trust_root(1, 1, &[key(9)]));
    assert!(!http.is_whole_pack_cached(&pack, toolchain, &stranger, &store));
    store
        .cache_manifest(&fixture.pack.manifest.lcas_root, b"truncated")
        .unwrap();
    assert!(!cached());
    assert_eq!(server.count(), requests);
}

#[test]
fn whole_pack_uses_one_verified_manifest_per_install() {
    let fixture = Fixture::new();
    let trust = fixture.trust();
    let (server, pack) = pack_server(&fixture);
    let http = fetcher();
    let (_dir, store) = store();
    let toolchain = &fixture.pack.manifest.toolchain;
    let install = || http.install_whole_pack(&pack, toolchain, &trust, &store);
    let checks = || MANIFEST_CHECKS.with(|count| count.replace(0));
    checks();
    let installed = install().unwrap();
    assert_eq!(checks(), 1);
    assert_eq!(installed.len(), fixture.modules.len());
    for (actual, expected) in installed.iter().zip(&fixture.modules) {
        assert_eq!(actual.name, expected.name);
        assert_eq!(actual.layout, expected.layout);
        assert_eq!(actual.files.len(), expected.files.len());
        for (file, (kind, data)) in actual.files.iter().zip(&expected.files) {
            assert_eq!(file.kind, *kind);
            assert_eq!(file.file.hash(), blake3::hash(data));
        }
    }
    let requests = server.count();
    drop(installed);
    install().unwrap();
    assert_eq!(checks(), 1);
    assert_eq!(server.count(), requests);

    let cancelled = http.with_cancel(Arc::new(AtomicBool::new(true)));
    assert!(matches!(
        cancelled.install_whole_pack(&pack, toolchain, &trust, &store),
        Err(FetchError::Cancelled)
    ));
    assert_eq!(checks(), 0);
    assert_eq!(server.count(), requests);

    // 缓存损坏时先拒绝损坏的副本，再从网络核对一份新清单，不重下已齐全的文件。
    let root = fixture.pack.manifest.lcas_root;
    store.cache_manifest(&root, b"truncated").unwrap();
    install().unwrap();
    assert_eq!(checks(), 2);
    assert_eq!(server.count(), requests + 1);
    assert_eq!(store.cached_manifest(&root).unwrap(), fixture.signed_toc());

    // 热缓存不能绕过任务匹配及当前的信任根。
    let wrong_toolchain = http.install_whole_pack(&pack, "other", &trust, &store);
    assert_eq!(
        wrong_toolchain.unwrap_err().kind(),
        FetchErrorKind::Untrusted
    );
    let stranger = TrustStore::new(crate::packfile::testing::trust_root(1, 1, &[key(9)]));
    let wrong_root = http.install_whole_pack(&pack, toolchain, &stranger, &store);
    assert_eq!(wrong_root.unwrap_err().kind(), FetchErrorKind::Untrusted);
}

#[test]
fn empty_selection_only_fetches_the_manifest() {
    let fixture = Fixture::new();
    let (server, pack) = pack_server(&fixture);
    let (_dir, store) = store();
    let manifest = &fixture.pack.manifest;
    let installed = fetcher()
        .install_pack(&pack, &manifest.toolchain, &[], &fixture.trust(), &store)
        .unwrap();
    assert!(installed.is_empty());
    assert_eq!(server.count(), 1);
    assert!(store.cached_manifest(&manifest.lcas_root).is_some());
    assert!(store.hashes().is_empty());
}

#[test]
fn kept_pack_serves_later_installs_without_requests() {
    let fixture = Fixture::new();
    let (server, pack) = pack_server(&fixture);
    let trust = fixture.trust();
    let toolchain = &fixture.pack.manifest.toolchain;
    let root = fixture.pack.manifest.lcas_root;
    let len = fixture.pack.manifest.lcas_len;
    let names: Vec<_> = fixture.modules.iter().map(|m| m.name.as_str()).collect();
    let keeping = HttpFetcher::new(FetchConfig {
        keep_packs: true,
        ..config()
    });
    let install = |http: &HttpFetcher, names: &[&str], store: &LocalStore| {
        let result = http.install_pack(&pack, toolchain, names, &trust, store);
        assert_eq!(result.unwrap().len(), names.len());
    };

    // 需要的部分不到一半时不取整包。
    let (_dir, small) = store();
    install(&keeping, &names[3..], &small);
    assert!(!small.contains(&root));
    // 空间不宽裕时照常安装，但不留整包。
    let dir = tempfile::tempdir().unwrap();
    let tight = LocalStore::open(dir.path().join("cas"), len * 2).unwrap();
    let before = server.ranges().len();
    let _ = keeping.install_pack(&pack, toolchain, &names[..3], &trust, &tight);
    assert!(!tight.contains(&root));
    assert!(server.ranges()[before..]
        .iter()
        .all(|range| *range != (0..len)));

    let (_dir, store) = store();
    let before = server.ranges().len();
    install(&keeping, &names[..3], &store);
    assert_eq!(server.ranges()[before..], [0..len]);
    // 之后的模块直接从本地整包取，不论是否仍要求保留。
    install(&fetcher(), &names[3..], &store);
    assert_eq!(server.ranges().len(), before + 1);

    // 本地整包损坏时弃用它并改走网络。
    let (_dir, store) = self::store();
    let path = store.put_bytes(root, &fixture.pack.lcas).unwrap().path();
    std::fs::rename(&path, path.with_extension("old")).unwrap();
    let mut bytes = fixture.pack.lcas.clone();
    bytes.iter_mut().for_each(|byte| *byte ^= 1);
    std::fs::write(&path, bytes).unwrap();
    let mut permissions = std::fs::metadata(&path).unwrap().permissions();
    permissions.set_readonly(true);
    std::fs::set_permissions(&path, permissions).unwrap();
    let before = server.ranges().len();
    install(&fetcher(), &names[3..], &store);
    assert_eq!(server.ranges().len(), before + 1);
    assert!(!store.contains(&root));
}
