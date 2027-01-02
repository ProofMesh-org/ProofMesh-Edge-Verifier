#[test]
fn expired_delta_waiters_release_fifo_admission_and_cancel_wins() {
    let slots = SlotBudget::new();
    let gate = InflightRawGate::new(1);
    let cancel = AtomicBool::new(false);
    let slot = slots.acquire(1, true, &cancel).unwrap();
    let permit = gate.acquire(1).unwrap();
    let deadline = Some(Instant::now() + Duration::from_millis(10));
    assert!(matches!(
        slots.acquire_until(1, false, &cancel, deadline),
        Err(FetchError::DeltaBudgetExpired)
    ));
    let deadline = Some(Instant::now() + Duration::from_millis(10));
    assert!(matches!(
        gate.materialize_until(1, 0, true, &cancel, deadline),
        Err(GateError::Deadline)
    ));
    cancel.store(true, Ordering::Relaxed);
    assert!(matches!(
        request_time(&cancel, deadline),
        Err(FetchError::Cancelled)
    ));
    drop((slot, permit));
    assert!(slots.state.lock().unwrap().waiting.is_empty());
    assert_eq!(gate.inflight_bytes(), 0);
    let fresh = AtomicBool::new(false);
    let next = Some(Instant::now() + Duration::from_secs(1));
    assert!(gate.materialize_until(1, 0, true, &fresh, next).is_ok());
}

#[test]
fn delayed_delta_misses_share_one_deadline_across_groups_and_packs() {
    use crate::packfile::{
        build_pack_with_compression, testing::valid_olean_region, Codec, FileInput, FileKind,
        ModuleInput, PackCompression, PackSpec, BASE_WINDOW,
    };
    let mut fixture = Fixture::new();
    let inputs: Vec<_> = (0..32)
        .map(|i| {
            (
                format!("Mathlib.M{i}"),
                valid_olean_region(BASE_WINDOW.start + (i << 20), 200, None),
            )
        })
        .collect();
    let modules: Vec<_> = inputs
        .iter()
        .map(|(name, data)| ModuleInput {
            name,
            layout: ModuleLayout::Plain,
            files: vec![FileInput {
                kind: FileKind::Olean,
                data,
            }],
        })
        .collect();
    fixture.pack = build_pack_with_compression(
        &PackSpec {
            pack_id: "many",
            toolchain: "leanprover/lean4:v4.36.0",
            epoch: 3,
            zstd_level: 4,
        },
        &modules,
        Some(&fixture.dictionary),
        PackCompression::OleanzS11,
    )
    .unwrap();
    let manifest = &fixture.pack.manifest;
    assert!(manifest
        .modules
        .iter()
        .all(|m| m.files[0].codec == Codec::OleanzS11));
    let (origin, pack) = pack_server(&fixture);
    let updates = Server::start(|req| {
        assert!(req.path.ends_with(".pmds"));
        // A couple of misses, then an in-flight response that outlasts
        // even the simulated job lease. The LCAS server remains healthy.
        std::thread::sleep(if req.index < 2 {
            Duration::from_millis(100)
        } else {
            Duration::from_secs(5)
        });
        sized(404, b"")
    });
    let cancel = Arc::new(AtomicBool::new(false));
    let http = HttpFetcher::new(FetchConfig {
        delta_budget: Duration::from_millis(600),
        ..config()
    })
    .with_delta_origin(Some(&updates.base))
    .unwrap();
    let (_dir, cache) = store();
    let trust = fixture.trust();
    // The simulated lease covers both installs, not building and signing
    // test data. Both transfers still share the same preparation deadline.
    let overlay = structured_fixture(PackCompression::OleanzS11, 2400);
    let (other, second) = pack_server(&overlay);
    let name = &overlay.pack.manifest.modules[0].name;
    let start = Instant::now();
    let pass = http.for_preparation(cancel.clone());
    std::thread::scope(|scope| {
        let (done, rx) = mpsc::channel::<()>();
        let job_cancel = cancel.clone();
        scope.spawn(move || {
            if matches!(
                rx.recv_timeout(Duration::from_secs(3)),
                Err(mpsc::RecvTimeoutError::Timeout)
            ) {
                job_cancel.store(true, Ordering::Relaxed);
            }
        });
        let installed = pass
            .install_whole_pack(&pack, &manifest.toolchain, &trust, &cache)
            .unwrap();
        assert_eq!(installed.len(), 32);
        assert!(start.elapsed() < Duration::from_secs(2));
        assert!(!cancel.load(Ordering::Relaxed));
        assert_eq!(updates.count(), 3);
        assert_eq!(origin.ranges().len(), 1);
        // A second pack on a source clone must not reset the deadline.
        pass.clone()
            .install_pack(&second, &manifest.toolchain, &[name], &trust, &cache)
            .unwrap();
        assert_eq!(other.ranges().len(), 1);
        assert_eq!(updates.count(), 3);
        drop(done);
    });
}

#[test]
fn job_cancellation_during_delta_is_terminal() {
    let fixture = structured_fixture(crate::packfile::PackCompression::OleanzS11, 2400);
    let (origin, pack) = pack_server(&fixture);
    let cancel = Arc::new(AtomicBool::new(false));
    let flag = cancel.clone();
    let updates = Server::start(move |_| {
        flag.store(true, Ordering::Relaxed);
        std::thread::sleep(Duration::from_millis(500));
        sized(404, b"")
    });
    let http = fetcher()
        .with_delta_origin(Some(&updates.base))
        .unwrap()
        .for_preparation(cancel);
    let (_dir, cache) = store();
    let result = http.install_whole_pack(
        &pack,
        &fixture.pack.manifest.toolchain,
        &fixture.trust(),
        &cache,
    );
    assert!(matches!(result, Err(FetchError::Cancelled)));
    assert_eq!(updates.count(), 1);
    assert!(origin.ranges().is_empty());
}

#[test]
fn signed_delta_origin_hot_cold_and_one_full_fallback() {
    use crate::packfile::{signing::build_delta, PackCompression};
    let old = structured_fixture(PackCompression::OleanzS11, 2400);
    let new = structured_fixture(PackCompression::OleanzS11, 2403);
    let trust = new.trust();
    let prior = trust.open_manifest(&old.signed_toc()).unwrap();
    let target = trust.open_manifest(&new.signed_toc()).unwrap();
    let data = |f: &Fixture| {
        f.pack
            .outboard
            .verify_range(0, f.pack.lcas.clone())
            .unwrap()
    };
    let old_range = data(&old);
    let new_range = data(&new);
    let module = &target.modules[0];
    let mut objects = HashMap::new();
    for group in module.storage_groups() {
        let update = build_delta(
            &trust,
            (&prior, &old_range),
            (&target, &new_range),
            &module.name,
            group[0].offset,
            3,
            &[key(1)],
        )
        .unwrap()
        .unwrap();
        let span = new.pack.outboard.align(group[0].stored_range()).unwrap();
        let verify = |doc: &[u8]| {
            trust
                .verify_delta(doc, &target, &module.name, group, span.clone())
                .is_ok()
        };
        assert!(verify(&update.sidecar));
        assert!(!verify(&update.sidecar[..update.sidecar.len() - 1]));
        assert!(!verify(&vec![0; crate::packfile::MAX_DELTA_OFFER + 1]));
        assert!(trust
            .verify_delta(&update.sidecar, &prior, &module.name, group, span)
            .is_err());
        let root = update.outboard.root();
        objects.insert(format!("/{}", update.name), update.sidecar);
        objects.insert(format!("/{root}.pmd1"), update.delta);
        objects.insert(format!("/{root}.obao"), update.outboard.encode());
    }
    let (origin, base_pack) = pack_server(&old);
    for case in [
        "off",
        "hot",
        "gate",
        "redirect",
        "bad-target",
        "slow-delta",
        "cold",
        "missing",
        "corrupt",
        "bad-base",
        "bad-sig",
        "unavailable",
        "denied",
        "unauthorized",
        "private",
    ] {
        let objects = objects.clone();
        let updates = Server::start(move |req| {
            if case == "redirect" {
                return reply(302, &[("Location", "/other".into())], b"");
            }
            if case == "unauthorized" {
                return sized(401, b"");
            }
            if case == "denied" {
                return sized(403, b"");
            }
            if case == "unavailable" {
                return sized(404, b"");
            }
            let Some(bytes) = objects.get(&req.path) else {
                return sized(404, b"");
            };
            let mut bytes = bytes.clone();
            if req.path.ends_with(".pmd1") {
                if case == "slow-delta" {
                    std::thread::sleep(Duration::from_secs(4));
                }
                if case == "corrupt" {
                    bytes[0] ^= 1;
                }
                serve(&bytes, req)
            } else {
                if case == "bad-sig" && req.path.ends_with(".pmds") {
                    bytes[46] ^= 1;
                }
                sized(200, &bytes)
            }
        });
        let (server, mut pack) = pack_server(&new);
        if case == "bad-target" {
            pack.manifest_url = server.url("/forged.ltoc");
        }
        let dir = TempDir::new().unwrap();
        let store = if case == "cold" {
            LocalStore::open_two_tier(dir.path(), 2 << 20, 1 << 20)
        } else {
            LocalStore::open(dir.path(), 2 << 20)
        }
        .unwrap();
        let http = if case == "slow-delta" {
            HttpFetcher::new(FetchConfig {
                delta_budget: Duration::from_millis(750),
                ..config()
            })
        } else if case == "gate" {
            HttpFetcher::with_unpack_gate(
                config(),
                UnpackerLimits::default(),
                Arc::new(InflightRawGate::with_workspace_limit(1 << 28, || 32 << 20)),
            )
        } else {
            fetcher()
        }
        .with_delta_origin((case != "off").then_some(updates.base.as_str()))
        .unwrap();
        if case != "missing" {
            fetcher()
                .install_whole_pack(&base_pack, &prior.toolchain, &trust, &store)
                .unwrap();
        }
        if case == "cold" {
            store.shrink_to(0);
        }
        if case == "private" {
            store.mark_private_pack(&target.lcas_root).unwrap();
        }
        if case == "bad-base" {
            for group in prior.modules[0].storage_groups() {
                let path = store.get(&group[0].hash).unwrap().path();
                crate::local_store::remove(&path).unwrap();
                std::fs::write(&path, vec![0; group[0].raw_len as usize]).unwrap();
                crate::local_store::set_read_only(&path).unwrap();
            }
        }
        let prior_requests = origin.count();
        let start = Instant::now();
        let result = http.install_whole_pack(&pack, &target.toolchain, &trust, &store);
        assert_eq!(prior_requests, origin.count(), "must never fetch a base");
        if case == "slow-delta" {
            assert_eq!(updates.ranges().len(), 1);
            assert!(start.elapsed() < Duration::from_secs(3));
            assert_eq!(updates.count(), 2);
        }
        assert_eq!(http.gate.inflight_bytes(), 0);
        if case == "gate" || case == "bad-target" {
            if case == "gate" {
                assert!(matches!(
                    result,
                    Err(FetchError::Pack(PackError::LimitExceeded(_)))
                ));
            } else {
                assert!(result.is_err());
                assert_eq!(updates.count(), 0);
            }
            assert!(server.ranges().is_empty());
            continue;
        }
        if matches!(case, "denied" | "unauthorized") {
            assert!(matches!(
                result,
                Err(FetchError::Status {
                    status: 401 | 403,
                    ..
                })
            ));
            assert!(server.ranges().is_empty());
            continue;
        }
        let installed = result.unwrap();
        for (actual, (_, expected)) in installed[0].files.iter().zip(&new.modules[0].files) {
            assert_eq!(std::fs::read(actual.file.path()).unwrap(), *expected);
        }
        if matches!(case, "hot" | "cold") {
            assert_eq!(
                http.delta_stats().installed.load(Ordering::Relaxed),
                2,
                "{case}"
            );
            assert!(server.ranges().is_empty());
            assert_eq!(updates.ranges().len(), 2);
        } else {
            assert_eq!(server.ranges().len(), 1, "{case}");
            if matches!(case, "off" | "private") {
                assert_eq!(updates.count(), 0);
            }
            if matches!(case, "corrupt" | "bad-sig" | "bad-base") {
                assert_eq!(
                    http.delta_stats().invalid.load(Ordering::Relaxed),
                    2,
                    "{case}"
                );
            }
            if matches!(case, "missing" | "unavailable" | "redirect") {
                assert_eq!(updates.count(), 2);
            }
        }
    }
}
