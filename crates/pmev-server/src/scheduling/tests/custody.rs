#[test]
fn points_distinguishes_missing_baselines_from_cold_and_failed_custody() {
    let mut rig = Rig::with_options(StoreOptions {
        uptime_from_ms: Some(1_800_000_000_000),
        ..StoreOptions::default()
    });
    let [warm, cold, failed, unknown] = [1, 2, 3, 4].map(|id| node(id, T1));
    for worker in [&warm, &cold, &failed, &unknown] {
        rig.join(worker);
    }
    let pending = || CacheReport {
        incarnation: 1,
        ..CacheReport::default()
    };
    assert!(rig.heartbeat(&warm, pending()).need_baseline);
    assert!(rig.heartbeat(&unknown, pending()).need_baseline);
    assert!(!rig.holds(&cold, &[]).need_baseline);
    rig.scheduler
        .note_sweep_failure(&failed.worker_id, rig.now());

    rig.wait(15_000);
    // Recreate the scheduler with empty in-memory digests and the same store.
    rig.scheduler = scheduler(&rig.store, &rig.now);
    for worker in [&warm, &cold, &failed] {
        assert!(!rig.holds(worker, &[1]).need_baseline);
    }
    assert!(rig.heartbeat(&unknown, pending()).need_baseline);
    rig.wait(15_000);
    rig.scheduler = scheduler(&rig.store, &rig.now);
    assert!(rig.heartbeat(&warm, pending()).need_baseline);

    rig.wait(HOUR / 2);
    let window = rig.store.uptime_window(rig.now()).unwrap().unwrap();
    let flags: Vec<_> = window.workers.iter().map(|w| w.lcas_warm).collect();
    assert_eq!(flags, [true, false, false, false]);
}

#[test]
fn points_tracks_accepted_cache_health_before_last_seen_throttling() {
    let rig = Rig::with_options(StoreOptions {
        uptime_from_ms: Some(1_800_000_000_000),
        ..StoreOptions::default()
    });
    let warm = node(1, T1);
    let cold = node(2, T1);
    rig.join(&warm);
    rig.join(&cold);
    rig.holds(&warm, &[1, 2]);
    rig.holds(&cold, &[]);
    rig.wait(15_000);
    rig.holds(&warm, &[1, 2]);
    rig.wait(HOUR / 2);
    let window = rig.store.uptime_window(rig.now()).unwrap().unwrap();
    assert_eq!(window.workers[0].uptime_ratio, 2.0 / 120.0);
    assert!(window.workers[0].lcas_warm && window.workers[0].sandbox_ok);
    assert!(!window.workers[1].lcas_warm);
}

#[tokio::test]
async fn depleted_follower_blocks_whole_module_and_wakes_refill_without_a_penalty() {
    let mut rig = Rig::new();
    let legacy = rig.dir.path().join("legacy");
    std::fs::create_dir(&legacy).unwrap();
    std::fs::write(legacy.join("keep"), b"unchanged").unwrap();
    rig.scheduler = rig.scheduler.with_references(&legacy).unwrap();
    custody_pool::test_reference(&rig.scheduler, true);
    let worker = node(1, T1);
    rig.join(&worker);
    let advice = rig.holds(&worker, &[digest_key(&[1; 32])]);
    assert!(advice.custody_challenge.is_none());
    let refs = rig.scheduler.references.as_ref().unwrap();
    tokio::time::timeout(Duration::from_secs(1), refs.wake.notified())
        .await
        .unwrap();
    assert!(rig
        .scheduler
        .challenge(&worker.worker_id, rig.now())
        .is_none());
    assert!(
        tokio::time::timeout(Duration::from_millis(10), refs.wake.notified())
            .await
            .is_err()
    );
    assert!(rig.scheduler.state().asked.is_empty());
    assert_eq!(
        rig.store
            .worker(&worker.worker_id)
            .unwrap()
            .unwrap()
            .custody_failed,
        0
    );
    assert_eq!(std::fs::read_dir(&legacy).unwrap().count(), 1);
    assert_eq!(std::fs::read(legacy.join("keep")).unwrap(), b"unchanged");
}

#[test]
fn fixed_dispatch_trace_is_unchanged_with_active_or_exhausted_custody() {
    fn trace(exhausted: Option<bool>) -> Vec<Pick> {
        let mut rig = Rig::new();
        if let Some(empty) = exhausted {
            rig.scheduler = rig.scheduler.with_references(rig.dir.path()).unwrap();
            custody_pool::test_reference(&rig.scheduler, empty);
        }
        let nodes = [node(1, T1), node(2, T2)];
        let demands: Vec<_> = nodes
            .iter()
            .map(|n| {
                rig.join(n);
                let advice = rig.holds(n, &[digest_key(&[1; 32])]);
                assert_eq!(advice.custody_challenge.is_some(), exhausted == Some(false));
                Demand {
                    restricted: None,
                    pilot_reviewer: None,
                    worker_id: n.worker_id.clone(),
                    trusted: false,
                    filters: vec![n.filter()],
                    memory_cap_mb: n.memory_cap_mb,
                    idle_cap_mb: n.memory_cap_mb,
                    memory_class: None,
                    active_leases: 0,
                    slots: 1,
                }
            })
            .collect();
        let seekers: Vec<_> = demands
            .iter()
            .map(|d| Seeker {
                demand: d,
                active_leases: 0,
                slots: 1,
            })
            .collect();
        let mut trace = Vec::new();
        for i in 0..3 {
            rig.enqueue(
                &format!("light-{i}"),
                "env-a",
                "busy",
                JobSchedule::default(),
            );
            rig.enqueue(
                &format!("heavy-{i}"),
                "env-b",
                "quiet",
                JobSchedule {
                    min_memory_tier: T2,
                    ..Default::default()
                },
            );
            let picks = rig.scheduler.plan(&seekers).unwrap();
            assert_eq!(picks.len(), 2);
            for pick in picks {
                let worker = nodes
                    .iter()
                    .find(|n| n.worker_id == pick.worker_id)
                    .unwrap();
                rig.claim(worker, &pick.request_id).unwrap();
                let job = rig.store.job(LANE, &pick.request_id).unwrap().unwrap();
                rig.scheduler.dispatched(&pick, &job);
                trace.push(pick);
            }
            rig.wait(1000);
        }
        trace
    }
    let baseline = trace(None);
    assert_eq!(baseline, trace(Some(false)));
    assert_eq!(baseline, trace(Some(true)));
}

fn load_signed_group(
    scheduler: &Scheduler,
    salt: u64,
    check_contention: bool,
) -> (VerifiedManifest, Vec<Vec<u8>>) {
    use ed25519_dalek::SigningKey;
    use pmev_cas::packfile::*;
    use pmev_cas::r2_fetcher::FetchConfig;
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;
    let raw: Vec<_> = (0..5u64)
        .map(|i| {
            let base = BASE_WINDOW.start + (i << 20);
            let mut bytes = b"olean\x02\x01".to_vec();
            bytes.resize(80, 0);
            bytes.extend(base.to_le_bytes());
            bytes.extend((base + 96 + 2399 * 16).to_le_bytes());
            for n in 0..2400u64 {
                bytes.extend([0, 0, 0, 0, 16, 0, 0, 9]);
                bytes.extend((n + i * 37 + salt).to_le_bytes());
            }
            bytes
        })
        .collect();
    let built = build_pack_with_compression(
        &PackSpec {
            pack_id: "group",
            toolchain: "leanprover/lean4:v4.36.0",
            epoch: 1,
            zstd_level: 4,
        },
        &[ModuleInput {
            name: "Mathlib.Sample",
            layout: ModuleLayout::WithSidecars,
            files: FileKind::ALL
                .into_iter()
                .zip(&raw)
                .map(|(kind, data)| FileInput { kind, data })
                .collect(),
        }],
        None,
        PackCompression::OleanzS11,
    )
    .unwrap();
    let key = SigningKey::from_bytes(&[1; 32]);
    let trust = TrustStore::new(
        TrustRoot::new(TrustRootSpec {
            version: 1,
            base_keys: vec![key.verifying_key().to_bytes()],
            base_threshold: 1,
            extension_keys: vec![],
            extension_threshold: 1,
            reserved_namespaces: BASE_NAMESPACES.map(str::to_owned).to_vec(),
        })
        .unwrap(),
    );
    let toc = sign_manifest(&built.manifest, &[key]).unwrap();
    let manifest = trust
        .verify_manifest(
            &toc,
            &ExpectedPack {
                pack_id: "group",
                bao_root: built.manifest.lcas_root,
                lcas_len: built.manifest.lcas_len,
                toolchain: &built.manifest.toolchain,
                modules: &[],
            },
        )
        .unwrap();
    let groups = manifest.modules[0].storage_groups();
    assert_eq!(groups.len(), 2);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let pack = PackRef {
        pack_id: "group".into(),
        bao_root: manifest.lcas_root.to_string(),
        size: manifest.lcas_len,
        manifest_size: toc.len() as u32,
        r2_url: format!("{origin}/pack"),
        outboard_url: format!("{origin}/tree"),
        ..pack(1, 0)
    };
    let expected: Vec<_> = groups
        .iter()
        .map(|g| built.outboard.align(g[0].stored_range()).unwrap())
        .collect();
    let server = std::thread::spawn(move || {
        let tree = built.outboard.encode();
        if !tree.is_empty() {
            let (mut socket, _) = listener.accept().unwrap();
            let mut input = BufReader::new(&socket);
            while input.read_line(&mut String::new()).unwrap() > 2 {}
            write!(
                socket,
                "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
                tree.len()
            )
            .unwrap();
            socket.write_all(&tree).unwrap();
        }
        for span in expected {
            let (mut socket, _) = listener.accept().unwrap();
            let mut input = BufReader::new(&socket);
            let mut request = String::new();
            while input.read_line(&mut request).unwrap() > 2 {}
            assert!(request.to_lowercase().contains(&format!(
                "bytes={}-{}",
                span.start,
                span.end - 1
            )));
            let data = &built.lcas[span.start as usize..span.end as usize];
            write!(socket,"HTTP/1.1 206 Partial Content\r\nConnection: close\r\nContent-Range: bytes {}-{}/{}\r\nContent-Length: {}\r\n\r\n",span.start,span.end-1,built.lcas.len(),data.len()).unwrap();
            socket.write_all(data).unwrap();
        }
    });
    let fetcher = HttpFetcher::new(FetchConfig {
        allow_loopback_http: true,
        max_attempts: 1,
        ..Default::default()
    });
    if check_contention {
        let readers = scheduler.references.as_ref().unwrap().pin_all();
        // No budget means no HTTP. The fixture serves just one load.
        assert_eq!(
            scheduler
                .load_reference(&fetcher, &pack, &manifest)
                .unwrap(),
            ReferenceLoad::Deferred
        );
        drop(readers);
    }
    assert_eq!(
        scheduler
            .load_reference(&fetcher, &pack, &manifest)
            .unwrap(),
        ReferenceLoad::Installed
    );
    server.join().unwrap();
    let mut stale = pack.clone();
    stale.bao_root = hex::encode([9; 32]);
    assert!(scheduler
        .load_reference(&fetcher, &stale, &manifest)
        .is_err());
    (manifest, raw)
}

#[test]
fn full_custody_pool_defers_pinned_victims_then_challenges_a_new_pack() {
    let mut rig = Rig::new();
    // Two modules, five files each, eight slices per file. All 80 buffers
    // are in use long before the global 512-module limit.
    rig.scheduler.references = Some(References::scaled(10));
    let root = |salt, check| {
        let (m, _) = load_signed_group(&rig.scheduler, salt, check);
        *m.lcas_root.as_bytes()
    };
    let first = root(0, false);
    let second = root(1, false);
    let next = root(2, true);
    let refs = rig.scheduler.references.as_ref().unwrap();
    assert_eq!(
        (refs.count(first), refs.count(second), refs.count(next)),
        (0, 1, 1)
    );
    for i in 1..=10 {
        let worker = node(i, T1);
        rig.join(&worker);
        assert!(rig
            .holds(&worker, &[digest_key(&next)])
            .custody_challenge
            .is_some());
    }
    assert_eq!(
        (
            refs.next_start(3),
            refs.next_start(3),
            refs.next_start(3),
            refs.next_start(3)
        ),
        (0, 1, 2, 0)
    );
}

#[test]
fn signed_group_custody_resamples_private_and_ir_followers_in_manifest_order() {
    use pmev_scheduler::custody::{custody_digest, SLICE_LEN};
    let mut rig = Rig::new();
    let dir = rig.dir.path().join("no-custody-files");
    rig.scheduler = rig.scheduler.with_references(&dir).unwrap();
    let (manifest, raw) = load_signed_group(&rig.scheduler, 0, false);
    let mut nonces = HashSet::new();
    for i in [2, 4] {
        assert_eq!(manifest.modules[0].files[i].stored_len, 0);
        let hash = blake3::hash(&raw[i]);
        for j in 0..10 {
            let worker = node((10 * i + j) as u32, T1);
            rig.join(&worker);
            let c = rig
                .holds(&worker, &[digest_key(hash.as_bytes())])
                .custody_challenge
                .unwrap();
            assert_eq!(c.file_blake3, hash.to_string());
            let nonce = hash_of(&c.nonce).unwrap();
            assert!(nonces.insert(nonce));
            let start = c.byte_offset as usize;
            let answer =
                custody_digest(&nonce, &raw[i][start..start + SLICE_LEN as usize]).to_string();
            assert!(matches!(
                rig.scheduler.state().custody.answer(
                    &worker.worker_id,
                    &nonce,
                    Answer::Digest(&answer),
                    rig.now()
                ),
                Verdict::Passed { .. }
            ));
        }
    }
    assert!(!dir.exists());
}
