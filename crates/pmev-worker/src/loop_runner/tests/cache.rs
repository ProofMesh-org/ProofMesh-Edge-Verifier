// ---------------------------------------------------------------- 缓存与持有证明

#[test]
fn cache_deltas_are_numbered_and_repeated_until_acknowledged() {
    let mut cache = CacheReporter::new(7);
    assert_eq!(cache.diff(&HashSet::new()).delta_seq, 0);
    let first = cache.diff(&HashSet::from([1, 2]));
    assert_eq!(
        (first.incarnation, first.delta_seq, first.delta_added.len()),
        (7, 1, 2)
    );
    // 没有确认就原样重发，哪怕缓存又变了。
    assert_eq!(cache.next(None), first);
    cache.acknowledged(false);
    let second = cache.diff(&HashSet::from([2, 3]));
    assert_eq!(second.delta_seq, 2);
    assert_eq!(
        (second.delta_added, second.delta_evicted),
        (vec![3], vec![1])
    );
    cache.acknowledged(false);
    let many: HashSet<u64> = (10..10 + 2 * MAX_DELTA_KEYS as u64).collect();
    let third = cache.diff(&many);
    assert_eq!(
        third.delta_added.len() + third.delta_evicted.len(),
        MAX_DELTA_KEYS
    );
    assert_eq!(third.delta_evicted.len(), 2);
}

#[test]
fn a_requested_baseline_replaces_all_deltas() {
    let dir = tempfile::tempdir().unwrap();
    let store = LocalStore::open(dir.path().join("cas"), 1 << 20).unwrap();
    let key = |data: &[u8]| {
        store.put_bytes(blake3::hash(data), data).unwrap();
        digest_key(blake3::hash(data).as_bytes())
    };
    let mut cache = CacheReporter::new(7);
    let a = key(b"a");
    let first = cache.next(Some(&store));
    let baseline = first.baseline.as_ref().unwrap();
    assert_eq!((baseline.generation, baseline.covers_seq), (1, 0));
    let wire = base64::engine::general_purpose::STANDARD
        .decode(&baseline.filter_b64)
        .unwrap();
    assert!(BaselineFilter::decode(&wire).unwrap().contains(a));
    assert_eq!(cache.next(Some(&store)), first);
    cache.acknowledged(false);
    let b = key(b"b");
    assert_eq!(cache.next(Some(&store)).delta_added, [b]);
    cache.acknowledged(true);
    let report = cache.next(Some(&store));
    assert!(report.delta_seq == 0 && report.delta_added.is_empty());
    let baseline = report.baseline.clone().unwrap();
    assert_eq!((baseline.generation, baseline.covers_seq), (2, 1));
    let wire = base64::engine::general_purpose::STANDARD
        .decode(&baseline.filter_b64)
        .unwrap();
    let filter = BaselineFilter::decode(&wire).unwrap();
    assert!(filter.key_count() == 2 && filter.contains(a) && filter.contains(b));
    // 没有确认就原样重发；确认后接着原来的编号发增量。
    assert_eq!(cache.next(Some(&store)), report);
    cache.acknowledged(false);
    let c = key(b"c");
    let delta = cache.next(Some(&store));
    assert_eq!(
        (delta.delta_seq, delta.delta_added, delta.baseline),
        (2, vec![c], None)
    );
    cache.acknowledged(true);
    assert_eq!(cache.next(Some(&store)).baseline.unwrap().generation, 3);
}

#[test]
fn the_heartbeat_after_a_request_carries_the_baseline() {
    let center = Center::new();
    let engine = FakeEngine::new(|_, _| passed());
    drive(&center, &engine, &FakeHost::default(), quick(), |_| {
        center.wait("three heartbeats", |inner| inner.heartbeats.len() >= 3);
    });
    center.with(|inner| {
        let sent: Vec<bool> = inner
            .heartbeats
            .iter()
            .take(3)
            .map(|h| h.cache.baseline.is_some())
            .collect();
        assert_eq!(sent, [true, true, false]);
    });
}

#[test]
fn custody_answers_come_from_the_file_or_admit_its_absence() {
    let dir = tempfile::tempdir().unwrap();
    let store = LocalStore::open(dir.path().join("cas"), 1 << 20).unwrap();
    let data: Vec<u8> = (0..10_000u32).map(|n| (n % 251) as u8).collect();
    let hash = blake3::hash(&data);
    let _held = store.put_bytes(hash, &data).unwrap();
    let ask = |byte_offset, file: String| {
        let challenge = CustodyChallenge {
            file_blake3: file,
            byte_offset,
            nonce: "ab".repeat(32),
        };
        answer_custody(&challenge, Some(&store)).digest
    };
    let digest = |slice: &[u8]| {
        blake3::hash(&[&[0xab; 32][..], slice].concat())
            .to_hex()
            .to_string()
    };
    let known = hash.to_hex().to_string();
    assert_eq!(ask(4096, known.clone()), Some(digest(&data[4096..8192])));
    assert_eq!(ask(8192, known.clone()), Some(digest(&data[8192..])));
    assert_eq!(ask(10_000, known), None);
    assert_eq!(ask(0, "00".repeat(32)), None);
}

fn sample_prewarm_pack(id: &str, root_byte: u8) -> PackRef {
    PackRef {
        pack_id: id.into(),
        bao_root: hex::encode([root_byte; 32]),
        size: 4096,
        r2_url: format!("https://r2.example/{id}.lcas"),
        manifest_url: format!("https://r2.example/{id}.ltoc"),
        manifest_size: 256,
        outboard_url: format!("https://r2.example/{id}.obao"),
        dictionary_url: None,
        p2p_peers: vec![],
    }
}

#[test]
fn idle_worker_prewarms_packs_without_holding_a_job_lease() {
    let dir = tempfile::tempdir().unwrap();
    let status_file = dir.path().join("status.json");
    let center = Center::new();
    center.with(|inner| {
        inner.prewarm_packs = vec![
            sample_prewarm_pack("mathlib-0000", 1),
            sample_prewarm_pack("mathlib-0001", 2),
        ];
    });

    let seen = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen_ref = Arc::clone(&seen);
    let mut engine = FakeEngine::new(|_, _| passed());
    engine.prewarm = Box::new(move |pack, _cancel| {
        lock(&seen_ref).push(pack.pack_id.clone());
        PrewarmOutcome::Downloaded
    });

    let mut settings = quick();
    settings.status_file = Some(status_file.clone());
    drive(&center, &engine, &FakeHost::default(), settings, |_| {
        let deadline = Instant::now() + PATIENCE;
        while Instant::now() < deadline {
            if lock(&seen).len() == 2 {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(lock(&seen).as_slice(), ["mathlib-0000", "mathlib-0001"]);
        // Wait for one more heartbeat to flush updated prewarm counts into status.json.
        let hb_before = center.with(|inner| inner.heartbeats.len());
        center.wait("status refresh after prewarm", |inner| {
            inner.heartbeats.len() > hb_before
        });
    });

    center.with(|inner| {
        assert!(inner.starts.is_empty());
        assert!(inner.declines.is_empty());
    });
    let status: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&status_file).unwrap()).unwrap();
    assert_eq!(status["prewarm_packs_done"], 2);
    assert_eq!(status["prewarm_packs_total"], 2);
}

#[test]
fn incoming_job_cancels_prewarm_promptly_and_resumes_when_idle() {
    let center = Center::new();
    center.with(|inner| {
        inner.prewarm_packs = vec![sample_prewarm_pack("mathlib-0000", 3)];
    });

    let started_prewarm = Arc::new(AtomicBool::new(false));
    let cancelled_once = Arc::new(AtomicBool::new(false));
    let finished_prewarm = Arc::new(AtomicBool::new(false));
    let (s1, c1, f1) = (
        Arc::clone(&started_prewarm),
        Arc::clone(&cancelled_once),
        Arc::clone(&finished_prewarm),
    );
    let mut engine = FakeEngine::new(|_, _| passed());
    engine.prewarm = Box::new(move |_pack, cancel| {
        if !c1.load(Ordering::SeqCst) {
            s1.store(true, Ordering::SeqCst);
            let deadline = Instant::now() + Duration::from_secs(5);
            while Instant::now() < deadline {
                if cancel.load(Ordering::SeqCst) {
                    c1.store(true, Ordering::SeqCst);
                    return PrewarmOutcome::Cancelled;
                }
                thread::sleep(Duration::from_millis(5));
            }
            panic!("prewarm was not cancelled when job arrived");
        }
        f1.store(true, Ordering::SeqCst);
        PrewarmOutcome::Downloaded
    });

    drive(&center, &engine, &FakeHost::default(), quick(), |_| {
        let deadline = Instant::now() + PATIENCE;
        while !started_prewarm.load(Ordering::SeqCst) {
            assert!(Instant::now() < deadline, "prewarm never started");
            thread::sleep(Duration::from_millis(10));
        }
        center.with(|inner| inner.jobs.push_back(job(1)));
        center.wait("job submitted", |inner| inner.submissions.len() == 1);
        while !finished_prewarm.load(Ordering::SeqCst) {
            assert!(Instant::now() < deadline, "prewarm never resumed after job");
            thread::sleep(Duration::from_millis(10));
        }
    });
    assert!(cancelled_once.load(Ordering::SeqCst));
    assert!(finished_prewarm.load(Ordering::SeqCst));
}

#[test]
fn prewarm_capacity_exceeded_pauses_without_spinning() {
    let center = Center::new();
    center.with(|inner| {
        inner.prewarm_packs = vec![
            sample_prewarm_pack("mathlib-0000", 4),
            sample_prewarm_pack("mathlib-0001", 5),
        ];
    });
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_ref = Arc::clone(&calls);
    let mut engine = FakeEngine::new(|_, _| passed());
    engine.prewarm = Box::new(move |_pack, _cancel| {
        calls_ref.fetch_add(1, Ordering::SeqCst);
        PrewarmOutcome::CapacityExceeded
    });

    drive(&center, &engine, &FakeHost::default(), quick(), |_| {
        let deadline = Instant::now() + PATIENCE;
        while calls.load(Ordering::SeqCst) == 0 {
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(10));
        }
        thread::sleep(Duration::from_millis(150));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    });
}
