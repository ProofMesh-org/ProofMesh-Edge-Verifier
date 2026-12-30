/// Gate of milestone M5: every forged digest is caught. One hundred nodes claim to hold
/// the pack without a byte of it; half of them guess, the others stay silent.
#[tokio::test(flavor = "multi_thread")]
async fn every_forged_digest_is_caught() {
    let rig = rig().await;
    let now = Arc::new(AtomicU64::new(now_ms()));
    let clock = now.clone();
    let environment = EdgeEnvironment {
        toolchain: TOOLCHAIN.into(),
        base_packs: vec![rig.pack.public.clone()],
        extension_packs: vec![],
    };
    let scheduler = Scheduler::new(
        rig.store.clone(),
        &BTreeMap::from([("env-v1".to_owned(), environment)]),
        Arc::new(move || clock.load(Ordering::SeqCst)),
        Arc::new(|bytes| getrandom::fill(bytes).is_ok()),
    );
    let directory = rig.dir.path().join("references");
    let scheduler = Arc::new(scheduler.with_references(&directory).unwrap());
    rig.pack.load_into(&scheduler).await;
    let nodes: Vec<String> = (0..100)
        .map(|i| edge_worker_id(&format!("forger-{i}")))
        .collect();
    let filter = BaselineFilter::build(&[rig.pack.key()]).unwrap();
    let send = |worker_id: &str, claim: bool, custody_response| {
        let mut request = common::first_heartbeat(worker_id);
        request.custody_response = custody_response;
        request.cache.incarnation = 1;
        request.cache.baseline = claim.then(|| BaselineDigest {
            generation: 1,
            covers_seq: 0,
            filter_b64: STANDARD.encode(filter.encode()),
        });
        scheduler.heartbeat(false, &request).unwrap()
    };
    for (i, worker_id) in nodes.iter().enumerate() {
        common::register(&rig.store, worker_id);
        let asked = send(worker_id, true, None)
            .custody_challenge
            .expect("a challenge");
        let guess = CustodyResponse {
            nonce: asked.nonce,
            digest: Some(hex::encode(Sha256::digest(worker_id))),
        };
        send(worker_id, false, (i % 2 == 0).then_some(guess));
    }
    now.fetch_add(60_000, Ordering::SeqCst);
    send(&nodes[0], false, None);
    for worker_id in &nodes {
        let record = rig.store.worker(worker_id).unwrap().unwrap();
        assert_eq!((record.custody_passed, record.custody_failed), (0, 1));
    }
}
