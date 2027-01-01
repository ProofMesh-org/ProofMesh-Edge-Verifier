struct Rig {
    dir: Arc<TempDir>,
    pack: Arc<Pack>,
    store: Store,
    scheduler: Arc<Scheduler>,
    metrics: Arc<Metrics>,
    wake: Arc<Notify>,
    address: SocketAddr,
    http: reqwest::Client,
    stop: watch::Sender<bool>,
}

async fn rig() -> Rig {
    rig_in(Arc::new(TempDir::new().unwrap()), Arc::new(pack().await)).await
}

async fn rig_in(dir: Arc<TempDir>, pack: Arc<Pack>) -> Rig {
    let environment = EdgeEnvironment {
        toolchain: TOOLCHAIN.into(),
        base_packs: vec![pack.public.clone()],
        extension_packs: vec![],
    };
    let edge = EdgeConfig {
        formal_compute: false,
        idle_formal_probation: false,
        formal_reviewer_worker: None,
        formal_callback: None,
        draft_probation: false,
        draft_probation_percent: 100,
        r2: None,
        bind: "127.0.0.1:0".parse().unwrap(),
        environments: BTreeMap::from([("env-v1".to_owned(), environment)]),
        trusted_proxies: vec!["127.0.0.1".parse().unwrap()],
        central_members: BTreeSet::new(),
        auth_ttl: Duration::from_secs(60),
        source_per_minute: 100_000,
        worker_per_minute: 100_000,
        max_connections: 64,
        upload_timeouts: UploadTimeouts {
            idle: Duration::from_secs(2),
            total: Duration::from_secs(20),
        },
        max_kproof_bytes: 64 << 20,
        upload_stall: Duration::from_secs(120),
        max_unstarted: Duration::from_secs(600),
        pack_trust: Some(pack.trust.clone()),
        trust_root_base_url: None,
        min_trust_root_version: None,
        module_indexes: Arc::default(),
    };
    // A server that was just stopped may take a moment to let go of the store.
    let end = Instant::now() + Duration::from_secs(20);
    let store = loop {
        match Store::open(&dir.path().join("store"), StoreOptions::default()) {
            Err(StoreError::AlreadyOpen) if Instant::now() < end => {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            opened => break opened.unwrap(),
        }
    };
    let host_origin = identity_host().await;
    let wake = Arc::new(Notify::new());
    let (stop, shutdown) = watch::channel(false);
    let limits = edge.connection_limits();
    let metrics = Arc::new(Metrics::default());
    let service = edge_api::build(EdgeSetup {
        config: edge,
        state_dir: dir.path(),
        lanes: &config(&vars(dir.path())).lanes,
        host_origin: &host_origin,
        store: store.clone(),
        metrics: metrics.clone(),
        wake: wake.clone(),
        hooks: EdgeHooks::default(),
        shutdown: shutdown.clone(),
    })
    .unwrap();
    for task in service.tasks {
        tokio::spawn(task);
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(serve(listener, service.router, limits, shutdown));
    Rig {
        dir,
        pack,
        store,
        scheduler: service.scheduler,
        metrics,
        wake,
        address,
        http: reqwest::Client::builder().no_proxy().build().unwrap(),
        stop,
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        let _ = self.stop.send(true);
    }
}

impl Rig {
    /// The same state directory in a new process, as far as the server can tell.
    async fn restart(self) -> Self {
        let (dir, pack) = (self.dir.clone(), self.pack.clone());
        drop(self);
        rig_in(dir, pack).await
    }

    fn enqueue(&self, id: &str, submitter: &str, schedule: JobSchedule) {
        self.enqueue_at(id, submitter, schedule, now_ms());
    }

    fn enqueue_at(&self, id: &str, submitter: &str, schedule: JobSchedule, at_ms: u64) {
        let source = "theorem Demo.ok : True := trivial\n";
        let mut payload = payload_for(id, "lean4:l1", "env-v1", source);
        payload["submitter_member_id"] = submitter.into();
        let job = NewJob {
            lane_id: "L1".into(),
            payload: serde_json::from_value(payload).unwrap(),
            request_envelope: None,
            schedule,
        };
        self.store.enqueue(job, at_ms).unwrap();
    }

    fn leaf(&self, id: &str) {
        self.enqueue(id, "member-submitter", JobSchedule::default());
        self.wake.notify_waiters();
    }

    /// A node with a token, and so a member, of its own.
    async fn node(&self, name: &str, tier: MemoryTier) -> Node<'_> {
        let token = format!("pmt_{name}");
        let node = Node {
            rig: self,
            worker_id: edge_worker_id(&token),
            member_id: format!("member-{}", &hex::encode(Sha256::digest(&token))[..12]),
            token,
            tier,
            toolchain: TOOLCHAIN,
            seq: AtomicU64::new(0),
        };
        assert_eq!(
            node.heartbeat(true, CacheReport::default(), None)
                .await
                .custody_challenge,
            None
        );
        node
    }
}
