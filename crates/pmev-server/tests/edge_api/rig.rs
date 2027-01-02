// ---------------------------------------------------------------- the Host

#[derive(Default)]
struct Members {
    /// Token to member and role.
    known: Mutex<HashMap<String, (String, String)>>,
    calls: AtomicUsize,
    down: Mutex<bool>,
}

async fn health(
    State(members): State<Arc<Members>>,
    headers: HeaderMap,
) -> Result<Json<Value>, StatusCode> {
    members.calls.fetch_add(1, Ordering::SeqCst);
    if *members.down.lock().unwrap() {
        return Err(StatusCode::BAD_GATEWAY);
    }
    let token = headers["authorization"].to_str().unwrap();
    let token = token.strip_prefix("Bearer ").unwrap();
    match members.known.lock().unwrap().get(token) {
        Some((member, role)) => Ok(Json(json!({
            "ok": true, "member_id": member, "role": role,
        }))),
        None => Err(StatusCode::UNAUTHORIZED),
    }
}

// ----------------------------------------------------------------- the rig

struct Rig {
    dir: Arc<TempDir>,
    store: Store,
    metrics: Arc<Metrics>,
    vault: Vault,
    canaries: Arc<CanaryDesk>,
    packs: Option<Arc<PackIndex>>,
    wake: Arc<Notify>,
    members: Arc<Members>,
    capacity_reports: CapacityReports,
    address: SocketAddr,
    http: reqwest::Client,
    stop: watch::Sender<bool>,
    tasks: JoinSet<()>,
}

impl Drop for Rig {
    fn drop(&mut self) {
        let _ = self.stop.send(true);
    }
}

async fn rig() -> Rig {
    rig_with(EdgeHooks::default(), |_| {}).await
}

async fn rig_with(hooks: EdgeHooks, change: impl FnOnce(&mut EdgeConfig)) -> Rig {
    rig_in(Arc::new(TempDir::new().unwrap()), hooks, change).await
}

/// On a state directory that may have been used before.
async fn rig_in(dir: Arc<TempDir>, hooks: EdgeHooks, change: impl FnOnce(&mut EdgeConfig)) -> Rig {
    rig_with_store(dir, hooks, change, |_| {}).await
}

async fn rig_with_store(
    dir: Arc<TempDir>,
    hooks: EdgeHooks,
    change: impl FnOnce(&mut EdgeConfig),
    configure: impl FnOnce(&mut StoreOptions),
) -> Rig {
    let mut tasks = JoinSet::new();
    let (stop, shutdown) = watch::channel(false);
    let members = Arc::new(Members::default());
    let host = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let host_origin = format!("http://{}", host.local_addr().unwrap());
    let app = Router::new()
        .route("/api/health", get(health))
        .with_state(members.clone());
    let mut host_shutdown = shutdown.clone();
    tasks.spawn(async move {
        axum::serve(host, app)
            .with_graceful_shutdown(async move { stopped(&mut host_shutdown).await })
            .await
            .unwrap()
    });

    let pack = PackRef {
        pack_id: "mathlib-base".into(),
        bao_root: "ab".repeat(32),
        size: 1 << 20,
        r2_url: "https://packs.example.org/base.pack".into(),
        manifest_url: "https://packs.example.org/base.json".into(),
        manifest_size: 4096,
        outboard_url: "https://packs.example.org/base.obao".into(),
        dictionary_url: None,
        p2p_peers: vec![],
    };
    let environment = EdgeEnvironment {
        toolchain: TOOLCHAIN.into(),
        base_packs: vec![pack],
        extension_packs: vec![],
    };
    let mut edge = EdgeConfig {
        formal_compute: false,
        formal_reviewer_worker: None,
        formal_callback: None,
        draft_probation: false,
        draft_probation_percent: 100,
        r2: None,
        bind: "127.0.0.1:0".parse().unwrap(),
        environments: BTreeMap::from([(ENVIRONMENT.to_owned(), environment)]),
        trusted_proxies: vec!["127.0.0.1".parse().unwrap()],
        auth_ttl: Duration::from_secs(60),
        source_per_minute: 100_000,
        worker_per_minute: 100_000,
        max_connections: 64,
        central_members: BTreeSet::new(),
        upload_timeouts: UploadTimeouts {
            idle: Duration::from_secs(2),
            total: Duration::from_secs(20),
        },
        max_kproof_bytes: 64 << 20,
        upload_stall: Duration::from_secs(120),
        max_unstarted: Duration::from_secs(600),
        pack_trust: None,
        trust_root_base_url: None,
        min_trust_root_version: None,
        module_indexes: Arc::default(),
    };
    change(&mut edge);
    let lanes = config(&vars(dir.path())).lanes;
    // Members that faulted on a job get it back soon.
    let mut options = StoreOptions {
        retry_backoff_ms: 500,
        max_transient_failures: 2,
        ..StoreOptions::default()
    };
    configure(&mut options);
    let store = Store::open(&dir.path().join("store"), options).unwrap();
    let wake = Arc::new(Notify::new());
    let limits = edge.connection_limits();
    let metrics = Arc::new(Metrics::default());
    let capacity_reports = metrics.capacity_reports();
    let service = edge_api::build(EdgeSetup {
        config: edge,
        state_dir: dir.path(),
        lanes: &lanes,
        host_origin: &host_origin,
        store: store.clone(),
        metrics: metrics.clone(),
        wake: wake.clone(),
        hooks,
        shutdown: shutdown.clone(),
    })
    .unwrap();
    // The order of `app::start`.
    service.recover.await;
    for task in service.tasks {
        tasks.spawn(task);
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tasks.spawn(serve(listener, service.router, limits, shutdown));
    Rig {
        dir,
        store,
        metrics,
        vault: service.vault,
        canaries: service.canaries,
        packs: service.packs,
        wake,
        members,
        capacity_reports,
        address,
        http: reqwest::Client::builder().no_proxy().build().unwrap(),
        stop,
        tasks,
    }
}

fn lean_payload(id: &str, capability: &str, source: &str) -> LeanPayload {
    serde_json::from_value(payload_for(id, capability, ENVIRONMENT, source)).unwrap()
}

impl Rig {
    /// Like Server::wait, drain the listener and background tasks before reopening
    /// the state directory. A leftover Store clone must fail the very first open.
    async fn shutdown(mut self) {
        self.stop.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(20), async {
            while let Some(task) = self.tasks.join_next().await {
                task.unwrap();
            }
            // The canary loops can exit on shutdown while a blocking round
            // still owns the desk and its Store. Drain it before the first reopen.
            while Arc::get_mut(&mut self.canaries).is_none() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("edge listener, background task or canary round did not stop");
    }

    fn enqueue(&self, id: &str) {
        self.enqueue_as(lean_payload(id, "lean4:l1", GOOD), JobSchedule::default());
    }

    fn enqueue_as(&self, payload: LeanPayload, schedule: JobSchedule) {
        let job = NewJob {
            lane_id: "L1".into(),
            payload,
            request_envelope: None,
            schedule,
        };
        self.store.enqueue(job, now_ms()).unwrap();
        self.wake.notify_waiters();
    }

    fn state(&self, id: &str) -> InternalJobState {
        self.store.job("L1", id).unwrap().unwrap().state
    }

    async fn until(&self, id: &str, state: InternalJobState) {
        self.eventually(&format!("{id} in {state:?}"), |rig| rig.state(id) == state)
            .await;
    }

    /// A member with its own token and network, not yet known to the listener.
    fn stranger(&self, number: u8, role: &str) -> Node<'_> {
        let token = format!("pmt_secret{number:02}x7Qw9");
        let member = format!("member-{number}");
        let entry = (member, role.to_owned());
        self.members
            .known
            .lock()
            .unwrap()
            .insert(token.clone(), entry);
        Node {
            rig: self,
            worker_id: edge_worker_id(&token),
            address: format!("20.{number}.0.1"),
            token,
        }
    }

    async fn node(&self, number: u8) -> Node<'_> {
        let node = self.stranger(number, "trusted_verifier");
        assert_eq!(node.heartbeat(true).await.0, 200);
        node
    }

    /// The job behind a handle, and whether it is a canary.
    fn behind(&self, lease: &LeaseRef) -> (String, bool) {
        let found = self.store.find_lease(&lease.lease_id).unwrap().unwrap();
        (found.lease.request_id, found.canary)
    }

    async fn eventually(&self, what: &str, condition: impl Fn(&Self) -> bool) {
        let end = Instant::now() + Duration::from_secs(10);
        while !condition(self) {
            assert!(Instant::now() < end, "never happened: {what}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    fn rendered(&self) -> String {
        let mut out = String::new();
        self.metrics.render(&mut out);
        out
    }

    fn staged(&self) -> usize {
        let dir: PathBuf = self.dir.path().join("edge").join("incoming");
        std::fs::read_dir(dir).unwrap().count()
    }
}

fn signer(dir: &TempDir) -> ReceiptSigner {
    lane_signer(dir.path(), &config(&vars(dir.path())).lanes[0]).unwrap()
}

struct Bell(AtomicUsize);

impl FinalReview for Bell {
    fn notify(&self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}
