use super::*;

// ------------------------------------------------------------- the real worker

/// Built beside the server unless `PMEV_TEST_WORKER` names another one.
pub(super) fn worker_binary() -> PathBuf {
    std::env::var_os("PMEV_TEST_WORKER").map_or_else(
        || {
            Path::new(env!("CARGO_BIN_EXE_pmev-server"))
                .with_file_name(format!("pmev-worker{}", std::env::consts::EXE_SUFFIX))
        },
        PathBuf::from,
    )
}

fn compile(module: &str, source: &str) -> Vec<u8> {
    let dir = tempfile::tempdir().unwrap();
    let file = dir
        .path()
        .join(module.replace('.', "/"))
        .with_extension("lean");
    std::fs::create_dir_all(file.parent().unwrap()).unwrap();
    std::fs::write(&file, source).unwrap();
    let output = dir.path().join("out.olean");
    let lean = format!("lean{}", std::env::consts::EXE_SUFFIX);
    let status = Command::new(setting("PMEV_TEST_LEAN").join("bin").join(lean))
        .current_dir(dir.path())
        .arg("-R")
        .arg(dir.path())
        .arg("-o")
        .arg(&output)
        .arg(&file)
        .status()
        .unwrap();
    assert!(status.success());
    std::fs::read(output).unwrap()
}

type Files = Arc<HashMap<&'static str, Bytes>>;

async fn file(
    State(files): State<Files>,
    UrlPath(name): UrlPath<String>,
    headers: HeaderMap,
) -> Response {
    let Some(body) = files.get(name.as_str()) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Some(range) = headers.get(header::RANGE) else {
        return body.clone().into_response();
    };
    let range = range.to_str().unwrap().strip_prefix("bytes=").unwrap();
    let (from, to) = range.split_once('-').unwrap();
    let (from, to): (usize, usize) = (from.parse().unwrap(), to.parse().unwrap());
    let content_range = format!("bytes {from}-{to}/{}", body.len());
    (
        StatusCode::PARTIAL_CONTENT,
        [(header::CONTENT_RANGE, content_range)],
        body.slice(from..=to),
    )
        .into_response()
}

struct Published {
    pack: PackRef,
    /// `pack_trust_root` of the worker configuration, and the trust file of the server.
    root: Value,
    key: SigningKey,
    /// The only module in it.
    object: Vec<u8>,
}

/// A signed pack with one module compiled by the real Lean, behind HTTP.
async fn publish() -> Published {
    let object = compile("Chain.Base", "def Chain.two : Nat := 2\n");
    let (moved, _) = relocate_group(&[&object], BASE_WINDOW.start).unwrap();
    let key = SigningKey::from_bytes(&[1; 32]);
    let online = SigningKey::from_bytes(&[3; 32]);
    let spec = PackSpec {
        pack_id: "chain-base",
        toolchain: TOOLCHAIN,
        epoch: 1,
        zstd_level: 3,
    };
    let module = ModuleInput {
        name: "Chain.Base",
        layout: ModuleLayout::Plain,
        files: vec![FileInput {
            kind: FileKind::Olean,
            data: &moved[0],
        }],
    };
    let built = build_pack(&spec, &[module], None).unwrap();
    let manifest = sign_manifest(&built.manifest, std::slice::from_ref(&key)).unwrap();
    let public = |key: &SigningKey| key.verifying_key().to_bytes();
    let root = json!({
        "version": 1,
        "base_keys": [hex::encode(public(&key))],
        "base_threshold": 1,
        "extension_keys": [hex::encode(public(&online))],
        "extension_threshold": 1,
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let pack = PackRef {
        pack_id: spec.pack_id.into(),
        bao_root: built.outboard.root().to_hex().to_string(),
        size: built.lcas.len() as u64,
        r2_url: format!("{base}/pack"),
        manifest_url: format!("{base}/manifest"),
        manifest_size: manifest.len() as u32,
        outboard_url: format!("{base}/outboard"),
        dictionary_url: None,
        p2p_peers: Vec::new(),
    };
    let files: Files = Arc::new(HashMap::from([
        ("pack", built.lcas.into()),
        ("manifest", manifest.into()),
        ("outboard", built.outboard.encode().into()),
    ]));
    let app = axum::Router::new()
        .route("/{name}", axum::routing::get(file))
        .with_state(files);
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    Published {
        pack,
        root,
        key,
        object: moved.concat(),
    }
}

/// On Linux in a scope of its own, as the sandbox needs a delegated cgroup.
pub(super) fn sandboxing(program: &Path) -> Command {
    if !cfg!(target_os = "linux") {
        return Command::new(program);
    }
    let mut command = Command::new("systemd-run");
    command
        .args(["--user", "--scope", "--quiet", "-p", "Delegate=yes", "--"])
        .arg(program);
    command
}

pub(super) fn start_worker(home: &Path, config: &Path) -> Process {
    start_member(home, config, WORKER_TOKEN)
}

pub(super) fn start_member(home: &Path, config: &Path, token: &str) -> Process {
    let mut command = sandboxing(&worker_binary());
    command
        .args(["start", "--config"])
        .arg(config)
        .env("HOME", home)
        .env("LOCALAPPDATA", home)
        .env("PMEV_WORKER_TOKEN", token);
    Process::spawn(command)
}

pub(super) fn checked_log(process: &Process) -> String {
    let log = process.log();
    check_redacted(&log);
    log
}

/// Polls until `done` returns something. The logs tell why it did not.
pub(super) async fn until<T>(
    seconds: u64,
    what: &str,
    processes: [&Process; 2],
    mut done: impl AsyncFnMut() -> Option<T>,
) -> T {
    let end = Instant::now() + Duration::from_secs(seconds);
    loop {
        if let Some(value) = done().await {
            return value;
        }
        assert!(
            Instant::now() < end,
            "{what}; server:\n{}\nworker:\n{}",
            checked_log(processes[0]),
            checked_log(processes[1])
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

pub(super) struct RealChain {
    pub(super) server: Process,
    pub(super) host: Host,
    pub(super) dir: tempfile::TempDir,
    pub(super) _central: tempfile::TempDir,
    pub(super) home: tempfile::TempDir,
    pub(super) config: PathBuf,
    pub(super) vars: Vars,
}

pub(super) async fn real_chain(with_sieve: bool) -> RealChain {
    real_chain_mode(with_sieve, false).await
}

pub(super) async fn real_chain_mode(with_sieve: bool, enable_dag: bool) -> RealChain {
    real_chain_configured(with_sieve, enable_dag, &identity_host().await, |_| {}).await
}

pub(super) async fn real_chain_configured(
    with_sieve: bool,
    enable_dag: bool,
    origin: &str,
    configure: impl FnOnce(&mut Vars),
) -> RealChain {
    let published = publish().await;
    let dir = tempfile::tempdir().unwrap();
    // The private Lean copy needs about 600 MB. DAG tests can place all their
    // files on a dedicated temporary volume, including a per-user tmpfs.
    let central = if enable_dag {
        tempfile::tempdir().unwrap()
    } else {
        let program = std::env::current_exe().unwrap();
        tempfile::tempdir_in(program.parent().unwrap()).unwrap()
    };
    let modules = [("Chain.Base", &published.object[..])];
    let review = if with_sieve {
        install(
            central.path(),
            "env-v1",
            TOOLCHAIN,
            &modules,
            &published.key,
        )
    } else {
        install_official_only(
            central.path(),
            "env-v1",
            TOOLCHAIN,
            &modules,
            &published.key,
        )
    };
    let trust = dir.path().join("trust.json");
    std::fs::write(&trust, published.root.to_string()).unwrap();
    let pack = serde_json::to_value(&published.pack).unwrap();
    let mut vars = edge_vars(dir.path(), origin, &pack);
    for (name, file) in [
        ("PM_VERIFY_EDGE_PACK_TRUST_ROOT", &trust),
        ("PM_VERIFY_CENTRAL_REVIEW", &review),
    ] {
        vars.insert(name.into(), file.to_str().unwrap().into());
    }
    if enable_dag {
        enable_dag_lane(&mut vars);
    }
    configure(&mut vars);
    let server = launch_real_center(&vars).await;
    let host = Host::new(server.address("L1"), SUBMIT);

    let home = tempfile::tempdir().unwrap();
    let config = home.path().join("worker.json");
    let exporter = setting("PMEV_KPROOF_EXPORT");
    let text = json!({
        "server_url": format!("http://{}", server.address("edge")),
        "toolchains": { TOOLCHAIN: setting("PMEV_TEST_LEAN") },
        "pack_trust_root": published.root,
        "disk_reserve_gb": 1,
        "yield": { "when_active": false, "pause_on_battery": false, "min_battery_percent": 0 },
        "kproof_export": {
            "program": exporter,
            "sha256": sha256(&exporter),
            "lean_version": "4.36.0",
        },
    });
    std::fs::write(&config, text.to_string()).unwrap();
    RealChain {
        server,
        host,
        dir,
        _central: central,
        home,
        config,
        vars,
    }
}

pub(super) fn enable_dag_lane(vars: &mut Vars) {
    for (name, value) in [
        ("PM_VERIFY_DAG_ENABLED", "1"),
        ("PM_VERIFY_DAG_ENVIRONMENT", "env-v1"),
        ("PM_VERIFY_DAG_BIND", "127.0.0.1:0"),
        ("PM_VERIFY_DAG_WORKER_ID", "dag-center"),
        ("PM_VERIFY_DAG_SUBMIT_TOKEN", DAG_SUBMIT.as_str()),
        ("PM_VERIFY_DAG_RECEIPT_KEY", DAG_KEY.as_str()),
    ] {
        vars.insert(name.into(), value.into());
    }
}

pub(super) async fn launch_real_center(vars: &Vars) -> Process {
    let mut command = sandboxing(&common::real_server_binary());
    command.envs(vars);
    let mut server = Process::spawn(command);
    if vars.contains_key("PM_VERIFY_DAG_ENABLED") {
        // The opt-in listener waits for the full compiler and kernel preflight.
        let end = Instant::now() + Duration::from_secs(420);
        while !server.log().contains("listener=\"edge\"") {
            assert!(
                server.child.try_wait().unwrap().is_none() && Instant::now() < end,
                "DAG center did not become ready: {}",
                checked_log(&server)
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
    server
}

// Generate independent ephemeral credentials for this test process.
// A restarted test center and its client must see the same pair.
fn ephemeral_value() -> String {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).unwrap();
    hex::encode(bytes)
}

pub(super) static DAG_SUBMIT: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(ephemeral_value);
pub(super) static DAG_KEY: std::sync::LazyLock<String> = std::sync::LazyLock::new(ephemeral_value);
