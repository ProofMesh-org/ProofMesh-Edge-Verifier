fn dag_diamond(id: &str) -> Value {
    let mut modules = Vec::new();
    let mut sources = serde_json::Map::new();
    let defs = "def Big.two : Nat := 2\n";
    let hash = |source: &str| hex::encode(Sha256::digest(source.as_bytes()));
    sources.insert(hash(defs), defs.into());
    modules.push(json!({
        "role":"definitions", "module_name":"Big.Defs",
        "source_sha256":hash(defs), "imports":["Init", "Init.Prelude"]
    }));
    for (name, deps, proposition, proof) in [
        ("Big.A", vec!["Big.Defs"], "Big.two = 2", "rfl"),
        ("Big.B", vec!["Big.Defs"], "2 = Big.two", "rfl"),
        (
            "Big.Root",
            vec!["Big.A", "Big.B"],
            "Big.two = Big.two",
            "Eq.trans Big.A.main Big.B.main",
        ),
    ] {
        let signature = format!("theorem {name}.main : {proposition}");
        let source = format!("{signature} := {proof}\n");
        modules.push(json!({
            "role":"proof", "module_name":name, "source_sha256":hash(&source),
            "imports":["Init"], "deps":deps, "signatures":[signature]
        }));
        sources.insert(hash(&source), source.into());
    }
    let manifest = json!({"schema_version":1, "root":"Big.Root", "modules":modules}).to_string();
    let job = payload_for(id, "lean4:dag-l2", "env-v1", &manifest);
    json!({"request":job["request"], "manifest":manifest, "sources":sources,
        "submitter_member_id":job["submitter_member_id"]})
}

/// Observe the isolated test database with a fresh short-lived read-only connection.
fn dag_modules(state: &Path) -> Vec<String> {
    let db = rusqlite::Connection::open_with_flags(
        state.join("store").join(DATABASE),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    let mut stmt = db.prepare(
        "SELECT request_id FROM jobs WHERE capability='lean4:dag-module' AND signed_payload IS NULL"
    ).unwrap();
    let rows = stmt.query_map([], |r| r.get(0)).unwrap();
    rows.collect::<Result<Vec<_>, _>>().unwrap()
}

async fn await_dag(
    host: &Host,
    job: &Value,
    server: &Process,
    worker: &Process,
    seconds: u64,
) -> Value {
    let id = job["request"]["request_id"].as_str().unwrap();
    let view = until(seconds, "no DAG receipt", [server, worker], async || {
        let (code, view) = host.status(id).await;
        assert_eq!(code, 200);
        (!view["signed"].is_null()).then_some(view)
    })
    .await;
    assert!(mac_is_valid(&DAG_KEY, &view["signed"]));
    let receipt: Value = serde_json::from_str(view["signed"]["payload"].as_str().unwrap()).unwrap();
    assert_eq!(
        receipt["outcome"],
        "passed",
        "{receipt}\nserver: {}\nworker: {}",
        checked_log(server),
        checked_log(worker)
    );
    assert_eq!(receipt.as_object().unwrap().len(), 19);
    assert_eq!(receipt["attempt"], view["attempts"]);
    assert_eq!(receipt["content_sha256"], job["request"]["content_sha256"]);
    assert_eq!(receipt["worker_id"], "dag-center");
    assert_eq!(receipt["request_id"], id);
    assert_eq!(receipt["capability"], "lean4:dag-l2");
    assert_eq!(receipt["trusted"], true);
    view["signed"].clone()
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs PMEV_TEST_WORKER, PMEV_TEST_LEAN, PMEV_KPROOF_EXPORT, PMEV_REPLAY and a sandbox"]
async fn real_dag_diamond_restart_official_only() {
    let RealChain {
        server,
        host,
        dir,
        _central,
        home,
        config,
        vars,
    } = real_chain_mode(false, true).await;
    // The signed Init base must include a real private sidecar. This tests
    // preflight of the inherited library, not user-supplied private artifacts.
    let sidecar = _central
        .path()
        .join("lean/lib/lean/Init/Prelude.olean.private");
    assert!(sidecar.is_file());
    let dag = Host::new(server.address("DAG_L2"), DAG_SUBMIT.as_str());
    let first = dag_diamond("diamond-one");
    assert_eq!(host.post_bytes("/v1/enqueue-dag", vec![]).await.0, 404);
    assert_eq!(dag.post("/v1/enqueue-dag", &first).await.0, 200);
    let worker = start_worker(home.path(), &config);
    let receipt = await_dag(&dag, &first, &server, &worker, 300).await;
    drop(worker);
    assert_eq!(dag_modules(dir.path()).len(), 3);
    let second = dag_diamond("diamond-two");
    assert_eq!(dag.post("/v1/enqueue-dag", &second).await.0, 200);
    until(
        120,
        "parallel branches not dispatched",
        [&server, &server],
        async || (dag_modules(dir.path()).len() == 5).then_some(()),
    )
    .await;
    // Legacy nodes cannot see the two waiting branches.
    assert_eq!(Node::new(&server, OTHER_TOKEN).claim(1).await.0, 204);
    drop(server);

    let restarted = launch_real_center(&vars).await;
    let dag = Host::new(restarted.address("DAG_L2"), DAG_SUBMIT.as_str());
    let ordinary = Host::new(restarted.address("L1"), SUBMIT);
    assert_eq!(dag.status("diamond-one").await.1["signed"], receipt);
    assert_eq!(
        dag.post("/v1/enqueue-dag", &second).await.1["status"],
        "replayed"
    );
    let mut settings: Value = serde_json::from_slice(&fs::read(&config).unwrap()).unwrap();
    settings["server_url"] = format!("http://{}", restarted.address("edge")).into();
    fs::write(&config, settings.to_string()).unwrap();
    let worker = start_worker(home.path(), &config);
    await_dag(&dag, &second, &restarted, &worker, 300).await;
    assert_eq!(dag.status("diamond-one").await.1["signed"], receipt);
    let modules = dag_modules(dir.path());
    assert_eq!(modules.len(), 6);
    for module in modules {
        assert_eq!(dag.status(&module).await.0, 404);
        assert_eq!(ordinary.status(&module).await.0, 404);
    }
    drop(worker);
    drop(restarted);

    // Change exactly one byte of the private copy without changing the signed
    // manifest or public .olean. No listener may open against the altered base.
    let mut bytes = fs::read(&sidecar).unwrap();
    bytes[0] ^= 1;
    fs::write(&sidecar, bytes).unwrap();
    let mut command = sandboxing(&common::real_server_binary());
    let mut altered = Process::spawn({
        command.envs(&vars);
        command
    });
    let end = Instant::now() + Duration::from_secs(120);
    while altered.child.try_wait().unwrap().is_none() {
        assert!(
            Instant::now() < end,
            "server accepted altered base: {}",
            checked_log(&altered)
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(!altered.child.wait().unwrap().success());
    let log = altered.rest();
    assert!(
        log.contains("DAG setup:") && !log.contains("listener="),
        "{log}"
    );
}

// -------------------------------------------------- full Mathlib cross-process E2E

const PRIME_LIBRARY: &str = "Mathlib.Data.Nat.Prime.Basic";
const CHAIN_LEN: usize = 10;

/// Every theorem uses the preceding one. The first uses a real Mathlib
/// theorem, so substituting an Init-only library must fail.
fn mathlib_chain() -> Value {
    let mut modules = Vec::new();
    let mut sources = serde_json::Map::new();
    let mut add = |mut module: Value, source: String| {
        let hash = hex::encode(Sha256::digest(source.as_bytes()));
        module["source_sha256"] = json!(hash);
        assert!(sources.insert(hash, source.into()).is_none());
        modules.push(module);
    };
    add(
        json!({"role":"definitions","module_name":"PrimeSeq.Defs","imports":[PRIME_LIBRARY]}),
        "def PrimeSeq.two : Nat := 2\n".into(),
    );
    let mut dep = "PrimeSeq.Defs".to_owned();
    let mut term = "Nat.prime_two".to_owned();
    for i in 1..=CHAIN_LEN {
        let name = format!("PrimeSeq.Link{i}");
        let sig = format!("theorem {name}.main : Nat.Prime PrimeSeq.two");
        add(
            json!({"role":"proof","module_name":name,"imports":[PRIME_LIBRARY],"deps":[dep],"signatures":[sig]}),
            format!("{sig} := {term}\n"),
        );
        term = format!("{name}.main");
        dep = name;
    }
    let manifest = json!({"schema_version":1, "root":dep, "modules":modules}).to_string();
    let job = payload_for("mathlib-chain", "lean4:dag-l2", "env-v1", &manifest);
    json!({"request":job["request"], "manifest":manifest, "sources":sources,
        "submitter_member_id":job["submitter_member_id"]})
}

#[test]
fn mathlib_chain_has_a_real_dependency_at_every_step() {
    let body = mathlib_chain();
    let plan = pmev_scheduler::dag_l2::Plan::parse(body["manifest"].as_str().unwrap()).unwrap();
    let sources: BTreeMap<String, String> =
        serde_json::from_value(body["sources"].clone()).unwrap();
    plan.check_sources(&sources).unwrap();
    let modules: Vec<_> = plan.modules().collect();
    assert_eq!(modules.len(), CHAIN_LEN + 1);
    for (i, module) in modules.iter().enumerate().skip(1) {
        let previous = &modules[i - 1].module_name;
        assert_eq!(&module.deps, std::slice::from_ref(previous));
        let term = if i == 1 {
            "Nat.prime_two".to_string()
        } else {
            format!("{previous}.main")
        };
        assert!(sources[&module.source_sha256].ends_with(&format!(":= {term}\n")));
    }
}

/// Linux, isolated loopback only. Include pack construction separately from
/// request latency. RSS sums count shared mappings once per process.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs real Lean 4.36, Mathlib, exporter, replay, worker, and delegated user scopes"]
async fn real_dag_mathlib_chain_official_only() {
    let dirs: Vec<_> = std::env::split_paths(&setting("PMEV_MATHLIB_PATH")).collect();
    let start = Instant::now();
    let published = publish_mathlib_closure(&dirs, &[PRIME_LIBRARY], false).await;
    let packing = start.elapsed();
    let state = tempfile::tempdir().unwrap();
    let center = tempfile::tempdir().unwrap();
    let review = install_mathlib_official_only(
        center.path(),
        "env-v1",
        TOOLCHAIN,
        &dirs,
        &[PRIME_LIBRARY.into()],
        &published.key,
    );
    let trust = state.path().join("trust.json");
    fs::write(&trust, published.root.to_string()).unwrap();
    let mut vars = edge_vars_packs(state.path(), &identity_host().await, &published.packs);
    vars.insert(
        "PM_VERIFY_EDGE_PACK_TRUST_ROOT".into(),
        trust.to_str().unwrap().into(),
    );
    vars.insert(
        "PM_VERIFY_CENTRAL_REVIEW".into(),
        review.to_str().unwrap().into(),
    );
    enable_dag_lane(&mut vars);
    let server = launch_real_center(&vars).await;
    let dag = Host::new(server.address("DAG_L2"), DAG_SUBMIT.as_str());
    let home = tempfile::tempdir().unwrap();
    let config = home.path().join("worker.json");
    let exporter = setting("PMEV_KPROOF_EXPORT");
    let cfg = json!({
        "server_url":format!("http://{}", server.address("edge")),
        "toolchains": { TOOLCHAIN: setting("PMEV_TEST_LEAN") },
        "pack_trust_root": published.root, "disk_reserve_gb": 1,
        "yield": {"when_active":false, "pause_on_battery":false, "min_battery_percent":0},
        "kproof_export":{"program":exporter, "sha256":sha256(&exporter),"lean_version":"4.36.0"}
    });
    fs::write(&config, cfg.to_string()).unwrap();
    let body = mathlib_chain();
    let monitor = ProcessTreeMonitor::start(server.child.id());
    let setup = start.elapsed();
    let request = Instant::now();
    assert_eq!(dag.post("/v1/enqueue-dag", &body).await.0, 200);
    let worker = start_worker(home.path(), &config);
    monitor.set_worker_pid(worker.child.id());
    let signed = await_dag(&dag, &body, &server, &worker, 1800).await;
    let elapsed = request.elapsed();
    let memory = monitor.finish();
    assert_eq!(dag_modules(state.path()).len(), CHAIN_LEN);
    assert_eq!(dag.status("mathlib-chain").await.1["signed"], signed);
    assert!(memory.peak_server_tree_kib > 0 && memory.peak_worker_tree_kib > 0);
    println!("[dag-mathlib] proofs={CHAIN_LEN} modules={} packs={} packing_ms={} setup_including_packing_ms={} request_ms={} server_rss_kib={} worker_rss_kib={} simultaneous_rss_kib={}",
        published.module_count, published.packs.len(), packing.as_millis(), setup.as_millis(), elapsed.as_millis(),
        memory.peak_server_tree_kib, memory.peak_worker_tree_kib, memory.peak_combined_tree_kib);
}
