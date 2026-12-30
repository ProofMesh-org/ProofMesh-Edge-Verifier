// A genuinely private dependency in a signed external base. User submissions
// stay within Mode-M. The independent right branch only needs the definition.
#[cfg(target_os = "linux")]
fn private_base_diamond() -> Value {
    let mut modules = vec![];
    let mut sources = serde_json::Map::new();
    let mut add = |mut module: Value, source: String| {
        let hash = hex::encode(Sha256::digest(source.as_bytes()));
        module["source_sha256"] = json!(hash);
        assert!(sources.insert(hash, source.into()).is_none());
        modules.push(module);
    };
    add(
        json!({"module_name":"Trial.Defs","role":"definitions","imports":["Init"]}),
        "def Trial.two : Nat := 1 + 1\n".to_owned(),
    );
    for (name, deps, import, prop, proof) in [
        (
            "Trial.Left",
            vec!["Trial.Defs"],
            "Vault",
            "Vault.value = Trial.two",
            "rfl",
        ),
        (
            "Trial.Right",
            vec!["Trial.Defs"],
            "Init",
            "Trial.two + 1 = 3",
            "rfl",
        ),
        (
            "Trial.Root",
            vec!["Trial.Left", "Trial.Right"],
            "Vault",
            "Vault.value + 1 = 3",
            "Eq.trans (congrArg (fun n : Nat => n + 1) Trial.Left.main) Trial.Right.main",
        ),
    ] {
        let sig = format!("theorem {name}.main : {prop}");
        add(
            json!({"module_name":name,"role":"proof","imports":[import],"deps":deps,
            "signatures":[sig]}),
            format!("{sig} := {proof}\n"),
        );
    }
    let manifest = json!({"schema_version":1,"root":"Trial.Root","modules":modules}).to_string();
    let parent = payload_for("private-diamond", "lean4:dag-l2", "env-v1", &manifest);
    json!({"request":parent["request"],"manifest":manifest,"sources":sources,
            "submitter_member_id":parent["submitter_member_id"]})
}

#[cfg(target_os = "linux")]
fn build_vault(path: &Path, n: u32) {
    assert!(matches!(n, 2 | 3));
    fs::create_dir(path).unwrap();
    let source = format!(
        "module\nprivate def secretN : Nat := {n}\npublic def Vault.value : Nat := secretN\n"
    );
    fs::write(path.join("Vault.lean"), source).unwrap();
    let code = Command::new(setting("PMEV_TEST_LEAN").join("bin/lean"))
        .current_dir(path)
        .args(["-j1", "-o", "Vault.olean", "Vault.lean"])
        .status()
        .unwrap();
    assert!(code.success());
    for suffix in ["olean", "olean.server", "olean.private", "ir", "ir.sig"] {
        assert!(
            path.join(format!("Vault.{suffix}"))
                .metadata()
                .unwrap()
                .len()
                > 0
        );
    }
}

#[cfg(target_os = "linux")]
async fn assert_changed_library_refused(vars: &Vars, label: &str) {
    let mut cmd = sandboxing(&common::real_server_binary());
    cmd.envs(vars);
    let mut probe = Process::spawn(cmd);
    let deadline = Instant::now() + Duration::from_secs(240);
    while probe.child.try_wait().unwrap().is_none() {
        assert!(
            Instant::now() < deadline && !probe.log().contains("listener="),
            "altered signed input unexpectedly served"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(!probe.child.wait().unwrap().success());
    let log = probe.rest();
    assert!(!log.contains("listener="));
    assert!(log.contains("DAG setup:"), "unrelated failure on {label}");
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs Linux user scopes, real Lean, exporter, replay, server and worker"]
async fn real_dag_private_base_and_sidecars() {
    let lab = tempfile::tempdir().unwrap();
    let base = lab.path().join("library");
    let other = lab.path().join("changed");
    build_vault(&base, 2);
    build_vault(&other, 3);
    let file = "Vault.olean.private";
    for public in ["Vault.olean", "Vault.olean.server"] {
        assert_eq!(sha256(&base.join(public)), sha256(&other.join(public)));
    }
    assert_ne!(sha256(&base.join(file)), sha256(&other.join(file)));
    let sidecar_bytes = base.join(file).metadata().unwrap().len();
    let dirs = [base.clone()];
    let published = publish_mathlib_closure(&dirs, &["Vault"], false).await;
    assert_eq!(published.module_count, 1);
    assert_eq!(published.packs.len(), 1);
    let state = tempfile::tempdir().unwrap();
    let center = tempfile::tempdir().unwrap();
    let review = install_mathlib_official_only(
        center.path(),
        "env-v1",
        TOOLCHAIN,
        &dirs,
        &["Vault".to_owned()],
        &published.key,
    );
    let trust = state.path().join("trust.json");
    fs::write(&trust, published.root.to_string()).unwrap();
    let mut vars = edge_vars_packs(state.path(), &identity_host().await, &published.packs);
    vars.insert(
        "PM_VERIFY_EDGE_PACK_TRUST_ROOT".to_owned(),
        trust.to_str().unwrap().to_owned(),
    );
    vars.insert(
        "PM_VERIFY_CENTRAL_REVIEW".to_owned(),
        review.to_str().unwrap().to_owned(),
    );
    enable_dag_lane(&mut vars);
    let server = launch_real_center(&vars).await;
    let dag = Host::new(server.address("DAG_L2"), DAG_SUBMIT.as_str());
    let home = tempfile::tempdir().unwrap();
    let config = home.path().join("worker.json");
    let exporter = setting("PMEV_KPROOF_EXPORT");
    let cfg = json!({"server_url":format!("http://{}",server.address("edge")),
        "toolchains": {TOOLCHAIN:setting("PMEV_TEST_LEAN")},
        "pack_trust_root":published.root,"disk_reserve_gb":1,
        "yield":{"when_active":false,"pause_on_battery":false,"min_battery_percent":0},
        "kproof_export":{"program":exporter,"sha256":sha256(&exporter),"lean_version":"4.36.0"}});
    fs::write(&config, cfg.to_string()).unwrap();
    let body = private_base_diamond();
    let t = Instant::now();
    assert_eq!(dag.post("/v1/enqueue-dag", &body).await.0, 200);
    let worker = start_worker(home.path(), &config);
    let signed = await_dag(&dag, &body, &server, &worker, 600).await;
    let request = t.elapsed();
    let n = dag_modules(state.path()).len();
    assert_eq!(n, 3);
    assert_eq!(
        dag.post("/v1/enqueue-dag", &body).await.1["status"],
        "replayed"
    );
    assert!(dag.status("private-diamond").await.1["signed"] == signed);
    assert_eq!(dag_modules(state.path()).len(), 3);
    drop(worker);
    drop(server);
    // The original library is a disposable test copy. Never mix two compiled families.
    let missing = lab.path().join("hold.private");
    fs::rename(base.join(file), &missing).unwrap();
    assert_changed_library_refused(&vars, "missing").await;
    fs::rename(missing, base.join(file)).unwrap();
    fs::rename(&base, lab.path().join("correct")).unwrap();
    fs::rename(&other, &base).unwrap();
    assert_changed_library_refused(&vars, "changed").await;
    // Control: an unmodified base must reopen this same store with its original result.
    fs::rename(&base, &other).unwrap();
    fs::rename(lab.path().join("correct"), &base).unwrap();
    let recovered = launch_real_center(&vars).await;
    let dag = Host::new(recovered.address("DAG_L2"), DAG_SUBMIT.as_str());
    let (code, view) = dag.status("private-diamond").await;
    assert_eq!(code, 200);
    assert!(view["signed"] == signed);
    assert!(mac_is_valid(&DAG_KEY, &view["signed"]));
    println!("[private-diamond] packs=1 proofs={n} private_bytes={sidecar_bytes} request_ms={} replayed=1 missing_refused=1 changed_refused=1",request.as_millis());
}
