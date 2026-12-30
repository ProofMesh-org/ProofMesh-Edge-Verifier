#[cfg(windows)]
#[test]
fn same_host_plans_are_refused_where_they_cannot_be_checked() {
    let dir = tempfile::tempdir().unwrap();
    let mut vars = vars(dir.path());
    vars.insert(
        "PM_VERIFY_PLANS".into(),
        dir.path().to_str().unwrap().into(),
    );
    assert!(ServerConfig::load(&|name| Ok(vars.get(name).cloned())).is_err());
}

/// The plan the Host writes before `POST /v1/enqueue`.
#[cfg(unix)]
fn write_plan(
    directory: &std::path::Path,
    request_id: &str,
    mode: u32,
) -> (Value, std::path::PathBuf) {
    use std::os::unix::fs::PermissionsExt;
    let body = payload(request_id);
    let plan = json!({
        "request": body["request"], "source": body["source"],
        "signatures": body["signatures"], "allowed_imports": [],
        "lean": "/opt/secret-toolchain/bin/lean", "lake": "/opt/secret-toolchain/bin/lake",
        "directory": "/srv/secret-workspace", "revision": "a".repeat(40),
        "toolchain": "leanprover/lean4:v4.36.0", "manifest_sha256": "b".repeat(64),
        "timeout_secs": 180, "memory_mb": 4096,
    });
    let path = directory.join(pmev_contract::pm_v1::plan_file_name(request_id));
    std::fs::write(&path, plan.to_string()).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
    (body["request"].clone(), path)
}

#[cfg(unix)]
#[tokio::test]
async fn same_host_plan_limits_the_large_leaf_extension() {
    let dir = tempfile::tempdir().unwrap();
    let plans = tempfile::tempdir().unwrap();
    let mut env = vars(dir.path());
    env.insert(
        "PM_VERIFY_PLANS".into(),
        plans.path().to_str().unwrap().into(),
    );
    env.insert("PM_VERIFY_LARGE_LEAF_TIMEOUT_SECS".into(), "1200".into());
    let running = Running::start(config(&env)).await;
    let host = running.host("L1");
    for (id, timeout, expected) in [
        ("plan-default", None, 180),
        ("plan-short", Some(60), 180),
        ("plan-long", Some(600), 600),
    ] {
        let (_, path) = write_plan(plans.path(), id, 0o640);
        let mut plan: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        let source = format!(
            "theorem Demo.ok : True := trivial\n{}",
            " ".repeat(256 * 1024)
        );
        let body = payload_for(id, "lean4:l1", "env-v1", &source);
        plan["request"] = body["request"].clone();
        plan["source"] = body["source"].clone();
        if let Some(secs) = timeout {
            plan["timeout_secs"] = json!(secs);
        } else {
            plan.as_object_mut().unwrap().remove("timeout_secs");
        }
        std::fs::write(&path, plan.to_string()).unwrap();
        assert_eq!(host.post("/v1/enqueue", &body["request"]).await.0, 200);
        let job = running.store().job("L1", id).unwrap().unwrap();
        assert_eq!(job.schedule.timeout_secs, expected);
    }
    running.stop().await;
}

#[cfg(unix)]
#[tokio::test]
async fn same_host_plans_are_read_checked_and_stripped() {
    let dir = tempfile::tempdir().unwrap();
    let plans = tempfile::tempdir().unwrap();
    let mut vars = vars(dir.path());
    vars.insert(
        "PM_VERIFY_PLANS".into(),
        plans.path().to_str().unwrap().into(),
    );
    let running = Running::start(config(&vars)).await;
    let host = running.host("L1");
    let rejected = (422, error("plan_rejected"));

    let (request, path) = write_plan(plans.path(), "req-plan", 0o640);
    assert_eq!(
        host.post("/v1/enqueue", &request).await.1["status"],
        "enqueued"
    );
    assert!(path.exists(), "the Host deletes its plans itself");
    let stored = running.store().load_payload("L1", "req-plan").unwrap();
    assert!(!serde_json::to_string(&stored).unwrap().contains("/secret-"));
    // A repeat needs no plan any more, but it must be the same request.
    std::fs::remove_file(&path).unwrap();
    assert_eq!(
        host.post("/v1/enqueue", &request).await.1["status"],
        "replayed"
    );
    let mut changed = request.clone();
    changed["work_version"] = json!(5);
    assert_eq!(host.post("/v1/enqueue", &changed).await.0, 409);

    // Missing, readable by others, a link, a pipe, and the plan of another request.
    let request: Value = payload("req-missing")["request"].clone();
    assert_eq!(host.post("/v1/enqueue", &request).await, rejected);
    let (request, _) = write_plan(plans.path(), "req-open", 0o644);
    assert_eq!(host.post("/v1/enqueue", &request).await, rejected);
    let (request, path) = write_plan(plans.path(), "req-link", 0o640);
    let target = plans.path().join("elsewhere.json");
    std::fs::rename(&path, &target).unwrap();
    std::os::unix::fs::symlink(&target, &path).unwrap();
    assert_eq!(host.post("/v1/enqueue", &request).await, rejected);
    std::fs::remove_file(&path).unwrap();
    let made = std::process::Command::new("mkfifo")
        .arg("-m")
        .arg("640")
        .arg(&path)
        .status();
    assert!(made.unwrap().success());
    let started = Instant::now();
    assert_eq!(host.post("/v1/enqueue", &request).await, rejected);
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "blocked on a pipe"
    );
    let (_, other) = write_plan(plans.path(), "req-other", 0o640);
    let request = payload("req-swapped")["request"].clone();
    let name = pmev_contract::pm_v1::plan_file_name("req-swapped");
    std::fs::rename(other, plans.path().join(name)).unwrap();
    assert_eq!(host.post("/v1/enqueue", &request).await, rejected);
    running.stop().await;
}
