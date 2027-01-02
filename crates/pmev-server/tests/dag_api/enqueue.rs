#[tokio::test]
async fn a_dag_is_accepted_and_replayed_also_after_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let first = rig(dir.path()).await;
    let (code, ack) = first.host.post("/v1/enqueue-dag", &body("dag-1")).await;
    assert_eq!((code, &ack["status"]), (200, &json!("enqueued")), "{ack}");
    let (code, view) = first.host.status("dag-1").await;
    assert_eq!((code, &view["request"]), (200, &body("dag-1")["request"]));
    assert_eq!(
        (&view["state"], &view["signed"]),
        (&json!("queued"), &Value::Null)
    );
    drop(first);
    // The listener ends a moment after its sender is gone.
    tokio::time::sleep(Duration::from_millis(300)).await;

    let again = rig(dir.path()).await;
    let (code, ack) = again.host.post("/v1/enqueue-dag", &body("dag-1")).await;
    assert_eq!((code, &ack["status"]), (200, &json!("replayed")), "{ack}");
    assert_eq!(again.store.open_dags(LANE, 10).unwrap(), ["dag-1"]);
    let record = again.store.dag(LANE, "dag-1").unwrap().unwrap();
    let plan = Plan::parse(&record.payload.source).unwrap();
    let progress = Progress::from_json(&plan, &record.progress).unwrap();
    assert_eq!(progress.ready(&plan), ["Big.Defs"]);
    assert_eq!(
        again.store.dag_source(LANE, "dag-1", &sha(DEFS)).unwrap(),
        DEFS
    );
}

#[tokio::test]
async fn changed_content_under_a_known_id_is_a_conflict() {
    let dir = tempfile::tempdir().unwrap();
    let rig = rig(dir.path()).await;
    let good = body("dag-1");
    assert_eq!(rig.host.post("/v1/enqueue-dag", &good).await.0, 200);
    let before = rig.store.dag(LANE, "dag-1").unwrap();

    let mut other_request = good.clone();
    other_request["request"]["work_version"] = json!(2);
    let mut other_member = good.clone();
    other_member["submitter_member_id"] = json!("member-other");
    let (mut changed, mut sources) = manifest();
    sources[0] = "def Big.two : Nat := 1 + 1\n".into();
    changed["modules"][0]["source_sha256"] = json!(sha(&sources[0]));
    let other_sources = body_of("dag-1", &changed, &sources);
    for changed in [other_request, other_member, other_sources] {
        let answer = rig.host.post("/v1/enqueue-dag", &changed).await;
        assert_eq!(answer, (409, error("request_conflict")));
    }
    assert_eq!(rig.store.dag(LANE, "dag-1").unwrap(), before);
}

#[tokio::test]
async fn bad_submissions_are_refused_and_not_stored() {
    let dir = tempfile::tempdir().unwrap();
    let rig = rig(dir.path()).await;
    type Change = fn(&mut Value, &mut Vec<String>);
    let cases: &[(Change, &str)] = &[
        (
            |m, _| m["modules"][1]["deps"] = json!(["Big.Root"]),
            "the dependencies form a cycle",
        ),
        (
            |m, _| m["modules"][1]["deps"] = json!(["Big.Gone"]),
            "module Big.A needs Big.Gone, which is not listed",
        ),
        (
            |m, _| m["modules"][2]["module_name"] = json!("Big.A"),
            "module Big.A is listed twice",
        ),
        (
            |m, _| m["modules"] = json!(vec![m["modules"][0].clone(); 66]),
            "a manifest holds 1 to 65 modules",
        ),
        (|m, _| m["extra"] = json!(1), "the manifest is malformed"),
        (
            |_, s| drop(s.remove(1)),
            "the source of module Big.A is missing",
        ),
        (|_, s| s.push("x".into()), "a source belongs to no module"),
    ];
    for (change, detail) in cases {
        let (mut manifest, mut sources) = manifest();
        change(&mut manifest, &mut sources);
        let answer = rig
            .host
            .post("/v1/enqueue-dag", &body_of("dag-1", &manifest, &sources))
            .await;
        let expected = json!({ "error": "manifest_rejected", "detail": detail });
        assert_eq!(answer, (422, expected));
    }

    type Edit = fn(&mut Value);
    let cases: &[(Edit, u16, &str)] = &[
        // A forged source under the digest of the right one.
        (
            |b| b["sources"][sha(DEFS)] = json!("def Big.two : Nat := 3\n"),
            422,
            "manifest_rejected",
        ),
        // The digest of the request is over the bytes, not over the JSON value.
        (
            |b| b["manifest"] = json!(format!("{} ", b["manifest"].as_str().unwrap())),
            400,
            "invalid_request",
        ),
        (
            |b| b["request"]["work_version"] = json!(0),
            400,
            "invalid_request",
        ),
        (|b| b["trusted"] = json!(true), 422, "invalid_request"),
        (
            |b| b["submitter_member_id"] = json!("\n"),
            400,
            "invalid_request",
        ),
        (
            |b| b["request"]["environment_id"] = json!("env-v1"),
            422,
            "scope_mismatch",
        ),
        (
            |b| b["request"]["capability"] = json!(MODULE_CAPABILITY),
            422,
            "scope_mismatch",
        ),
    ];
    for (i, (change, code, name)) in cases.iter().enumerate() {
        let mut bad = body("dag-1");
        change(&mut bad);
        let (status, answer) = rig.host.post("/v1/enqueue-dag", &bad).await;
        assert_eq!(
            (status, &answer["error"]),
            (*code, &json!(name)),
            "case {i}"
        );
    }
    let (status, _) = rig.host.post_bytes("/v1/enqueue-dag", b"{".to_vec()).await;
    assert_eq!(status, 400);
    assert_eq!(rig.host.status("dag-1").await, (404, error("not_found")));
    assert!(rig.store.open_dags(LANE, 10).unwrap().is_empty());
}

#[tokio::test]
async fn mode_m_rejects_untrusted_commands_before_any_job_is_written() {
    let dir = tempfile::tempdir().unwrap();
    let rig = rig(dir.path()).await;
    for (index, command) in [
        (0, "set_option maxHeartbeats 0"),
        (0, "#eval 1"),
        (0, "instance : Inhabited Nat := ⟨0⟩"),
        (0, "module"),
        (0, "import all X"),
        (0, "@[simp] def Big.s : Nat := 1"),
        (1, "set_option maxHeartbeats 1"),
    ] {
        let (mut manifest, mut sources) = manifest();
        sources[index] = format!("{command}\n{}", sources[index]);
        manifest["modules"][index]["source_sha256"] = json!(sha(&sources[index]));
        let answer = rig
            .host
            .post("/v1/enqueue-dag", &body_of("mode-m", &manifest, &sources))
            .await;
        assert_eq!(
            (answer.0, &answer.1["error"]),
            (422, &json!("manifest_rejected"))
        );
        assert!(!answer.1.to_string().contains("set_option"));
    }
    for name in ["Lake", "Lake.DSL", "all"] {
        let (mut manifest, sources) = manifest();
        manifest["modules"][0]["imports"] = json!([name]);
        let answer = rig
            .host
            .post("/v1/enqueue-dag", &body_of("mode-m", &manifest, &sources))
            .await;
        assert_eq!(answer.0, 422, "{name}");
        assert_eq!(answer.1["detail"], "module Big.Defs is outside Mode-M");
    }
    let (mut manifest, sources) = manifest();
    manifest["modules"][1]["signatures"][0] =
        json!("theorem Big.A.main : True\nset_option pp.all true");
    let answer = rig
        .host
        .post("/v1/enqueue-dag", &body_of("mode-m", &manifest, &sources))
        .await;
    assert_eq!(answer.0, 422);
    assert_eq!(answer.1["detail"], "module Big.A is outside Mode-M");
    assert_eq!(rig.host.status("mode-m").await.0, 404);
    assert!(rig.store.open_dags(LANE, 10).unwrap().is_empty());
}

#[tokio::test]
async fn grayscale_dag_enforces_64_modules_16_mib_definitions_2_mib_and_module_4_mib_limits() {
    use pmev_scheduler::dag_l2::{
        MAX_DAG_MODULE_SOURCE_BYTES, MAX_DEFINITIONS_SOURCE_BYTES, MAX_HOST_ANCHOR_HEADROOM_BYTES,
        MAX_MODULES, MAX_TOTAL_SOURCE_BYTES, MAX_USER_MODULES, MAX_USER_TOTAL_SOURCE_BYTES,
    };

    assert_eq!(MAX_BODY_BYTES, 32 * 1024 * 1024);

    let dir = tempfile::tempdir().unwrap();
    let rig = rig(dir.path()).await;

    // 1) Definitions > 2 MiB is immediately rejected with error == "definitions_budget_exceeded".
    let defs_head = "def Big.two : Nat := 2\n";
    let over_defs = format!(
        "{defs_head}{}",
        " ".repeat(MAX_DEFINITIONS_SOURCE_BYTES + 1 - defs_head.len())
    );
    let (mut bad_defs_manifest, mut bad_defs_sources) = manifest();
    bad_defs_sources[0] = over_defs;
    bad_defs_manifest["modules"][0]["source_sha256"] = json!(sha(&bad_defs_sources[0]));
    let (code, answer) = rig
        .host
        .post(
            "/v1/enqueue-dag",
            &body_of("dag-defs-over", &bad_defs_manifest, &bad_defs_sources),
        )
        .await;
    assert_eq!(code, 422, "{answer}");
    assert_eq!(answer["error"], "definitions_budget_exceeded");

    // 2) Single proof module > 4 MiB is rejected before persistence.
    let proof_head = "theorem Big.A.main : Big.two = 2 := rfl\n";
    let over_mod = format!(
        "{proof_head}{}",
        " ".repeat(MAX_DAG_MODULE_SOURCE_BYTES + 1 - proof_head.len())
    );
    let (mut bad_mod_manifest, mut bad_mod_sources) = manifest();
    bad_mod_sources[1] = over_mod;
    bad_mod_manifest["modules"][1]["source_sha256"] = json!(sha(&bad_mod_sources[1]));
    let (code, answer) = rig
        .host
        .post(
            "/v1/enqueue-dag",
            &body_of("dag-mod-over", &bad_mod_manifest, &bad_mod_sources),
        )
        .await;
    assert_eq!(code, 422, "{answer}");
    assert_eq!(answer["error"], "manifest_rejected");

    // 3) 64 user modules (exact 16 MiB user sources) + 1 Host `PmSeal.Anchor` seal root module
    //    (= 65 modules, exact 16 MiB + 64 KiB total source) is 100% admitted!
    let mut modules = Vec::with_capacity(MAX_MODULES);
    let mut sources = Vec::with_capacity(MAX_MODULES);
    modules.push(json!({
        "module_name": "Big.Defs",
        "role": "definitions",
        "source_sha256": sha(DEFS),
        "imports": ["Init"],
    }));
    sources.push(DEFS.to_owned());
    let remaining_user = MAX_USER_TOTAL_SOURCE_BYTES - DEFS.len();
    let user_proof_count = MAX_USER_MODULES - 1;
    for idx in 0..user_proof_count {
        let target_len = remaining_user / user_proof_count
            + usize::from(idx < remaining_user % user_proof_count);
        let name = format!("Big.P{idx}");
        let sig = format!("theorem {name}.main : Big.two = 2");
        let head = format!("{sig} := rfl\n");
        let code = format!("{head}{}", " ".repeat(target_len - head.len()));
        let deps = if idx == 0 {
            json!(["Big.Defs"])
        } else {
            json!(["Big.Defs", format!("Big.P{}", idx - 1)])
        };
        modules.push(json!({
            "module_name": name,
            "role": "proof",
            "source_sha256": sha(&code),
            "deps": deps,
            "imports": ["Init"],
            "signatures": [sig],
        }));
        sources.push(code);
    }
    assert_eq!(modules.len(), MAX_USER_MODULES);
    assert_eq!(
        sources.iter().map(String::len).sum::<usize>(),
        MAX_USER_TOTAL_SOURCE_BYTES
    );

    let anchor_sig = format!("{:<16384}", "theorem PmSeal.Anchor.goal : Big.two = 2");
    let anchor_head = format!("{anchor_sig} := Big.P{}.main\n", user_proof_count - 1);
    let anchor_code = format!(
        "{anchor_head}{}",
        " ".repeat(MAX_HOST_ANCHOR_HEADROOM_BYTES - anchor_head.len())
    );
    modules.push(json!({
        "module_name": "PmSeal.Anchor",
        "role": "proof",
        "source_sha256": sha(&anchor_code),
        "deps": ["Big.Defs", format!("Big.P{}", user_proof_count - 1)],
        "imports": ["Init"],
        "signatures": [anchor_sig],
    }));
    sources.push(anchor_code);
    assert_eq!(modules.len(), MAX_MODULES);
    assert_eq!(
        sources.iter().map(String::len).sum::<usize>(),
        MAX_TOTAL_SOURCE_BYTES
    );

    let ok_manifest = json!({
        "schema_version": 1,
        "root": "PmSeal.Anchor",
        "modules": modules,
    });
    let (code, ack) = rig
        .host
        .post(
            "/v1/enqueue-dag",
            &body_of("dag-65-16m-anchor", &ok_manifest, &sources),
        )
        .await;
    assert_eq!((code, &ack["status"]), (200, &json!("enqueued")), "{ack}");
    assert_eq!(
        rig.store.open_dags(LANE, 10).unwrap(),
        ["dag-65-16m-anchor"]
    );

    let mut oversized = ok_manifest.clone();
    oversized["modules"][MAX_MODULES - 1]["signatures"][0] = json!(format!("{anchor_sig} "));
    let (status, error) = rig
        .host
        .post(
            "/v1/enqueue-dag",
            &body_of("long-sig", &oversized, &sources),
        )
        .await;
    assert_eq!(status, 422);
    assert_eq!(error["error"], "manifest_rejected");
    assert_eq!(rig.host.status("long-sig").await.0, 404);

    // 4) > 16 MiB + 64 KiB total source (422) and 66 modules (422) are rejected.
    let mut over_total_sources = sources.clone();
    over_total_sources.last_mut().unwrap().push(' ');
    let mut over_total_manifest = ok_manifest.clone();
    over_total_manifest["modules"][MAX_MODULES - 1]["source_sha256"] =
        json!(sha(over_total_sources.last().unwrap()));
    let (code, answer) = rig
        .host
        .post(
            "/v1/enqueue-dag",
            &body_of("dag-over-16m64k", &over_total_manifest, &over_total_sources),
        )
        .await;
    assert_eq!(code, 422, "{answer}");
    assert_eq!(answer["error"], "manifest_rejected");

    let mut over_66_sources = sources;
    let extra_code = "theorem PmSeal.Extra.goal : Big.two = 2 := PmSeal.Anchor.goal\n".to_owned();
    let mut over_66_manifest = ok_manifest;
    over_66_manifest["modules"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "module_name": "PmSeal.Extra",
            "role": "proof",
            "source_sha256": sha(&extra_code),
            "deps": ["Big.Defs", "PmSeal.Anchor"],
            "imports": ["Init"],
            "signatures": ["theorem PmSeal.Extra.goal : Big.two = 2"],
        }));
    over_66_manifest["root"] = json!("PmSeal.Extra");
    over_66_sources.push(extra_code);
    let (code, answer) = rig
        .host
        .post(
            "/v1/enqueue-dag",
            &body_of("dag-66-over", &over_66_manifest, &over_66_sources),
        )
        .await;
    assert_eq!(code, 422, "{answer}");
    assert_eq!(answer["error"], "manifest_rejected");
    assert_eq!(answer["detail"], "a manifest holds 1 to 65 modules");
}
