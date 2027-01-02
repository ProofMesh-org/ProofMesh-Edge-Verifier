#[tokio::test]
async fn plain_leaves_fit_a_busy_eight_gib_node_but_glue_keeps_its_budget() {
    let dir = tempfile::tempdir().unwrap();
    let running = Running::start(config(&vars(dir.path()))).await;
    let host = running.host("L1");
    for (id, capability, bench, estimate, priority) in [
        ("leaf", "lean4:l1", "lean4", 2_048, PRIORITY_NORMAL),
        ("draft", "lean4:l1-draft", "lean4", 2_048, PRIORITY_FAST),
        ("glue", "lean4:l1", "lean4-glue", 4_096, PRIORITY_GLUE),
    ] {
        let mut body = payload(id);
        body["request"]["capability"] = json!(capability);
        body["request"]["bench_id"] = json!(bench);
        assert_eq!(host.enqueue(&body).await.0, 200);
        let job = running.store().job("L1", id).unwrap().unwrap();
        assert_eq!(job.schedule.est_peak_ram_mb, estimate);
        assert_eq!(job.schedule.priority, priority);
        assert_eq!(job.schedule.escalation_allowed, bench != "lean4-glue");
    }
    running.stop().await;
}

#[tokio::test]
async fn small_leaves_need_explicit_narrow_imports_and_no_project_dependencies() {
    let dir = tempfile::tempdir().unwrap();
    let running = Running::start(config(&vars(dir.path()))).await;
    let host = running.host("L1");
    for (id, imports, estimate) in [
        (
            "modules",
            Some(json!(["Mathlib.Data.Nat.Basic", "Mathlib.Tactic"])),
            2_048,
        ),
        ("missing", None, 3_072),
        ("null", Some(Value::Null), 3_072),
        ("umbrella", Some(json!(["Mathlib"])), 3_072),
        (
            "mixed",
            Some(json!(["Mathlib.Tactic", "Project.Module"])),
            3_072,
        ),
        ("prefix", Some(json!(["MathlibExtra.Tactic"])), 3_072),
        ("other", Some(json!(["Std"])), 3_072),
    ] {
        for capability in ["lean4:l1", "lean4:l1-draft"] {
            let id = format!("{id}-{capability}");
            let mut body = payload(&id);
            body["request"]["capability"] = json!(capability);
            if let Some(imports) = &imports {
                body["allowed_imports"] = imports.clone();
            } else {
                body.as_object_mut().unwrap().remove("allowed_imports");
            }
            assert_eq!(host.enqueue(&body).await.0, 200, "{id}");
            let job = running.store().job("L1", &id).unwrap().unwrap();
            assert_eq!(job.schedule.est_peak_ram_mb, estimate, "{id}");
        }
    }
    for (field, value) in [
        ("target_module", json!("Project.Target")),
        ("required_modules", json!(["Mathlib.Tactic"])),
    ] {
        let mut body = payload(field);
        body["allowed_imports"] = json!(["Mathlib.Tactic"]);
        body[field] = value;
        assert_eq!(host.enqueue(&body).await.0, 200, "{field}");
        let job = running.store().job("L1", field).unwrap().unwrap();
        assert_eq!(job.schedule.est_peak_ram_mb, 4_096, "{field}");
    }
    running.stop().await;
}

#[tokio::test]
async fn small_leaf_estimate_checks_the_actual_guard_header() {
    let dir = tempfile::tempdir().unwrap();
    let running = Running::start(config(&vars(dir.path()))).await;
    let host = running.host("L1");
    let basic = "Mathlib.Data.Nat.Basic";
    let ring = "Mathlib.Tactic.Ring";
    for (case, header, allowed, estimate) in [
        ("empty-umbrella", "import Mathlib", &[][..], 4_096),
        (
            "hidden-umbrella",
            "import/- note -/Mathlib",
            &[basic],
            4_096,
        ),
        ("empty-module", "import Mathlib.Data.Nat.Basic", &[], 3_072),
        ("baseline", "import Lib.A", &[], 3_072),
        (
            "tactic-bundle",
            "import Mathlib.Tactic",
            &["Mathlib.Tactic"],
            3_072,
        ),
        (
            "submodule",
            "import Mathlib.Tactic.Ring.Basic",
            &[ring],
            3_072,
        ),
        (
            "extra-import",
            "import Mathlib.Data.Nat.Basic\nimport Mathlib.Tactic.Ring",
            &[basic],
            3_072,
        ),
        (
            "listed",
            "/- outer /- import Mathlib -/ end -/\r\n\timport\tMathlib.Tactic.Ring -- note\r\n\
             import Mathlib.Data.Nat.Basic",
            &[basic, ring],
            2_048,
        ),
        ("comment-only", "-- import Mathlib", &[], 2_048),
        ("unbalanced", "/- unclosed", &[], 3_072),
        ("ambiguous", "/-/- x -/\nimport Mathlib\n-- -/", &[], 3_072),
        ("quoted", "import «Mathlib»", &[], 3_072),
        ("late-import", "def x := 1\nimport Mathlib", &[], 3_072),
    ] {
        let source = format!("{header}\ntheorem Demo.ok : True := trivial\n");
        for capability in ["lean4:l1", "lean4:l1-draft"] {
            let id = format!("{case}-{capability}");
            let mut body = payload_for(&id, capability, "env-v1", &source);
            body["allowed_imports"] = json!(allowed);
            // Placement does not turn a guard rejection into an enqueue error.
            assert_eq!(host.enqueue(&body).await.0, 200, "{id}");
            let job = running.store().job("L1", &id).unwrap().unwrap();
            assert_eq!(job.schedule.est_peak_ram_mb, estimate, "{id}");
            if case == "unbalanced" && capability == "lean4:l1-draft" {
                // The synchronous guard settles malformed drafts without any edge lease.
                let (status, view) = host.status(&id).await;
                assert_eq!(status, 200);
                assert_eq!(view["state"], "completed");
                assert_eq!(view["draft_result"]["failure_class"], "proof_rejected");
                assert_eq!(view.get("signed"), Some(&Value::Null));
                assert_eq!(host.enqueue(&body).await.1["status"], "replayed");
            }
        }
    }
    running.stop().await;
}

#[tokio::test]
async fn larger_timeout_is_opt_in_and_only_applies_to_large_standalone_formal_leaves() {
    let dir = tempfile::tempdir().unwrap();
    let mut env = vars(dir.path());
    let key = "PM_VERIFY_LARGE_LEAF_TIMEOUT_SECS";
    assert_eq!(config(&env).lanes[0].large_leaf_timeout_secs, 180);
    for invalid in ["179", "1201", "-1", "many"] {
        env.insert(key.into(), invalid.into());
        assert!(ServerConfig::load(&|name| Ok(env.get(name).cloned())).is_err());
    }
    env.insert(key.into(), "1200".into());
    let running = Running::start(config(&env)).await;
    let host = running.host("L1");
    const N: usize = 256 * 1024;
    for (id, size, cap, bench, timeout, estimate) in [
        ("below", N - 1, "lean4:l1", "lean4", 180, 2_048),
        ("draft-below", N - 1, "lean4:l1-draft", "lean4", 180, 2_048),
        ("large", N, "lean4:l1", "lean4", 1200, 3_072),
        ("above", N + 1, "lean4:l1", "lean4", 1200, 3_072),
        ("draft", N, "lean4:l1-draft", "lean4", 180, 3_072),
        ("glue", N, "lean4:l1", "lean4-glue", 180, 4_096),
    ] {
        // The threshold counts UTF-8 bytes in the source, not chars or JSON bytes.
        let mut source = "-- 测试\ntheorem Demo.ok : True := trivial\n".to_owned();
        source.push_str(&" ".repeat(size - source.len()));
        let mut body = payload_for(id, cap, "env-v1", &source);
        body["request"]["bench_id"] = json!(bench);
        assert_eq!(host.enqueue(&body).await.0, 200);
        let job = running.store().job("L1", id).unwrap().unwrap();
        assert_eq!(job.schedule.timeout_secs, timeout);
        assert_eq!(job.schedule.est_peak_ram_mb, estimate, "{id}");
        if timeout == 1200 {
            assert_eq!(job.schedule.priority, PRIORITY_NORMAL);
            assert_eq!(job.schedule.run_budget_ms, Some(1_500_000));
        }
    }
    running.stop().await;
}

#[tokio::test]
async fn grayscale_large_single_files_above_2_mib_require_16_gib_high_memory_slots() {
    use pmev_contract::pm_v1::{LARGE_SINGLE_FILE_MIN_MEMORY_MB, LARGE_SINGLE_FILE_SOURCE_BYTES};
    use pmev_contract::tier::MemoryTier;

    let dir = tempfile::tempdir().unwrap();
    let running = Running::start(config(&vars(dir.path()))).await;
    let host = running.host("L1");
    for (id, size, expected_tier, expected_ram_mb) in [
        (
            "exact-2m",
            LARGE_SINGLE_FILE_SOURCE_BYTES,
            MemoryTier::T1_16G,
            3_072,
        ),
        (
            "over-2m",
            LARGE_SINGLE_FILE_SOURCE_BYTES + 1,
            MemoryTier::T2_32G,
            LARGE_SINGLE_FILE_MIN_MEMORY_MB,
        ),
        (
            "gray-6m",
            6 * 1024 * 1024,
            MemoryTier::T2_32G,
            LARGE_SINGLE_FILE_MIN_MEMORY_MB,
        ),
    ] {
        let mut source = "theorem Demo.ok : True := trivial\n".to_owned();
        source.push_str(&" ".repeat(size - source.len()));
        if size > LARGE_SINGLE_FILE_SOURCE_BYTES {
            let mut ax = payload_for(id, "lean4:axioms", "env-ax", &source);
            ax["target_module"] = json!("Demo.ok");
            assert_eq!(running.host("AXIOMS").enqueue(&ax).await.0, 200);
            let job = running.store().job("AXIOMS", id).unwrap().unwrap();
            assert_eq!(job.schedule.min_memory_tier, expected_tier);
            assert_eq!(job.schedule.est_peak_ram_mb, expected_ram_mb);
        }
        for capability in ["lean4:l1", "lean4:l1-draft"] {
            let req_id = format!("{id}-{capability}");
            let body = payload_for(&req_id, capability, "env-v1", &source);
            assert_eq!(host.enqueue(&body).await.0, 200, "{req_id}");
            let job = running.store().job("L1", &req_id).unwrap().unwrap();
            assert_eq!(job.schedule.min_memory_tier, expected_tier, "{req_id}");
            assert_eq!(job.schedule.est_peak_ram_mb, expected_ram_mb, "{req_id}");
        }
    }
    running.stop().await;
}
