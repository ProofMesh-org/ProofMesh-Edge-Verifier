use super::{CentralConfig, CentralEnvironment};
use pmev_cas::Hash;

fn environment() -> serde_json::Value {
    let base = std::env::temp_dir();
    let program =
        |name: &str| serde_json::json!({ "program": base.join(name), "sha256": "ab".repeat(32) });
    serde_json::json!({
        "lean": base.join("lean"),
        "native": { "bin/lean": "ab".repeat(32) },
        "exporter": program("kproof-export"),
        "library": [{ "dir": base.join("lib"), "manifests": [] }],
        "sieve": program("fast-lean-kernel"),
        "replay": program("kproof-replay"),
        "preload": ["Init"],
    })
}

fn check(value: serde_json::Value) -> Result<(), String> {
    let parsed: CentralEnvironment =
        serde_json::from_value(value).map_err(|error| error.to_string())?;
    parsed.check().map_err(str::to_owned)
}

#[test]
fn mandatory_components_cannot_be_left_out_while_secondary_sieve_is_optional() {
    check(environment()).unwrap();
    // D46: omitting `sieve` (or setting it to null) selects official-only mode.
    let mut official_only = environment();
    official_only.as_object_mut().unwrap().remove("sieve");
    check(official_only).unwrap();
    let mut null_sieve = environment();
    null_sieve["sieve"] = serde_json::Value::Null;
    check(null_sieve).unwrap();

    // All core components including official `replay` remain strictly mandatory.
    for name in ["lean", "native", "exporter", "library", "replay", "preload"] {
        let mut value = environment();
        value.as_object_mut().unwrap().remove(name);
        assert!(check(value).unwrap_err().contains(name), "{name}");
    }
    for name in ["native", "library", "preload"] {
        let mut value = environment();
        value[name] = if name == "native" {
            serde_json::json!({})
        } else {
            serde_json::json!([])
        };
        assert!(check(value).is_err(), "{name}");
    }
}

#[test]
fn unclear_programs_and_limits_are_refused() {
    for (pointer, bad) in [
        ("/sieve/program", serde_json::json!("fast-lean-kernel")),
        ("/replay/sha256", serde_json::json!("")),
        ("/native/bin~1lean", serde_json::json!("AB")),
    ] {
        let mut value = environment();
        *value.pointer_mut(pointer).unwrap() = bad;
        assert!(check(value).is_err(), "{pointer}");
    }
    for resources in [
        serde_json::json!({ "workers": 0 }),
        serde_json::json!({ "sieve_workers": 0 }),
        serde_json::json!({ "replay_workers": 0 }),
        serde_json::json!({ "compiler_parallel": 0 }),
        serde_json::json!({ "sieve_workers": 65 }),
        serde_json::json!({ "kernel_recycle_memory_mb": 128 }),
        serde_json::json!({ "kernel_memory_mb": 4096, "kernel_recycle_memory_mb": 8192 }),
        serde_json::json!({ "kernel_recycle_growth_mb": 32 }),
        serde_json::json!({ "kernel_memory_mb": 4096, "kernel_recycle_growth_mb": 8192 }),
        serde_json::json!({ "check_secs": 0 }),
        serde_json::json!({ "proofs_per_process": 0 }),
        serde_json::json!({ "proofs_per_process": 100_000 }),
        serde_json::json!({ "skip_replay": true }),
    ] {
        let mut value = environment();
        value["resources"] = resources.clone();
        assert!(check(value).is_err(), "{resources}");
    }
}

#[test]
fn decoupled_pool_resources_default_to_low_memory_asymmetric_sizing() {
    let mut value = environment();
    value["resources"] = serde_json::json!({ "workers": 2 });
    let parsed: CentralEnvironment = serde_json::from_value(value).unwrap();
    parsed.check().unwrap();
    assert_eq!(parsed.resources.effective_sieve_workers(), 1);
    assert_eq!(parsed.resources.effective_replay_workers(), 2);
    assert_eq!(parsed.resources.effective_compiler_parallel(), 1);
    assert_eq!(parsed.resources.effective_recycle_memory_bytes(), None);
    assert_eq!(
        parsed.resources.effective_recycle_growth_bytes(),
        Some(2_048 << 20)
    );

    let mut explicit = environment();
    explicit["resources"] = serde_json::json!({
        "workers": 4,
        "sieve_workers": 2,
        "replay_workers": 3,
        "compiler_parallel": 2,
        "kernel_memory_mb": 12288,
        "kernel_recycle_memory_mb": 6144,
        "kernel_recycle_growth_mb": 0
    });
    let parsed2: CentralEnvironment = serde_json::from_value(explicit).unwrap();
    parsed2.check().unwrap();
    assert_eq!(parsed2.resources.effective_sieve_workers(), 2);
    assert_eq!(parsed2.resources.effective_replay_workers(), 3);
    assert_eq!(parsed2.resources.effective_compiler_parallel(), 2);
    assert_eq!(
        parsed2.resources.effective_recycle_memory_bytes(),
        Some(6_144 << 20)
    );
    assert_eq!(parsed2.resources.effective_recycle_growth_bytes(), None);

    for (workers, expected_compiler_parallel) in [
        (1, 1),
        (2, 1),
        (4, 1),
        (7, 1),
        (8, 2),
        (16, 4),
        (32, 8),
        (48, 8),
        (64, 8),
    ] {
        let mut scaled = environment();
        scaled["resources"] = serde_json::json!({ "workers": workers });
        let parsed_scaled: CentralEnvironment = serde_json::from_value(scaled).unwrap();
        parsed_scaled.check().unwrap();
        assert_eq!(
            parsed_scaled.resources.effective_compiler_parallel(),
            expected_compiler_parallel,
            "workers={workers}"
        );
    }
}

#[test]
fn deploy_central_example_parses_in_d46_official_only_mode() {
    let raw = include_str!("../../../../deploy/central.json.example");
    let config: CentralConfig =
        serde_json::from_str(raw).expect("deploy/central.json.example must parse");
    assert!(!config.is_empty());
    for (env_id, env) in &config {
        assert!(
            env.sieve.is_none(),
            "{env_id}: example must omit optional sieve (D46 official-only mode)"
        );
        assert_eq!(env.resources.proofs_per_process.get(), 50);
        for root in &env.library {
            for manifest in &root.manifests {
                Hash::from_hex(&manifest.bao_root)
                    .expect("example manifest bao_root must be valid 64-hex");
            }
        }
        #[cfg(unix)]
        env.check()
            .unwrap_or_else(|why| panic!("{env_id}: example failed check(): {why}"));
    }
}
