/// A plan with exactly the fields the Host writes.
fn host_plan() -> Value {
    let p = payload();
    json!({
        "request": p.request,
        "source": p.source,
        "signatures": p.signatures,
        "allowed_imports": p.allowed_imports,
        "lean": "/opt/lean/bin/lean",
        "directory": "/srv/workspace",
        "revision": "a".repeat(40),
        "toolchain": "leanprover/lean4:v4.36.0",
        "manifest_sha256": "b".repeat(64),
        "timeout_secs": 180,
        "memory_mb": 8192,
    })
}

fn parse_plan(value: &Value) -> Result<LeanPlan, ProtocolError> {
    LeanPlan::parse(format!("{value}\n").as_bytes(), &payload().request)
}

#[test]
fn plan_reads_what_the_host_writes() {
    let plan = parse_plan(&host_plan()).unwrap();
    let mut expected = payload();
    expected.submitter_member_id = None;
    assert_eq!(plan.to_payload(), expected);
    assert_eq!(plan.effective_memory_mb(), 8_192);

    let mut optional = host_plan();
    optional["lake"] = json!("/opt/lean/bin/lake");
    optional["target_module"] = json!("Conjectures.Demo.Test");
    optional["threads"] = json!(4);
    parse_plan(&optional).unwrap();

    let mut minimal = host_plan();
    for field in ["allowed_imports", "timeout_secs", "memory_mb"] {
        minimal.as_object_mut().unwrap().remove(field);
    }
    let plan = parse_plan(&minimal).unwrap();
    assert_eq!((plan.timeout_secs, plan.memory_mb), (180, None));
    assert_eq!(plan.effective_memory_mb(), 8_192);

    let mut small = host_plan();
    small["allowed_imports"] = json!(["Init"]);
    small["memory_mb"] = json!(512);
    assert_eq!(parse_plan(&small).unwrap().effective_memory_mb(), 512);
}

#[test]
fn plan_rejects_bad_content() {
    for (field, bad) in [
        ("lean", json!("lean")),
        ("lean", json!("/opt/../bin/sh")),
        ("directory", json!("/srv/\u{0}")),
        ("lake", json!("..\\lake")),
        ("revision", json!("A".repeat(40))),
        ("revision", json!("main")),
        ("toolchain", json!("leanprover/lean4:v4.36")),
        ("manifest_sha256", json!("0")),
        ("timeout_secs", json!(0)),
        ("timeout_secs", json!(601)),
        ("memory_mb", json!(255)),
        ("memory_mb", json!(32_769)),
        ("threads", json!(0)),
        ("threads", json!(65)),
        ("allow_sorry", json!(true)),
        ("source", json!("theorem goal : False := sorry")),
        ("extra", json!(1)),
    ] {
        let mut value = host_plan();
        value[field] = bad.clone();
        assert!(parse_plan(&value).is_err(), "{field} = {bad}");
    }
    let mut other = payload().request;
    other.work_version += 1;
    assert!(LeanPlan::parse(host_plan().to_string().as_bytes(), &other).is_err());

    let mut padded = host_plan().to_string().into_bytes();
    padded.resize(MAX_PLAN_BYTES, b' ');
    LeanPlan::parse(&padded, &payload().request).unwrap();
    padded.push(b' ');
    assert!(LeanPlan::parse(&padded, &payload().request).is_err());
}

#[test]
fn plan_file_name_hides_the_request_id() {
    assert_eq!(
        plan_file_name("abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad.json"
    );
    assert_eq!(plan_file_name("../../etc").len(), 69);
}

#[test]
fn toolchain_format_matches_the_host() {
    for good in ["v4.36.0", "v4.36.0-rc1", "v000004.0.0"] {
        assert!(is_valid_lean_toolchain(&format!("leanprover/lean4:{good}")));
    }
    for bad in [
        "v4.36",
        "v4.36.0.1",
        "v4.36.x",
        "v4.36.0-rc",
        "v4.36.0-rcx",
        "v4..0",
        "v1234567.0.0",
        "nightly",
    ] {
        assert!(
            !is_valid_lean_toolchain(&format!("leanprover/lean4:{bad}")),
            "{bad}"
        );
    }
}
