#[test]
fn payload_accepts_the_blueprint_example() {
    let mut value = serde_json::to_value(payload()).unwrap();
    value["target_module"] = Value::Null;
    value["allow_sorry"] = json!(false);
    value["required_modules"] = json!(["Mathlib.Data.Nat.Prime.Basic"]);
    let parsed: LeanPayload = serde_json::from_value(value).unwrap();
    parsed.validate().unwrap();
    assert_eq!(parsed.required_modules.len(), 1);
}

#[test]
fn missing_imports_differ_from_empty_imports() {
    let mut value = serde_json::to_value(payload()).unwrap();
    value.as_object_mut().unwrap().remove("allowed_imports");
    let unknown: LeanPayload = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(unknown.allowed_imports, None);
    unknown.validate().unwrap();
    assert!(unknown.requires_mathlib());
    assert!(serde_json::to_value(&unknown)
        .unwrap()
        .get("allowed_imports")
        .is_none());

    value["allowed_imports"] = json!([]);
    let empty: LeanPayload = serde_json::from_value(value).unwrap();
    assert_eq!(empty.allowed_imports, Some(BTreeSet::new()));
    assert!(!empty.requires_mathlib());
    assert_ne!(unknown, empty);
    assert!(payload().requires_mathlib());
    assert!(!LeanPayload {
        allowed_imports: Some(set(&["MathlibExtra", "Init"])),
        ..payload()
    }
    .requires_mathlib());
}

#[test]
fn payload_text_limits() {
    assert_eq!(MAX_SOURCE_BYTES, 8 * 1024 * 1024);
    assert_eq!(MAX_LEAN_PAYLOAD_BYTES, 12 * 1024 * 1024);
    assert_eq!(MAX_PLAN_BYTES, 8 * 1024 * 1024);
    assert_eq!(MAX_QUEUE_FILE_BYTES, 64 * 1024 * 1024);
    assert_eq!(LARGE_SINGLE_FILE_SOURCE_BYTES, 2 * 1024 * 1024);
    assert_eq!(LARGE_SINGLE_FILE_MIN_MEMORY_MB, 16 * 1024);

    assert!(accepts(|p| set_source(p, "x".repeat(6 * 1024 * 1024))));
    assert!(accepts(|p| set_source(p, "x".repeat(MAX_SOURCE_BYTES))));
    assert!(!accepts(|p| set_source(
        p,
        "x".repeat(MAX_SOURCE_BYTES + 1)
    )));
    assert!(!accepts(|p| set_source(p, String::new())));
    assert!(!accepts(|p| set_source(p, "a\0b".into())));
    assert!(!accepts(|p| p.source.push(' ')));

    assert!(!accepts(|p| p.signatures.clear()));
    assert!(!accepts(|p| p.signatures[0] = " \n".into()));
    assert!(!accepts(|p| p.signatures[0].push('\0')));
}

#[test]
fn only_single_standalone_formal_l1_signatures_get_64_kib() {
    for capability in ["lean4:l1", "lean4:l1-glue"] {
        let mut p = payload();
        p.request.capability = capability.into();
        p.signatures[0] = "s".repeat(16 * 1024 + 1);
        p.validate().unwrap();
        p.target_module = Some("A.B".into());
        assert!(p.validate().is_err());
        p.target_module = None;
        p.signatures[0] = "α".repeat(32 * 1024);
        p.validate().unwrap();
        p.signatures[0].push('x');
        assert!(p.validate().is_err());
    }

    let mut p = payload();
    p.request.capability = DRAFT_CAPABILITY.into();
    p.signatures[0] = "s".repeat(16 * 1024);
    p.validate().unwrap();
    p.signatures[0].push('x');
    assert!(p.validate().is_err());

    let mut p = payload();
    p.signatures = vec!["s".repeat(16 * 1024); 128];
    p.validate().unwrap();
    p.signatures.push("x".into());
    assert!(p.validate().is_err());
    p.signatures = vec!["short".into(), "s".repeat(16 * 1024 + 1)];
    assert!(p.validate().is_err());
}

#[test]
fn payload_scope_rules() {
    assert!(!accepts(|p| p.allow_sorry = true));
    assert!(accepts(|p| {
        p.allow_sorry = true;
        p.request.capability = DRAFT_CAPABILITY.into();
    }));
    for bad in [
        "lab725:holdout-check",
        "lean4:unknown",
        "lean4:module-build",
    ] {
        assert!(!accepts(|p| p.request.capability = bad.into()), "{bad}");
    }
    assert!(accepts(|p| p.submitter_member_id = None));
    assert!(accepts(|p| p.submitter_member_id = Some("m".repeat(64))));
    for bad in ["", " ", " a", "a b", "成员", &"m".repeat(65)] {
        assert!(
            !accepts(|p| p.submitter_member_id = Some(bad.into())),
            "{bad:?}"
        );
    }
    assert!(accepts(|p| p.target_module = Some("A.B".into())));
    assert!(!accepts(|p| p.target_module = Some("../B".into())));

    let build = |imports: &[&str], signatures: Vec<String>| {
        accepts(|p| {
            p.request.capability = "lean4:module-build".into();
            p.request.environment_id = "lean436:build-l1".into();
            p.target_module = Some("Example.Module".into());
            p.signatures = signatures;
            p.allowed_imports = Some(set(imports));
        })
    };
    assert!(build(&[], vec![]));
    assert!(!build(&["Mathlib"], vec![]));
    assert!(!build(&[], vec!["theorem goal : True".into()]));
}

#[test]
fn payload_import_rules() {
    let names = |n: usize| -> BTreeSet<String> { (0..n).map(|i| format!("A{i}")).collect() };
    assert!(accepts(
        |p| p.allowed_imports = Some(names(MAX_ALLOWED_IMPORTS))
    ));
    assert!(!accepts(
        |p| p.allowed_imports = Some(names(MAX_ALLOWED_IMPORTS + 1))
    ));
    assert!(!accepts(|p| p.allowed_imports = Some(set(&["A..B"]))));

    let required = |allowed: Option<BTreeSet<String>>, required: BTreeSet<String>| {
        accepts(|p| {
            p.allowed_imports = allowed;
            p.required_modules = required;
        })
    };
    assert!(required(Some(names(128)), names(128)));
    assert!(!required(Some(names(129)), names(129)));
    assert!(!required(Some(names(1)), names(2)));
    assert!(!required(None, names(1)));
    let long: BTreeSet<String> = (0..40).map(|i| format!("A{i:0250}")).collect();
    assert!(!required(Some(long.clone()), long));
    assert!(!accepts(|p| {
        p.request.capability = "lean4:l1-glue".into();
        p.required_modules = p.allowed_imports.clone().unwrap();
    }));
}

#[test]
fn payload_refuses_executable_fields() {
    for field in ["lean", "lake", "directory", "command"] {
        let mut value = serde_json::to_value(payload()).unwrap();
        value[field] = json!("/bin/sh");
        assert!(serde_json::from_value::<LeanPayload>(value).is_err());
    }
}
