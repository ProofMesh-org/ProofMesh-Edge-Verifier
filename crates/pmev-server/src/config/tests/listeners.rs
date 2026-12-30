#[test]
fn defaults_to_a_loopback_l1_lane() {
    let dir = tempfile::tempdir().unwrap();
    let config = load(&base(dir.path())).unwrap();
    assert_eq!(config.lanes.len(), 1);
    assert_eq!(config.lanes[0].id, "L1");
    assert_eq!(config.lanes[0].bind, "127.0.0.1:8791".parse().unwrap());
    assert!(config.admin.is_none() && config.callback.is_none());
    assert!(config.retention.is_none(), "verdicts are kept");
    assert!(config.deliver_quarantine);
}

#[test]
fn points_requires_both_settings_and_a_dedicated_secret() {
    let dir = tempfile::tempdir().unwrap();
    let mut vars = base(dir.path());
    assert!(load(&vars).unwrap().points.is_none());
    let url = "PM_VERIFY_POINTS_URL";
    let token = "PM_VERIFY_POINTS_TOKEN";
    vars.insert(token.into(), OTHER.into());
    assert!(load(&vars).unwrap().points.is_none());
    vars.remove(token);
    vars.insert(url.into(), "http://127.0.0.1:8765/".into());
    assert!(load(&vars).unwrap().points.is_none());
    vars.insert(token.into(), OTHER.into());
    let points = load(&vars).unwrap().points.unwrap();
    assert_eq!(points.origin, "http://127.0.0.1:8765");
    assert!(!format!("{points:?}").contains(OTHER));
    vars.insert(token.into(), SUBMIT.into());
    rejects(&vars, "more than one purpose");
    vars.insert(url.into(), "http://remote.example".into());
    rejects(&vars, url);
}

#[test]
fn resource_backoff_is_bounded_and_can_be_bypassed() {
    let dir = tempfile::tempdir().unwrap();
    let mut vars = base(dir.path());
    let key = "PM_VERIFY_RESOURCE_BACKOFF_SECS";
    assert_eq!(load(&vars).unwrap().resource_backoff.as_secs(), 900);
    for seconds in [0, 17, 86_400] {
        vars.insert(key.into(), seconds.to_string());
        assert_eq!(load(&vars).unwrap().resource_backoff.as_secs(), seconds);
    }
    vars.insert(key.into(), "86401".into());
    rejects(&vars, key);
}

#[test]
fn debug_output_hides_secrets() {
    let dir = tempfile::tempdir().unwrap();
    let mut vars = with_axioms(dir.path());
    vars.insert("PM_VERIFY_RECEIPT_FALLBACK_KEYS".into(), OTHER.into());
    let text = format!("{:?}", load(&vars).unwrap());
    for secret in [SUBMIT, RECEIPT, AX_SUBMIT, AX_RECEIPT, OTHER] {
        assert!(!text.contains(secret));
    }
}

#[test]
fn extra_lanes_are_fully_separate() {
    let dir = tempfile::tempdir().unwrap();
    let vars = with_axioms(dir.path());
    let config = load(&vars).unwrap();
    assert_eq!(config.lanes[1].id, "AXIOMS");
    assert_eq!(config.lanes[1].capability, "lean4:axioms");

    for (key, value, needle) in [
        (
            "PM_VERIFY_AXIOMS_SUBMIT_TOKEN",
            SUBMIT,
            "more than one purpose",
        ),
        (
            "PM_VERIFY_AXIOMS_RECEIPT_KEY",
            RECEIPT,
            "more than one purpose",
        ),
        (
            "PM_VERIFY_AXIOMS_BIND",
            "127.0.0.1:8791",
            "reuses the address",
        ),
        ("PM_VERIFY_AXIOMS_BIND", "0.0.0.0:8793", "non-loopback"),
        ("PM_VERIFY_AXIOMS_WORKER_ID", "*", "valid worker id"),
        ("PM_VERIFY_AXIOMS_WORKER_ID", "", "is required"),
        ("PM_VERIFY_LANES", "AXIOMS,AXIOMS", "configured twice"),
        ("PM_VERIFY_LANES", "AXIOMS,", "empty entries"),
        ("PM_VERIFY_LANES", "L1_MATHLIB", "unknown lane"),
    ] {
        let mut bad = vars.clone();
        bad.insert(key.into(), value.into());
        rejects(&bad, needle);
    }
}

#[test]
fn build_lanes_are_told_apart_by_environment() {
    let dir = tempfile::tempdir().unwrap();
    let mut vars = with_axioms(dir.path());
    vars.insert("PM_VERIFY_LANES".into(), "BUILD_L1".into());
    for (suffix, value) in [
        ("ENVIRONMENT", "env:build-l1"),
        ("BIND", "127.0.0.1:8794"),
        ("SUBMIT_TOKEN", AX_SUBMIT),
        ("RECEIPT_KEY", AX_RECEIPT),
        ("WORKER_ID", "build-worker"),
    ] {
        vars.insert(format!("PM_VERIFY_BUILD_L1_{suffix}"), value.into());
    }
    assert_eq!(load(&vars).unwrap().lanes[1].id, "BUILD_L1");
    vars.insert(
        "PM_VERIFY_BUILD_L1_ENVIRONMENT".into(),
        "env:build-l2".into(),
    );
    rejects(&vars, "belongs to lane BUILD_L2");
}

#[test]
fn rejects_unsafe_values() {
    let dir = tempfile::tempdir().unwrap();
    for (key, value, needle) in [
        ("PM_VERIFY_SUBMIT_TOKEN", "short", "PM_VERIFY_SUBMIT_TOKEN"),
        (
            "PM_VERIFY_SUBMIT_TOKEN",
            "pmt_0123456789abcdef0123456789abcdef",
            "PM_VERIFY_SUBMIT_TOKEN",
        ),
        ("PM_VERIFY_RECEIPT_KEY", SUBMIT, "more than one purpose"),
        ("PM_VERIFY_BIND", "0.0.0.0:8791", "non-loopback"),
        ("PM_VERIFY_BIND", "localhost", "PM_VERIFY_BIND"),
        ("PM_VERIFY_STATE", "relative/dir", "absolute path"),
        ("PM_VERIFY_CAPABILITY", "lean4:l1-draft", "supported lane"),
        ("PM_VERIFY_CAPABILITY", "python", "supported lane"),
        ("PM_VERIFY_MAX_CONNECTIONS", "0", "between"),
        ("PM_VERIFY_RETENTION_SECS", "3600", "at least 86400"),
        ("PM_VERIFY_ALLOW_NON_LOOPBACK", "yes", "0 or 1"),
        ("PM_VERIFY_HOST_URL", "https://host.example", "set together"),
        ("PM_VERIFY_ADMIN_BIND", "127.0.0.1:9100", "set together"),
    ] {
        let mut vars = base(dir.path());
        vars.insert(key.into(), value.into());
        rejects(&vars, needle);
    }
}

#[test]
fn admin_listener_is_never_public() {
    let dir = tempfile::tempdir().unwrap();
    let mut vars = base(dir.path());
    vars.insert("PM_VERIFY_ALLOW_NON_LOOPBACK".into(), "1".into());
    vars.insert("PM_VERIFY_ADMIN_TOKEN".into(), OTHER.into());
    vars.insert("PM_VERIFY_ADMIN_BIND".into(), "0.0.0.0:9100".into());
    rejects(&vars, "loopback");
}

#[test]
fn callback_origin_is_https_or_loopback() {
    for good in [
        "https://host.example",
        "https://host.example/",
        "http://127.0.0.1:8080",
        "http://[::1]:8080",
    ] {
        assert!(validate_origin("X", good).is_ok(), "{good}");
    }
    for bad in [
        "http://host.example",
        "http://localhost:8080",
        "http://10.0.0.1",
        "https://user:pw@host.example",
        "https://host.example/path",
        "https://host.example/?q=1",
        "https://host.example/#f",
        "ftp://127.0.0.1",
        "not a url",
    ] {
        assert!(validate_origin("X", bad).is_err(), "{bad}");
    }
}

#[cfg(windows)]
#[test]
fn plans_are_refused_on_windows() {
    let dir = tempfile::tempdir().unwrap();
    let mut vars = base(dir.path());
    vars.insert(
        "PM_VERIFY_PLANS".into(),
        dir.path().to_str().unwrap().into(),
    );
    rejects(&vars, "only supported on Unix");
}
