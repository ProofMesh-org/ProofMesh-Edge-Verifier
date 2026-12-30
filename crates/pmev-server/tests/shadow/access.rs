#[tokio::test]
async fn strangers_reach_neither_verifier() {
    let dir = tempfile::tempdir().unwrap();
    let (old, new) = (Fake::old().await, Fake::new().await);
    let shadow = Shadow::between(dir.path(), &old, &new).await;
    // The token of the new verifier is no key to the old one.
    let stranger = Host::new(shadow.server.address("L1").unwrap(), SUBMIT);
    assert_eq!(
        stranger.enqueue(&payload("req-1")).await,
        (401, error("unauthorized"))
    );
    assert_eq!(stranger.get("/v1/stats").await.0, 401);
    assert_eq!(
        shadow
            .host
            .post("/v1/workers/unquarantine", &json!({}))
            .await
            .0,
        404
    );
    assert_eq!(shadow.host.get("/v1/status").await.0, 405);
    let huge = vec![b' '; pmev_contract::pm_v1::MAX_LEAN_PAYLOAD_BYTES + 1];
    assert_eq!(
        shadow.host.post_bytes("/v1/enqueue-lean", huge).await.0,
        413
    );
    assert!(old.state.seen.lock().unwrap().is_empty());
    assert!(new.state.seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn credentials_and_sources_stay_where_they_belong() {
    let dir = tempfile::tempdir().unwrap();
    let (old, new) = (Fake::old().await, Fake::new().await);
    let shadow = Shadow::between(dir.path(), &old, &new).await;
    shadow.job("req-1").await;
    report(dir.path(), |r| r.compared() == 1).await;
    let seen = format!("{:?}", new.state.seen.lock().unwrap());
    assert!(seen.contains(SUBMIT) && !seen.contains(OLD_TOKEN) && !seen.contains(OLD_KEY));
    let seen = format!("{:?}", old.state.seen.lock().unwrap());
    assert!(seen.contains(OLD_TOKEN) && !seen.contains(SUBMIT) && !seen.contains(RECEIPT));
    let mut files = 0;
    for entry in std::fs::read_dir(dir.path()).unwrap() {
        let bytes = std::fs::read(entry.unwrap().path()).unwrap();
        files += 1;
        for secret in [
            OLD_TOKEN,
            OLD_KEY,
            SUBMIT,
            RECEIPT,
            "theorem Demo",
            "detail-of-the-verdict",
        ] {
            let found = bytes
                .windows(secret.len())
                .any(|part| part == secret.as_bytes());
            assert!(!found, "{secret} is in the journal");
        }
    }
    assert!(files > 0);
    shadow.stop().await;
}

#[test]
fn configuration_mistakes_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let [old, new] = ["127.0.0.1:1", "127.0.0.1:2"].map(|a| a.parse().unwrap());
    let good = shadow_vars(dir.path(), old, new);
    let load = |vars: &Vars| ShadowConfig::load(&|name| Ok(vars.get(name).cloned()));
    let debug = format!("{:?}", load(&good).unwrap());
    for secret in [OLD_TOKEN, OLD_KEY, SUBMIT, RECEIPT] {
        assert!(!debug.contains(secret));
    }
    for name in good.keys() {
        let mut vars = good.clone();
        vars.remove(name);
        assert!(load(&vars).is_err(), "without {name}");
    }
    for (name, value) in [
        ("PM_SHADOW_LANES", "L1,L1"),
        ("PM_SHADOW_LANES", "l1"),
        ("PM_SHADOW_L1_BIND", "0.0.0.0:8791"),
        ("PM_SHADOW_L1_CANDIDATE_URL", "http://127.0.0.1:1"),
        ("PM_SHADOW_L1_CANDIDATE_URL", "http://127.0.0.1:2/path"),
        ("PM_SHADOW_L1_WORKER_ID", "no spaces"),
        ("PM_SHADOW_FOLLOW_SECS", "1"),
    ] {
        let mut vars = good.clone();
        vars.insert(name.into(), value.into());
        let error = load(&vars).map(|_| ()).expect_err(value).to_string();
        assert!(!error.contains(OLD_TOKEN), "{error}");
    }
}
