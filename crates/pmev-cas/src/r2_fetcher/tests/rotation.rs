#[test]
fn trust_root_rotates_over_http() {
    let fixture = Fixture::new();
    let mut trust = fixture.trust();
    let (next, signed) = fixture.next_root(&[key(7)]);
    let server = Server::start(move |_| sized(200, &signed));
    let url = server.url("/root");
    fetcher().fetch_trust_root(&url, &mut trust).unwrap();
    assert_eq!(trust.root(), &next);
    assert!(matches!(
        fetcher().fetch_trust_root(&url, &mut trust),
        Err(FetchError::Pack(_))
    ));
}

#[test]
fn rotate_ledger_advances_multi_step_persists_and_rejects_withholding_or_forgery() {
    use crate::packfile::testing::trust_root;
    use crate::packfile::{sign_manifest, sign_trust_root};

    let v1 = trust_root(1, 2, &[key(1), key(2), key(3)]);
    let v2 = trust_root(2, 2, &[key(2), key(3), key(4)]);
    let v3 = trust_root(3, 2, &[key(3), key(4), key(5)]);
    let doc2 = sign_trust_root(&v2, &[key(1), key(2), key(3), key(4)]).unwrap();
    let doc3 = sign_trust_root(&v3, &[key(2), key(3), key(4), key(5)]).unwrap();
    let forged = sign_trust_root(&trust_root(2, 2, &[key(8), key(9)]), &[key(8), key(9)]).unwrap();
    let rollback = sign_trust_root(&v1, &[key(1), key(2)]).unwrap();

    let (d2, d3, fg, rb) = (doc2.clone(), doc3.clone(), forged.clone(), rollback.clone());
    let server = Server::start(move |request| match request.path.as_str() {
        "/roots/v2.pmroot" => sized(200, &d2),
        "/roots/v3.pmroot" => sized(200, &d3),
        "/forged/v2.pmroot" => sized(200, &fg),
        "/rollback/v2.pmroot" => sized(200, &rb),
        _ => sized(404, b""),
    });

    let dir = tempfile::tempdir().unwrap();
    let ledger_dir = dir.path().join("trust-roots");
    let mut ledger = TrustRootLedger::open(v1.clone(), &ledger_dir).unwrap();

    // 目标版本不高于当前版本时不发请求。
    assert_eq!(
        fetcher()
            .rotate_ledger(&server.url("/withheld"), 1, &mut ledger)
            .unwrap(),
        1
    );
    assert_eq!(server.count(), 0);

    // 非 HTTPS 地址在发请求前就被拒绝。
    let strict = HttpFetcher::new(FetchConfig::default());
    assert!(matches!(
        strict.rotate_ledger("http://example.com/roots", 2, &mut ledger),
        Err(FetchError::BadUrl(_))
    ));

    // 扣留（404）返回 Missing，账本仍停在 v1。
    let withheld = fetcher()
        .rotate_ledger(&server.url("/withheld"), 2, &mut ledger)
        .unwrap_err();
    assert_eq!(withheld.kind(), FetchErrorKind::Missing);
    assert_eq!(ledger.version(), 1);

    // 伪造与回滚均被拒绝，且不会写入磁盘。
    for path in ["/forged", "/rollback"] {
        let error = fetcher()
            .rotate_ledger(&server.url(path), 2, &mut ledger)
            .unwrap_err();
        assert_eq!(error.kind(), FetchErrorKind::Untrusted, "{path}: {error}");
        assert_eq!(ledger.version(), 1);
        assert!(!ledger_dir.join("v2.pmroot").exists());
    }

    // 多步轮转 v1 -> v2 -> v3 成功并落盘。
    assert_eq!(
        fetcher()
            .rotate_ledger(&server.url("/roots/"), 3, &mut ledger)
            .unwrap(),
        3
    );
    assert_eq!(ledger.root(), &v3);

    // 重启后从磁盘重放恢复到 v3。
    drop(ledger);
    let reopened = TrustRootLedger::open(v1, &ledger_dir).unwrap();
    assert_eq!(reopened.version(), 3);
    let fixture = Fixture::new();
    let old_toc = sign_manifest(&fixture.pack.manifest, &[key(1), key(2)]).unwrap();
    let new_toc = sign_manifest(&fixture.pack.manifest, &[key(4), key(5)]).unwrap();
    assert!(reopened.store().open_manifest(&old_toc).is_err());
    assert!(reopened.store().open_manifest(&new_toc).is_ok());
}

#[test]
fn rotate_ledger_bounds_sequential_steps_per_call() {
    use crate::packfile::sign_trust_root;
    use crate::packfile::testing::trust_root;

    let total_versions = MAX_TRUST_ROOT_ROTATION_STEPS + 6;
    let mut docs: HashMap<String, Vec<u8>> = HashMap::new();
    let v1 = trust_root(1, 1, &[key(1)]);
    for v in 2..=total_versions {
        let next = trust_root(v, 1, &[key(1)]);
        let signed = sign_trust_root(&next, &[key(1)]).unwrap();
        docs.insert(format!("/roots/v{v}.pmroot"), signed);
    }
    let server = Server::start(move |request| match docs.get(&request.path) {
        Some(bytes) => sized(200, bytes),
        None => sized(404, b""),
    });

    let dir = tempfile::tempdir().unwrap();
    let mut ledger = TrustRootLedger::open(v1, dir.path().join("ledger")).unwrap();

    // 即使目标版本极大，单次调用也只顺序推进 MAX_TRUST_ROOT_ROTATION_STEPS 步。
    let after_first = fetcher()
        .rotate_ledger(&server.url("/roots"), u64::MAX, &mut ledger)
        .unwrap();
    assert_eq!(after_first, 1 + MAX_TRUST_ROOT_ROTATION_STEPS);
    assert_eq!(server.count() as u64, MAX_TRUST_ROOT_ROTATION_STEPS);

    // 下一次调用可继续推进剩余版本。
    let after_second = fetcher()
        .rotate_ledger(&server.url("/roots"), total_versions, &mut ledger)
        .unwrap();
    assert_eq!(after_second, total_versions);
}
