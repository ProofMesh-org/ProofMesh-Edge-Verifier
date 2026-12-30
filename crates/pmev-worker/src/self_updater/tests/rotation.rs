// ---------------------------------------------------------------- 信任根轮转

#[test]
fn rotation_revokes_old_release_key_even_if_later_feeds_omit_it() {
    let lab = Lab::new();
    lab.publish(u64::MAX, "1.1.0", b"artifact".to_vec());
    available(lab.updater().check());

    let (new_root, new_release) = (new_key(), new_key());
    let rotated = seal(
        ROOT_DOMAIN,
        root_json(2, &[&new_root], 1, &new_release),
        &[&lab.root_key, &new_root],
    );
    // 即便旧发布密钥签过最大序号，换钥后仍能继续发布。
    let payload = lab.manifest(1, "1.2.0", b"artifact");
    lab.serve_signed(vec![rotated], payload, &[&new_release]);
    assert_eq!(
        available(lab.updater().check()).version().to_string(),
        "1.2.0"
    );

    // 攻击者持有旧密钥，并隐瞒轮转记录。
    lab.publish(2, "1.3.0", b"artifact".to_vec());
    assert_err!(lab.updater().check(), UpdateError::BadSignature("manifest"));
}

#[test]
fn rotation_is_kept_when_the_accompanying_manifest_is_bad() {
    let lab = Lab::new();
    let new_release = new_key();
    let rotated = seal(
        ROOT_DOMAIN,
        root_json(2, &[&lab.root_key], 1, &new_release),
        &[&lab.root_key],
    );
    let payload = lab.manifest(1, "1.1.0", b"artifact");
    lab.serve_signed(vec![rotated], payload, &[&lab.release_key]);
    assert_err!(lab.updater().check(), UpdateError::BadSignature(_));
    lab.publish(2, "1.1.0", b"artifact".to_vec());
    assert_err!(lab.updater().check(), UpdateError::BadSignature(_));
}

#[test]
fn rotation_needs_both_generations_and_consecutive_versions() {
    let lab = Lab::new();
    let (new_root, release) = (new_key(), new_key());
    let check = |version: u64, signers: &[&SigningKey]| {
        let root = seal(
            ROOT_DOMAIN,
            root_json(version, &[&new_root], 1, &release),
            signers,
        );
        lab.serve_signed(
            vec![root],
            lab.manifest(1, "1.1.0", b"artifact"),
            &[&release],
        );
        lab.updater().check()
    };
    assert_err!(check(2, &[&new_root]), UpdateError::BadSignature("root"));
    assert_err!(
        check(2, &[&lab.root_key]),
        UpdateError::BadSignature("root")
    );
    assert_err!(
        check(2, &[&lab.release_key, &new_root]),
        UpdateError::BadSignature("root")
    );
    assert_err!(
        check(3, &[&lab.root_key, &new_root]),
        UpdateError::RootGap { have: 1, got: 3 }
    );
    // 与当前同版本的另一份根被忽略，因此新发布密钥不受信任。
    assert_err!(
        check(1, &[&lab.root_key, &new_root]),
        UpdateError::BadSignature("manifest")
    );
    available(check(2, &[&lab.root_key, &new_root]));
}

#[test]
fn follows_multi_step_chain_and_rejects_expired_root() {
    let lab = Lab::new();
    let (second, third, release) = (new_key(), new_key(), new_key());
    let two = seal(
        ROOT_DOMAIN,
        root_json(2, &[&second], 1, &lab.release_key),
        &[&lab.root_key, &second],
    );
    let three = seal(
        ROOT_DOMAIN,
        root_json(3, &[&third], 1, &release),
        &[&second, &third],
    );
    let payload = lab.manifest(1, "1.1.0", b"artifact");
    lab.serve_signed(vec![two, three], payload.clone(), &[&release]);
    available(lab.updater().check());

    let mut expired: serde_json::Value =
        serde_json::from_str(&root_json(4, &[&third], 1, &release)).unwrap();
    expired["expires_at_ms"] = json!(now_ms().unwrap() - 1);
    let four = seal(ROOT_DOMAIN, expired.to_string(), &[&third]);
    lab.serve_signed(vec![four], payload, &[&release]);
    assert_err!(lab.updater().check(), UpdateError::RootExpired);
}

#[test]
fn build_without_embedded_root_refuses_to_update() {
    if EMBEDDED_ROOT_JSON.is_none() {
        let config = lab_config("https://example.invalid/feed");
        assert_err!(
            Updater::with_embedded_root(config.1).map(|_| ()),
            UpdateError::NoTrustRoot
        );
    }
}
