// ---------------------------------------------------------------- 传输

fn lab_config(feed_url: &str) -> (TempDir, UpdaterConfig) {
    let dir = TempDir::new().unwrap();
    let config = UpdaterConfig {
        feed_url: feed_url.into(),
        state_dir: dir.path().join("state"),
        executable: dir.path().join("pmev-worker"),
        running_version: Version::new(1, 0, 0),
        target: TARGET.into(),
        allow_loopback_http: false,
    };
    (dir, config)
}

#[test]
fn only_https_or_opted_in_loopback_urls_are_allowed() {
    let root = root_json(1, &[&new_key()], 1, &new_key());
    let allowed = |url: &str, loopback: bool| {
        let (_dir, mut config) = lab_config(url);
        config.allow_loopback_http = loopback;
        match Updater::new(config, &root) {
            Ok(_) => true,
            Err(UpdateError::InsecureUrl(_)) => false,
            Err(e) => panic!("{e}"),
        }
    };
    assert!(allowed("https://example.com/feed", false));
    assert!(!allowed("http://127.0.0.1:1/feed", false));
    assert!(allowed("http://127.0.0.1:1/feed", true));
    assert!(allowed("http://[::1]:1/feed", true));
    for url in [
        "http://example.com/feed",
        "http://localhost/feed",
        "http://127.0.0.1.example.com/feed",
        "http://127.0.0.1@example.com/feed",
        "http://192.168.1.1/feed",
        "https://user:secret@example.com/feed",
        "file:///etc/passwd",
        "ftp://127.0.0.1/feed",
        "/feed",
        "",
    ] {
        assert!(!allowed(url, true), "{url}");
    }
    let long = format!("https://example.com/{}", "a".repeat(MAX_URL_BYTES));
    assert!(!allowed(&long, true));
}

#[test]
fn signed_manifest_cannot_point_at_plain_http() {
    let lab = Lab::new();
    assert_err!(
        lab.check_payload(|m| m["artifacts"][1]["files"][0]["url"] = json!("http://example.com/a")),
        UpdateError::InsecureUrl(_)
    );
}

#[test]
fn redirects_are_checked_and_bounded() {
    let lab = Lab::new();
    lab.publish(1, "1.1.0", b"artifact".to_vec());
    let updater = lab.updater();
    let release = available(updater.check());
    let redirect = |to: &str| {
        let header = format!("Location: {to}\r\n");
        lab.server.reply("/artifact", 302, &header, vec![], false);
        fetched(&updater, &release)
    };
    lab.server.put("/real", b"artifact".to_vec());
    redirect("/real").unwrap();
    let partial = updater.partial(&release.worker);
    assert_eq!(fs::read(&partial).unwrap(), b"artifact");
    fs::remove_file(partial).unwrap();
    assert_err!(
        redirect("http://example.com/real"),
        UpdateError::InsecureUrl(_)
    );
    assert_err!(redirect("file:///etc/passwd"), UpdateError::InsecureUrl(_));
    assert_err!(redirect("/artifact"), UpdateError::TooManyRedirects);
    lab.server.reply("/artifact", 302, "", vec![], false);
    assert_err!(fetched(&updater, &release), UpdateError::InsecureUrl(_));
    lab.server.reply("/artifact", 500, "", vec![], false);
    assert_err!(fetched(&updater, &release), UpdateError::HttpStatus(500));
}

#[test]
fn oversized_responses_are_cut_off() {
    let lab = Lab::new();
    for unsized_body in [false, true] {
        let body = vec![b' '; MAX_FEED_BYTES as usize + 1];
        lab.server.reply("/feed", 200, "", body, unsized_body);
        assert_err!(lab.updater().check(), UpdateError::TooLarge(_));
    }
    lab.publish(1, "1.1.0", b"artifact".to_vec());
    let updater = lab.updater();
    let release = available(updater.check());
    for unsized_body in [false, true] {
        lab.server
            .reply("/artifact", 200, "", vec![0; 1 << 20], unsized_body);
        assert_err!(fetched(&updater, &release), UpdateError::TooLarge(8));
    }
}

#[test]
fn wrong_downloads_are_discarded() {
    let lab = Lab::new();
    lab.publish(1, "1.1.0", b"artifact".to_vec());
    let updater = lab.updater();
    let release = available(updater.check());
    lab.server.put("/artifact", b"artifacT".to_vec());
    assert_err!(fetched(&updater, &release), UpdateError::HashMismatch);
    assert!(!updater.partial(&release.worker).exists());
    lab.server.put("/artifact", b"arti".to_vec());
    assert_err!(fetched(&updater, &release), UpdateError::SizeMismatch);
    assert!(!updater.partial(&release.worker).exists());
    assert_eq!(lab.siblings(), lab.only_exe());
}

/// 对端不是 TLS 服务时要得到错误，而不是因为缺少加密后端而 panic。
#[test]
fn https_performs_a_real_tls_handshake() {
    let server = Server::start();
    let url = server.base.replace("http://", "https://") + "/feed";
    let (_dir, config) = lab_config(&url);
    let root = root_json(1, &[&new_key()], 1, &new_key());
    assert_err!(
        Updater::new(config, &root).unwrap().check(),
        UpdateError::Http(_)
    );
}
