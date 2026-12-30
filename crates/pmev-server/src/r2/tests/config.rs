fn load(settings: &[(&str, &str)]) -> Result<Option<R2Signer>, ConfigError> {
    R2Signer::load(&Env {
        lookup: &|name| {
            Ok(settings.iter().find_map(|(k, v)| {
                (name.strip_prefix("PM_VERIFY_R2_") == Some(*k)).then(|| (*v).to_owned())
            }))
        },
    })
}

#[test]
fn clone_is_shareable_and_diagnostics_hide_all_credentials() {
    fn require_traits<T: Send + Sync + Clone>() {}
    require_traits::<R2Signer>();
    let s = signer(ORIGIN);
    assert!(s.uses_credential(&secret(ID)));
    assert!(s.uses_credential(&secret(KEY)));
    assert!(!s.uses_credential(&secret(&"c".repeat(32))));
    let put = s.clone().cert_put(CERT, 3, SHA256_ABC).unwrap();
    let get = s.cert_get(CERT).unwrap();
    let err = s.pack_relative_path(put.expose()).unwrap_err();
    let diagnostic = format!("{s:?} {put:?} {get:?} {err:?} {err}");
    for value in [ORIGIN, ID, KEY, CERT, "X-Amz-", SHA256_ABC] {
        assert!(!diagnostic.contains(value));
    }
    assert!(!put.into_string().contains(KEY));
    assert!(!get.into_string().contains(KEY));
}

const INLINE: [(&str, &str); 4] = [
    ("ENDPOINT", ORIGIN),
    ("BUCKET", "pm-test"),
    ("ACCESS_KEY_ID", ID),
    ("SECRET_ACCESS_KEY", KEY),
];

#[test]
fn configuration_is_explicit_and_fails_closed() {
    assert!(load(&[]).unwrap().is_none());
    let s = load(&INLINE).unwrap().unwrap();
    assert_eq!(s.ttl_secs(), 900);
    assert!(s
        .pack_get(PACK)
        .unwrap()
        .expose()
        .starts_with(&format!("{ORIGIN}/pm-test/packs/")));
    assert!(s
        .cert_get(CERT)
        .unwrap()
        .expose()
        .starts_with(&format!("{ORIGIN}/pm-test/certificates/")));
    for idx in 0..INLINE.len() {
        let mut settings = INLINE.to_vec();
        settings.remove(idx);
        assert!(load(&settings).is_err());
    }
    for bad in [
        ("ENDPOINT", ""),
        ("BUCKET", "ab"),
        ("BUCKET", "-bad"),
        ("BUCKET", "bad-"),
        ("BUCKET", "Bad"),
        ("BUCKET", "bad.bucket"),
        ("BUCKET", "a/b"),
        ("ACCESS_KEY_ID", "not-a-key"),
        ("SECRET_ACCESS_KEY", "pmt_0123456789abcdef0123456789abcdef"),
        ("ACCESS_KEY_ID", "0123456789abcdef0123456789abcde/"),
        ("SECRET_ACCESS_KEY", ID),
        ("ACCESS_KEY_ID_FILE", "/tmp/ignored"),
        ("SECRET_ACCESS_KEY_FILE", "/tmp/ignored"),
        ("TTL_SECS", ""),
        ("TTL_SECS", "0"),
        ("TTL_SECS", "-1"),
        ("TTL_SECS", "+5"),
        ("TTL_SECS", "3601"),
        ("PACK_PREFIX", "certificates"),
        ("PACK_PREFIX", "certificates/v2"),
        ("CERT_PREFIX", "packs/nested"),
        ("CERT_PREFIX", ""),
        ("CERT_PREFIX", "/root"),
        ("PACK_PREFIX", "v1/../data"),
        ("PACK_PREFIX", "packs/"),
        ("PACK_PREFIX", "v1//data"),
    ] {
        let mut settings = vec![bad];
        settings.extend(INLINE);
        let e = load(&settings).unwrap_err();
        let diagnostic = format!("{e:?} {e}");
        for sensitive in [ID, KEY, ORIGIN, "pmt_", "/tmp/ignored"] {
            assert!(!diagnostic.contains(sensitive));
        }
    }
    for ttl in ["1", "3600"] {
        let mut settings = INLINE.to_vec();
        settings.extend([
            ("TTL_SECS", ttl),
            ("PACK_PREFIX", "v1/p"),
            ("CERT_PREFIX", "v1/p-extra"),
        ]);
        let signer = load(&settings).unwrap().unwrap();
        assert_eq!(signer.ttl_secs().to_string(), ttl);
        assert!(signer
            .pack_get(PACK)
            .unwrap()
            .expose()
            .contains(&format!("&X-Amz-Expires={ttl}&")));
    }
}

#[cfg(unix)]
#[test]
fn unix_credential_files_reject_links_fifos_and_open_permissions() {
    use rustix::fs::{mkfifoat, Mode, CWD};
    use std::fs;
    use std::os::unix::fs::{symlink, PermissionsExt};
    use std::path::Path;

    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().canonicalize().unwrap();
    let id = root.join("access-key");
    let key = root.join("secret-key");
    fs::write(&id, format!("{ID}\n")).unwrap();
    fs::write(&key, format!("{KEY}\r\n")).unwrap();
    fs::set_permissions(&id, fs::Permissions::from_mode(0o400)).unwrap();
    fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
    let from_file = |path: &Path| {
        load(&[
            INLINE[0],
            INLINE[1],
            ("ACCESS_KEY_ID_FILE", id.to_str().unwrap()),
            ("SECRET_ACCESS_KEY_FILE", path.to_str().unwrap()),
        ])
    };
    let s = from_file(&key).unwrap().unwrap();
    assert!(s.uses_credential(&secret(ID)) && s.uses_credential(&secret(KEY)));
    assert!(from_file(Path::new("relative.key")).is_err());
    assert!(from_file(&root).is_err());
    let symlink_path = root.join("link");
    symlink(&key, &symlink_path).unwrap();
    assert!(from_file(&symlink_path).is_err());
    let parent_link = root.join("parent-link");
    symlink(&root, &parent_link).unwrap();
    assert!(from_file(&parent_link.join("secret-key")).is_err());
    let fifo = root.join("pipe");
    mkfifoat(CWD, &fifo, Mode::RUSR | Mode::WUSR).unwrap();
    assert!(from_file(&fifo).is_err());
    fs::set_permissions(&key, fs::Permissions::from_mode(0o640)).unwrap();
    let error = from_file(&key).unwrap_err();
    assert!(!error.to_string().contains(key.to_str().unwrap()));
    fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
    for bad in [
        format!("{KEY}\n{ID}"),
        format!(" {KEY}"),
        "x".repeat(MAX_CREDENTIAL_BYTES + 1),
    ] {
        fs::write(&key, bad).unwrap();
        assert!(from_file(&key).is_err());
    }
    fs::write(&key, KEY).unwrap();
    fs::hard_link(&key, root.join("hard-link")).unwrap();
    assert!(from_file(&key).is_err());
}
