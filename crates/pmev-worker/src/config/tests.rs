use super::*;

fn parse(extra: &str) -> Result<Config, ConfigError> {
    Config::parse(format!(r#"{{"server_url":"https://example.org"{extra}}}"#).as_bytes())
}

#[test]
fn defaults_favour_the_owner_of_the_machine() {
    let config = parse("").unwrap();
    assert_eq!(config.slots, 1);
    assert_eq!(config.cold_cache_mib, 0);
    assert!(!config.constrained_unpack);
    assert!(config.delta_origin.is_none());
    assert!(config.yield_policy.when_active && config.yield_policy.pause_on_battery);
    assert!(config.max_memory_mb.is_none() && config.update_feed_url.is_none());
    assert_eq!(config.mmap_lock, MmapLockMode::Auto);
    assert!(!config.p2p.enabled);
    assert!(config.p2p.bind.is_none());
    assert!(config.p2p.nat_type.is_none());
    assert_eq!(config.p2p.uplink_kbps, 0);
    assert!(config.p2p.max_upload_bytes_per_sec.is_none());
    let on = parse(r#","mmap_lock":"on""#).unwrap();
    assert_eq!(on.mmap_lock, MmapLockMode::On);
}

#[test]
fn p2p_config_validates_bind_and_redacts_ip_in_debug() {
    let cfg = parse(
        r#","p2p":{"enabled":true,"bind":"93.184.216.34:41234","nat_type":"public_v4","uplink_kbps":100000,"max_upload_bytes_per_sec":1500000}"#,
    )
    .unwrap();
    assert!(cfg.p2p.enabled);
    assert_eq!(
        cfg.p2p.parsed_bind(),
        Some("93.184.216.34:41234".parse().unwrap())
    );
    assert_eq!(cfg.p2p.nat_type, Some(NatType::PublicV4));
    assert_eq!(cfg.p2p.uplink_kbps, 100_000);
    assert_eq!(cfg.p2p.max_upload_bytes_per_sec, Some(1_500_000));

    let rendered = format!("{:?}", cfg.p2p);
    assert!(!rendered.contains("93.184.216.34"), "{rendered}");
    assert!(!rendered.contains("41234"), "{rendered}");
    assert!(rendered.contains("bind_configured: true"), "{rendered}");

    // IPv6 bind and download-only config parse cleanly.
    let v6 =
        parse(r#","p2p":{"enabled":true,"bind":"[::]:0","max_upload_bytes_per_sec":0}"#).unwrap();
    assert_eq!(v6.p2p.parsed_bind(), Some("[::]:0".parse().unwrap()));
    assert_eq!(v6.p2p.max_upload_bytes_per_sec, Some(0));

    // Invalid bind or unknown fields rejected cleanly.
    for bad in [
        r#","p2p":{"enabled":true,"bind":"not-a-socket"}"#,
        r#","p2p":{"enabled":true,"bind":"0.0.0.0"}"#,
        r#","p2p":{"enabled":true,"bind":" 0.0.0.0:41234"}"#,
        r#","p2p":{"enabled":true,"nat_type":"invalid"}"#,
        r#","p2p":{"enabled":true,"unknown_field":1}"#,
    ] {
        assert!(parse(bad).is_err(), "{bad}");
    }
}

#[test]
fn rejects_bad_values_without_quoting_them() {
    for bad in [
        r#","slots":0"#,
        r#","slots":65"#,
        r#","lean_threads":0"#,
        r#","max_memory_mb":1"#,
        r#","cache_max_gb":0"#,
        r#","yield":{"min_battery_percent":101}"#,
        r#","isp_region_tag":"a b""#,
        r#","toolchains":{"leanprover/lean4:v4.36.0":"relative"}"#,
        r#","toolchains":{"../x":"/abs"}"#,
        r#","kproof_export":{"program":"relative","sha256":"","lean_version":"4.36.0"}"#,
    ] {
        assert!(parse(bad).is_err(), "{bad}");
    }
    let error = parse(r#","pmt_secretvalue":"pmt_other""#)
        .unwrap_err()
        .to_string();
    assert!(!error.contains("pmt_"), "{error}");
}

#[test]
fn trust_root_base_url_accepts_only_clean_https_or_loopback_http() {
    for good in [
        "https://releases.example.org/trust-roots",
        "https://releases.example.org/trust-roots/",
        "http://127.0.0.1:8792/roots",
        "http://[::1]:8792/roots",
    ] {
        let config = parse(&format!(r#","trust_root_base_url":"{good}""#)).unwrap();
        assert_eq!(config.trust_root_base_url.as_deref(), Some(good));
    }
    for bad in [
        "http://releases.example.org/roots",
        "http://localhost:8792/roots",
        "ftp://releases.example.org/roots",
        "https://user:pmt_secret@releases.example.org/roots",
        "https://releases.example.org/roots?token=pmt_secret",
        "https://releases.example.org/roots#frag",
        "https://releases.example.org/roots\\x",
        "https://releases.example.org/roots with space",
        "",
        "/relative/path",
    ] {
        let encoded = serde_json::to_string(bad).unwrap();
        let err = parse(&format!(r#","trust_root_base_url":{encoded}"#))
            .unwrap_err()
            .to_string();
        assert!(!err.contains("pmt_secret"), "{bad}: {err}");
    }
}

#[test]
fn token_is_checked_and_never_shown() {
    let token = Token::parse(" pmt_abcdef \n").unwrap();
    assert_eq!(token.expose(), "pmt_abcdef");
    assert!(!format!("{token:?}").contains("abcdef"));
    for bad in ["", "  ", "a b", "a\nb", "\u{e9}", &"x".repeat(513)] {
        assert!(Token::parse(bad).is_err(), "{bad:?}");
    }
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("token");
    let env = Token::load(Some("pmt_env".into()), &file).unwrap();
    assert_eq!(env.expose(), "pmt_env");
    assert!(matches!(
        Token::load(None, &file),
        Err(ConfigError::NoToken)
    ));
}

#[cfg(any(unix, windows))]
#[test]
fn a_token_file_others_can_read_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("token");
    fs::write(&file, "pmt_exposed").unwrap();
    // `*S-1-1-0` 是 Everyone。
    #[cfg(windows)]
    assert!(std::process::Command::new("icacls")
        .arg(&file)
        .args(["/grant", "*S-1-1-0:R"])
        .stdout(std::process::Stdio::null())
        .status()
        .unwrap()
        .success());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&file, fs::Permissions::from_mode(0o640)).unwrap();
    }
    let error = Token::load(None, &file).unwrap_err();
    assert!(matches!(error, ConfigError::TokenExposed(_)), "{error}");
    assert!(!error.to_string().contains("pmt_"));
}

#[cfg(any(unix, windows))]
#[test]
fn token_file_round_trips_and_links_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("config/token");
    assert!(Token::begin_enrollment(&file, true).is_err());
    let guard = Token::begin_enrollment(&file, false).unwrap();
    assert!(Token::begin_enrollment(&file, false).is_err());
    Token::parse("pmt_first").unwrap().save(&file).unwrap();
    drop(guard);
    assert!(Token::begin_enrollment(&file, false).is_err());
    assert!(Token::parse("pmt_second").unwrap().save(&file).is_err());
    assert_eq!(Token::load(None, &file).unwrap().expose(), "pmt_first");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&file).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        assert!(Token::load(None, &link).is_err());
        assert!(Token::begin_enrollment(&link, false).is_err());
        assert!(Token::parse("pmt_third").unwrap().save(&link).is_err());
        assert_eq!(fs::read_link(&link).unwrap(), file);
    }
}

#[test]
fn directories_need_an_absolute_home() {
    assert!(Dirs::from_env(|_| None).is_none());
    assert!(Dirs::from_env(|_| Some("relative".into())).is_none());
    let home = if cfg!(windows) { "C:\\u" } else { "/home/u" };
    let dirs = Dirs::from_env(|_| Some(home.into())).unwrap();
    assert!(dirs.cache.starts_with(home) && dirs.cache != dirs.state);
}
