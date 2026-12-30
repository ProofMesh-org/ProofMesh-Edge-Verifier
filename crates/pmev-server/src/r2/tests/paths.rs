#[test]
fn rejects_foreign_or_noncanonical_origins() {
    assert!(!signer(ORIGIN).is_loopback());
    assert!(signer("http://127.0.0.1:9911").is_loopback());
    assert!(signer("http://[::1]:9911").is_loopback());
    for jurisdiction in ["", ".eu", ".us", ".fedramp"] {
        let origin = ORIGIN.replace(".r2.", &format!("{jurisdiction}.r2."));
        assert!(validate_endpoint(&origin).is_some());
        assert!(validate_endpoint(&format!("{origin}/")).is_some());
    }
    for bad in [
        "https://r2.cloudflarestorage.com",
        "https://example.com",
        "https://not-an-account.r2.cloudflarestorage.com",
        "http://localhost:9000",
        "http://127.1",
        "http://127.0.0.1:0",
        "http://127.0.0.1.evil.test",
        "http://127.0.0.2",
        "http://[::ffff:127.0.0.1]",
        "http://2130706433",
        "http://127.0.0.1@evil.test",
        "http://@127.0.0.1",
        "http://127.0.0.1:80/../",
    ] {
        assert!(validate_endpoint(bad).is_none(), "{bad}");
    }
    for suffix in [
        ".evil.test",
        ":8443",
        "/foo/..",
        "//",
        "/.",
        "?",
        "#",
        "/?secret",
        "\n",
    ] {
        assert!(validate_endpoint(&format!("{ORIGIN}{suffix}")).is_none());
    }
    for bad in [
        ORIGIN.replace("https:", "http:"),
        ORIGIN.replace("https://", "https://token@"),
        ORIGIN.replace(".r2.", ".other.r2."),
        ORIGIN.replace(".r2.", ".eu.us.r2."),
    ] {
        assert!(validate_endpoint(&bad).is_none());
    }
}

#[test]
fn pack_urls_must_match_the_exact_configured_origin_bucket_and_prefix() {
    let signer = signer(ORIGIN);
    for ext in ["lcas", "ltoc", "obao", "dict"] {
        let path = format!("nested/part-1_a.{ext}");
        let stable = format!("{ORIGIN}/pm-test/packs/{path}");
        assert_eq!(signer.pack_relative_path(&stable).unwrap(), path);
        let signed = signer.pack_get(&path).unwrap();
        assert!(signed.expose().starts_with(&format!("{stable}?")));
        assert!(signer.pack_relative_path(signed.expose()).is_err());
    }
    for bad in [
        format!("{ORIGIN}.evil.test/pm-test/packs/{PACK}"),
        format!("{ORIGIN}:443/pm-test/packs/{PACK}"),
        format!("{ORIGIN}/other/../pm-test/packs/{PACK}"),
        format!("{ORIGIN}/other/packs/{PACK}"),
        format!("{ORIGIN}/pm-test/packs-other/{PACK}"),
        format!("{ORIGIN}/pm-test/certificates/{CERT}"),
        format!("{ORIGIN}/pm-test//packs/{PACK}"),
        format!("{ORIGIN}/pm-test/packs/%2e%2e/packs/{PACK}"),
    ] {
        assert!(signer.pack_relative_path(&bad).is_err());
    }
}

#[test]
fn object_keys_have_no_traversal_or_ambiguous_encoding() {
    let s = signer(ORIGIN);
    for bad in [
        "",
        ".",
        "..",
        "./a",
        "a/.",
        "a/..",
        "../a",
        "a/../b",
        "a//b",
        "a/",
        "/outside",
        "//outside.com",
        "https://outside.com",
        r"a\b",
        "a:b",
        "a?b",
        "a#b",
        "a%2fb",
        "a/%2E./b",
        "a/%252e%252e/b",
        "a b",
        "a\tb",
        "a\0b",
        "测试",
    ] {
        assert!(s.pack_get(bad).is_err(), "{bad}");
        assert!(s.cert_get(bad).is_err(), "{bad}");
        assert!(s.cert_put(bad, 3, SHA256_ABC).is_err(), "{bad}");
        assert!(s
            .pack_relative_path(&format!("{ORIGIN}/pm-test/packs/{bad}"))
            .is_err());
    }
    let max = "p".repeat(MAX_KEY_BYTES - "packs/".len());
    assert!(s.pack_get(&max).is_ok());
    assert!(s.pack_get(&(max + "x")).is_err());
}
