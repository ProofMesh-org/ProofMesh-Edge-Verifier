#[test]
fn matches_botocore_presigned_urls_including_host_port_and_payload_headers() {
    // Generated independently with botocore 1.45.8 S3SigV4QueryAuth,
    // service=s3, region=auto, expires=900, clock frozen at this instant.
    // AWSRequest had no GET headers and exactly Content-Length and
    // x-amz-meta-sha256 for PUT. All IDs and keys here are synthetic.
    let now = "2025-01-02T03:04:05Z".parse::<Timestamp>().unwrap();
    let put = Request::CertPut {
        length: 3,
        digest: SHA256_ABC,
    };
    let vectors = [
        (
            ORIGIN,
            Request::PackGet,
            PACK,
            "aa332da205111fb6448e96204679178ab4a1f2e80c6d75e248070b3b4379baa5",
        ),
        (
            ORIGIN,
            Request::CertGet,
            CERT,
            "d631a84bc733b06b0f36b1a5ad59ee096e264708e6f666696b41a52477a3f332",
        ),
        (
            ORIGIN,
            put,
            CERT,
            "22e1f9a104c66884fe20f1b70e72e57b1b4dd6e615b58cc1788fd71282fe60b0",
        ),
        (
            "http://127.0.0.1:9911",
            Request::CertGet,
            CERT,
            "a64cfb36afa987aeb8e22f7c45ff029f9d7e304f6f1125e0155281692cc11504",
        ),
        (
            "http://127.0.0.1:9911",
            put,
            CERT,
            "ddc6d478ca1d995024a8735d85e9476b449678bd1169805335521ce86c0fa371",
        ),
        (
            "http://[::1]:9911",
            Request::CertGet,
            CERT,
            "6b725301c353bb6f1ad6b760b31be8b7aeec1f14351135f2af72e6155d6f87ee",
        ),
        (
            "http://[::1]:9911",
            put,
            CERT,
            "817ba4bb761ec520fddc060dd4f941249c82caf260b7905b613bc54a106684a0",
        ),
    ];
    for (origin, request, path, signature) in vectors {
        let (prefix, headers) = match request {
            Request::PackGet => ("packs", "host"),
            Request::CertGet => ("certificates", "host"),
            Request::CertPut { .. } => {
                ("certificates", "content-length%3Bhost%3Bx-amz-meta-sha256")
            }
        };
        let expected = format!(
            "{origin}/pm-test/{prefix}/{path}?X-Amz-Algorithm=AWS4-HMAC-SHA256\
            &X-Amz-Credential={ID}%2F20250102%2Fauto%2Fs3%2Faws4_request\
            &X-Amz-Date=20250102T030405Z&X-Amz-Expires=900&X-Amz-SignedHeaders={headers}\
            &X-Amz-Signature={signature}"
        );
        assert_eq!(
            signer(origin).sign_at(request, path, now).unwrap().expose(),
            expected
        );
    }
}

#[test]
fn certificate_expiry_matches_the_signed_utc_second_and_ttl() {
    let signer = signer(ORIGIN);
    let (url, expires_ms) = signer.cert_put_with_expiry(CERT, 3, SHA256_ABC).unwrap();
    let url = Url::parse(url.expose()).unwrap();
    let query: std::collections::HashMap<_, _> = url.query_pairs().collect();
    let signed_at =
        jiff::civil::DateTime::strptime("%Y%m%dT%H%M%SZ", query["X-Amz-Date"].as_bytes())
            .unwrap()
            .to_zoned(jiff::tz::TimeZone::UTC)
            .unwrap()
            .timestamp();
    let ttl = query["X-Amz-Expires"].parse::<u64>().unwrap();
    assert_eq!(ttl, signer.ttl_secs());
    assert_eq!(expires_ms, signed_at.as_millisecond() as u64 + ttl * 1000);
}

#[test]
fn upload_bounds_and_digest_are_checked_before_signing() {
    let s = signer(ORIGIN);
    for length in [0, MAX_KPROOF_BYTES + 1, u64::MAX] {
        assert_eq!(
            s.cert_put(CERT, length, SHA256_ABC).unwrap_err(),
            R2Error::InvalidUpload
        );
    }
    for digest in [
        "".to_owned(),
        "0".repeat(65),
        "0".repeat(63),
        "h".repeat(64),
        SHA256_ABC.to_uppercase(),
        format!("{SHA256_ABC}\n"),
    ] {
        assert_eq!(
            s.cert_put(CERT, 3, &digest).unwrap_err(),
            R2Error::InvalidUpload
        );
    }
    for length in [1, MAX_KPROOF_BYTES] {
        let put = s.cert_put(CERT, length, SHA256_ABC).unwrap();
        assert!(put
            .expose()
            .contains("content-length%3Bhost%3Bx-amz-meta-sha256"));
        assert!(!put.expose().contains(SHA256_ABC));
    }
}
