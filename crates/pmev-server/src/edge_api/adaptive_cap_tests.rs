use super::claim::{pending_certificates_cap, ADAPTIVE_MAX_PENDING_CERTS, BASE_MAX_PENDING_CERTS};

#[test]
fn adaptive_pending_cert_cap_covers_all_four_quadrants() {
    // Q1: Brand-new Sybil (even claiming 32/44 cores) stays pinned at 4 until >=10 verified.
    assert_eq!(
        pending_certificates_cap(16, 0, false, false),
        BASE_MAX_PENDING_CERTS
    );
    assert_eq!(
        pending_certificates_cap(4, 0, false, false),
        BASE_MAX_PENDING_CERTS
    );

    // Q2: Proven clean multi-slot donors scale `clamp(slots * 2, 4, 16)`; small (<4) stay at 4.
    assert_eq!(
        pending_certificates_cap(1, 0, true, false),
        BASE_MAX_PENDING_CERTS
    );
    assert_eq!(
        pending_certificates_cap(2, 0, true, false),
        BASE_MAX_PENDING_CERTS
    );
    assert_eq!(
        pending_certificates_cap(3, 0, true, false),
        BASE_MAX_PENDING_CERTS
    );
    assert_eq!(pending_certificates_cap(4, 0, true, false), 8);
    assert_eq!(pending_certificates_cap(6, 0, true, false), 12);
    assert_eq!(
        pending_certificates_cap(8, 0, true, false),
        ADAPTIVE_MAX_PENDING_CERTS
    );
    assert_eq!(
        pending_certificates_cap(16, 0, true, false),
        ADAPTIVE_MAX_PENDING_CERTS
    );
    assert_eq!(
        pending_certificates_cap(32, 0, true, false),
        ADAPTIVE_MAX_PENDING_CERTS
    );

    // Q3: First-offense circuit-breaker: a single invalid cert in 24h drops straight back to 4.
    assert_eq!(
        pending_certificates_cap(16, 1, true, false),
        BASE_MAX_PENDING_CERTS
    );
    assert_eq!(
        pending_certificates_cap(8, 2, true, false),
        BASE_MAX_PENDING_CERTS
    );

    // Q4: Slow-lane or cooldown member (including `has_recent_faults` RT-1 revocation)
    // never gets expanded cap even with 0 invalid certs in 24h.
    assert_eq!(
        pending_certificates_cap(16, 0, true, true),
        BASE_MAX_PENDING_CERTS
    );
    assert_eq!(
        pending_certificates_cap(8, 0, true, true),
        BASE_MAX_PENDING_CERTS
    );
    assert_eq!(
        pending_certificates_cap(4, 0, true, true),
        BASE_MAX_PENDING_CERTS
    );
}
