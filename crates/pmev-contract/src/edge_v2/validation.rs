use super::{ProtocolError, MAX_SIGNATURE_BYTES, MAX_URL_BYTES};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

pub(super) fn check(ok: bool, message: &'static str) -> Result<(), ProtocolError> {
    if ok {
        Ok(())
    } else {
        Err(ProtocolError::new(message))
    }
}

/// `draft-` followed by 12 lowercase hexadecimal characters. The Host demotes
/// quarantined nodes by this exact form, see decision D8.
pub fn is_valid_edge_worker_id(value: &str) -> bool {
    value
        .strip_prefix("draft-")
        .is_some_and(|id| is_hex(id, 12))
}

/// A nonzero 16-byte claim ID encoded as lowercase hexadecimal.
pub fn is_valid_poll_id(value: &str) -> bool {
    is_hex(value, 32) && value.bytes().any(|b| b != b'0')
}

pub const JOB_HANDLE_PREFIX: &str = "job-";
pub const JOB_HANDLE_HEX_LEN: usize = 48;

/// Form of the `request_id` in edge messages: `job-` and 48 lowercase hex.
pub fn is_valid_job_handle(value: &str) -> bool {
    value
        .strip_prefix(JOB_HANDLE_PREFIX)
        .is_some_and(|tag| is_hex(tag, JOB_HANDLE_HEX_LEN))
}

/// Worker identity of an access token: `draft-` plus the first 12 hex digits of
/// its SHA-256.
pub fn edge_worker_id(token: &str) -> String {
    let mut id = hex::encode(Sha256::digest(token.as_bytes()));
    id.truncate(12);
    format!("draft-{id}")
}

pub(super) fn is_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Canonical padded base64, non-empty, decoding to at most `max` bytes.
pub(super) fn is_base64(value: &str, max: usize) -> bool {
    if value.is_empty() || !value.len().is_multiple_of(4) {
        return false;
    }
    let body = value.trim_end_matches('=');
    let padding = value.len() - body.len();
    padding <= 2
        && value.len() / 4 * 3 - padding <= max
        && body
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
}

/// HTTPS, or plain HTTP to a literal loopback address. No user info.
pub(super) fn is_valid_artifact_url(value: &str) -> bool {
    if value.len() > MAX_URL_BYTES || !value.bytes().all(|b| b.is_ascii_graphic()) {
        return false;
    }
    let (rest, needs_loopback) = match (
        value.strip_prefix("https://"),
        value.strip_prefix("http://"),
    ) {
        (Some(rest), _) => (rest, false),
        (_, Some(rest)) => (rest, true),
        _ => return false,
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.is_empty() || authority.contains(['@', '\\']) {
        return false;
    }
    let loopback = ["127.0.0.1", "[::1]"].into_iter().any(|host| {
        authority
            .strip_prefix(host)
            .is_some_and(|port| port.is_empty() || port.starts_with(':'))
    });
    loopback || !needs_loopback
}

/// Quoted Lean names such as `«a b»` may contain spaces.
pub(super) fn is_valid_constant_name(name: &str) -> bool {
    name.len() <= MAX_SIGNATURE_BYTES
        && !name.trim().is_empty()
        && !name.chars().any(char::is_control)
}

pub(super) fn all_unique<'a>(names: impl IntoIterator<Item = &'a str>) -> bool {
    let mut seen = BTreeSet::new();
    names.into_iter().all(|name| seen.insert(name))
}

/// Whether `address` is a globally routable public unicast IP (RFC 6890 / D37 §3).
///
/// Rejects unspecified, loopback, private, link-local, CGNAT (`100.64.0.0/10`),
/// multicast, broadcast, documentation, benchmarking, reserved IPv4 blocks, and
/// non-global IPv6 ranges (ULA `fc00::/7`, link-local `fe80::/10`, multicast, etc.).
pub fn is_public_unicast_ip(address: std::net::IpAddr) -> bool {
    match address.to_canonical() {
        std::net::IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            let this_network = a == 0;
            let cgnat = a == 100 && (b & 0b1100_0000) == 64;
            let ietf_protocol = a == 192 && b == 0 && c == 0;
            let benchmarking = a == 198 && (b == 18 || b == 19);
            let reserved_or_broadcast = a >= 240;
            !(this_network
                || v4.is_unspecified()
                || v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_documentation()
                || cgnat
                || ietf_protocol
                || benchmarking
                || reserved_or_broadcast)
        }
        std::net::IpAddr::V6(v6) => {
            let [s0, s1, s2, ..] = v6.segments();
            let global_unicast_range = (s0 & 0xe000) == 0x2000;
            let documentation = s0 == 0x2001 && s1 == 0x0db8;
            let benchmarking = s0 == 0x2001 && s1 == 0x0002 && s2 == 0;
            let orchid = s0 == 0x2001 && ((s1 & 0xfff0) == 0x0010 || (s1 & 0xfff0) == 0x0020);
            global_unicast_range && !(documentation || benchmarking || orchid)
        }
    }
}
