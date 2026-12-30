use super::{LEASE_ID_LEN, LEASE_ID_PREFIX, MAX_DETAIL_LEN, MAX_IDENTIFIER_LEN};

/// Validate protocol identifier strings (`1..=128` ASCII bytes).
pub fn is_valid_identifier(value: &str) -> bool {
    (1..=MAX_IDENTIFIER_LEN).contains(&value.len())
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_:.".contains(&c))
}

/// The Host additionally refuses `.` and `..` as a worker identity.
pub fn is_valid_worker_id(value: &str) -> bool {
    is_valid_identifier(value) && !matches!(value, "." | "..")
}

/// Pinned toolchain: `leanprover/lean4:v<major>.<minor>.<patch>[-rc<n>]`.
pub fn is_valid_lean_toolchain(value: &str) -> bool {
    let number =
        |part: &str| (1..=6).contains(&part.len()) && part.bytes().all(|b| b.is_ascii_digit());
    let Some(version) = value.strip_prefix("leanprover/lean4:v") else {
        return false;
    };
    let (core, rc) = match version.split_once("-rc") {
        Some((core, rc)) => (core, Some(rc)),
        None => (version, None),
    };
    core.split('.').count() == 3 && core.split('.').all(number) && rc.is_none_or(number)
}

/// Submit tokens and receipt keys: at least 32 printable ASCII characters, and not
/// a personal access token configured by mistake.
pub fn is_valid_secret(value: &str) -> bool {
    value.len() >= 32 && value.bytes().all(|b| b.is_ascii_graphic()) && !value.starts_with("pmt_")
}

/// Capabilities whose receipts may name any worker. All others must name the
/// configured canonical worker.
pub fn is_formal_l1(capability: &str) -> bool {
    matches!(capability, "lean4:l1" | "lean4:l1-glue")
}

/// Cut `detail` to [`MAX_DETAIL_LEN`] bytes without splitting a character.
pub fn truncate_detail(detail: &str) -> &str {
    if detail.len() <= MAX_DETAIL_LEN {
        return detail;
    }
    let mut end = MAX_DETAIL_LEN;
    while !detail.is_char_boundary(end) {
        end -= 1;
    }
    &detail[..end]
}

/// Prepare tool output for a receipt: trim it, mask `pmt_*` access tokens and keep
/// it within [`MAX_DETAIL_LEN`]. A token cut by the limit still starts with its
/// prefix, so it is masked like a whole one.
pub fn sanitize_detail(raw: &str) -> Option<String> {
    const PREFIX: &str = "pmt_";
    let mut out = String::new();
    let mut rest = truncate_detail(raw.trim());
    while let Some((before, token)) = rest.split_once(PREFIX) {
        out.push_str(before);
        out.push_str("pmt_[REDACTED]");
        rest =
            token.trim_start_matches(|c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'));
    }
    out.push_str(rest);
    let detail = truncate_detail(&out).trim_end();
    (!detail.is_empty()).then(|| detail.to_owned())
}

/// Validate a 64-character lowercase hexadecimal SHA-256 digest.
pub fn is_valid_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}

/// Format an opaque, bounded lease identifier (`lease-<16 lowercase hex>`).
pub fn format_lease_id(seq: u64) -> String {
    format!("{LEASE_ID_PREFIX}{seq:016x}")
}

/// Parse and validate an opaque lease identifier, returning its sequence number.
pub fn parse_lease_id_seq(value: &str) -> Option<u64> {
    if value.len() != LEASE_ID_LEN {
        return None;
    }
    let hex = value.strip_prefix(LEASE_ID_PREFIX)?;
    if !hex
        .bytes()
        .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
    {
        return None;
    }
    let seq = u64::from_str_radix(hex, 16).ok()?;
    (seq >= 1).then_some(seq)
}

pub fn is_valid_lease_id(value: &str) -> bool {
    parse_lease_id_seq(value).is_some()
}
