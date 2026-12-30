use serde_json::Value;

use super::{LEAN_GITHASH, LEAN_VERSION};
use crate::guard_v2::ALLOWED_AXIOMS;
use crate::kernel_pool::{Fault, KernelFailure, KernelFailureKind};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Reply {
    Accepted,
    Rejected(KernelFailure),
    Error(KernelFailure),
}

pub(super) fn parse(line: &[u8]) -> Result<Value, Fault> {
    match serde_json::from_slice(line) {
        Ok(value @ Value::Object(_)) => Ok(value),
        _ => Err(Fault::Protocol("response is not a JSON object".into())),
    }
}

pub(super) fn read_ready(line: &[u8]) -> Result<(), Fault> {
    let value = parse(line)?;
    if value["ready"] != true || value["lean"] != LEAN_VERSION || value["githash"] != LEAN_GITHASH {
        return Err(Fault::Protocol(format!(
            "the replay tool is not built with Lean {LEAN_VERSION}"
        )));
    }
    Ok(())
}

/// Resource-limit errors from official Lean 4.36.0 that frozen `Replay.lean`'s
/// `replayFailure` (`endsWith "(kernel) deep recursion detected"`, etc.) misclassifies as
/// `kind: "invalid"`:
/// - `Kernel.Exception.deepRecursion` (`Lean/Message.lean:895`) appends
///   `, use \`set_option maxRecDepth <num>\` to increase the limit`.
/// - `check_nat_size` / `reduce_pow` / `get_count_arg` (`src/kernel/type_checker.cpp:299-313,636-639`)
///   throw `kernel_exception` (`Kernel.Exception.other`) on `LEAN_NAT_MAX_SIZE` or 32-bit count caps.
///
/// Reclassifying these as `Reply::Error(NotChecked)` preserves D22 (never blame a valid proof for
/// a resource cap) and triggers `Health::Spent` process recycling (D34) without modifying frozen
/// `Replay.lean`.
pub(super) const MISCLASSIFIED_LIMIT_SUFFIXES: [&str; 5] = [
    "(kernel) deep recursion detected, use `set_option maxRecDepth <num>` to increase the limit",
    "(kernel) the kernel refused a `Nat` numeral because its size exceeds the maximum; increase the LEAN_NAT_MAX_SIZE environment variable to allow it",
    "(kernel) the kernel refused to evaluate `Nat.pow` because the result would exceed the maximum numeral size; increase the LEAN_NAT_MAX_SIZE environment variable to allow it",
    "(kernel) the kernel refused to evaluate `Nat.pow` because its second argument does not fit in a 32-bit unsigned integer",
    "(kernel) the kernel refused to evaluate `Nat.shiftLeft` because its second argument does not fit in a 32-bit unsigned integer",
];

/// `tools/kproof-export/Replay.lean` truncates `"error"` at 4000 characters (`msg.take 4000`).
/// A truncated error message can end in a spoofed limit suffix whose closing quote/text was
/// sliced off by truncation, so truncated messages must never be reclassified as limits.
pub(super) const REPLAY_ERROR_TRUNCATE_CHARS: usize = 4000;

fn is_misclassified_limit(error: &str) -> bool {
    if error.chars().count() >= REPLAY_ERROR_TRUNCATE_CHARS {
        return false;
    }
    MISCLASSIFIED_LIMIT_SUFFIXES.iter().any(|suffix| {
        error == *suffix
            || error
                .strip_suffix(suffix)
                .is_some_and(|prefix| prefix.ends_with('\n') && !prefix.contains("(kernel)"))
    })
}

pub(super) fn read_reply(line: &[u8], id: &str) -> Result<Reply, Fault> {
    let protocol = |why: &str| Err(Fault::Protocol(why.to_owned()));
    let value = parse(line)?;
    if value["id"] != id {
        return protocol("response belongs to another request");
    }
    let error_msg = value["error"].as_str().unwrap_or_default();
    let failure = |kind| KernelFailure::new(kind, error_msg);
    match value["outcome"].as_str() {
        Some("accepted") => {}
        Some("rejected") => {
            // A missing or unknown kind says nothing about the proof (D22).
            let kind = match value["kind"].as_str() {
                // The tool gave up, so it does not contradict a kernel that went further.
                Some("limit") => return Ok(Reply::Error(failure(KernelFailureKind::NotChecked))),
                Some("invalid") if is_misclassified_limit(error_msg) => {
                    return Ok(Reply::Error(failure(KernelFailureKind::NotChecked)));
                }
                Some("invalid") => KernelFailureKind::ProofRejected,
                Some("not_allowed") => KernelFailureKind::NotAllowed,
                Some("missing") => KernelFailureKind::MissingDependency,
                _ => KernelFailureKind::NotChecked,
            };
            return Ok(Reply::Rejected(failure(kind)));
        }
        Some("error") => return Ok(Reply::Error(failure(KernelFailureKind::NotChecked))),
        _ => return protocol("unknown outcome"),
    }
    if !value["error"].is_null() || value["declarations"].as_u64().unwrap_or(0) == 0 {
        return protocol("acceptance contradicts itself");
    }
    // The tool leaves out axioms it already saw below a base constant, so the list only
    // serves to notice a forbidden one.
    let allowed = |axiom: &Value| axiom.as_str().is_some_and(|a| ALLOWED_AXIOMS.contains(&a));
    match value["axioms"].as_array() {
        Some(axioms) if axioms.iter().all(allowed) => Ok(Reply::Accepted),
        _ => protocol("accepted with axioms outside the allowed set"),
    }
}
