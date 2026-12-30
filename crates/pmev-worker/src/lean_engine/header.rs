//! 识别规范导入头，计算 PCH 缓存键并估计源码规模。

use pmev_cas::Hash;

use crate::pch_cache::{CanonicalHeader, HeaderKind};

/// Zero-tolerance canonical header extractor for Stage-3 `Classic` + `Module` local PCH gating.
pub(crate) fn extract_canonical_header(source: &[u8]) -> Option<CanonicalHeader> {
    let text = std::str::from_utf8(source).ok()?;
    if text.starts_with('\u{feff}') {
        return None;
    }
    let mut lines = text.lines();
    let first_raw = lines.next()?;
    let first_line = first_raw.strip_suffix('\r').unwrap_or(first_raw);

    let (kind, mut header_lines, mut first_body_line): (HeaderKind, Vec<String>, Option<&str>);

    if first_line == "module" {
        kind = HeaderKind::Module;
        header_lines = vec!["module".to_owned()];
        let second_raw = lines.next()?;
        let second_line = second_raw.strip_suffix('\r').unwrap_or(second_raw);
        let parsed = parse_module_import_line(second_line)?;
        header_lines.push(parsed);
        first_body_line = None;
        for raw in &mut lines {
            let line = raw.strip_suffix('\r').unwrap_or(raw);
            if let Some(imp) = parse_module_import_line(line) {
                header_lines.push(imp);
            } else {
                first_body_line = Some(line);
                break;
            }
        }
    } else if let Some(rest) = first_line.strip_prefix("module import ") {
        if !is_valid_module_ident(rest) {
            return None;
        }
        kind = HeaderKind::Module;
        header_lines = vec![format!("module import {rest}")];
        first_body_line = None;
        for raw in &mut lines {
            let line = raw.strip_suffix('\r').unwrap_or(raw);
            if let Some(imp) = parse_module_import_line(line) {
                header_lines.push(imp);
            } else {
                first_body_line = Some(line);
                break;
            }
        }
    } else {
        let rest = first_line.strip_prefix("import ")?;
        if !is_valid_module_ident(rest) {
            return None;
        }
        kind = HeaderKind::Classic;
        header_lines = vec![format!("import {rest}")];
        first_body_line = None;
        for raw in &mut lines {
            let line = raw.strip_suffix('\r').unwrap_or(raw);
            if let Some(mod_name) = line.strip_prefix("import ") {
                if !is_valid_module_ident(mod_name) {
                    return None;
                }
                header_lines.push(format!("import {mod_name}"));
            } else {
                first_body_line = Some(line);
                break;
            }
        }
    }

    let has_header_directive = |raw: &str| {
        let mut tokens = raw.split_whitespace();
        let Some(first) = tokens.next() else {
            return false;
        };
        if matches!(first, "import" | "module" | "prelude") {
            return true;
        }
        if matches!(first, "public" | "private" | "meta") {
            let second = tokens.next();
            let third = tokens.next();
            return second == Some("import")
                || (matches!(second, Some("meta" | "public")) && third == Some("import"));
        }
        false
    };
    if first_body_line.is_some_and(has_header_directive) || lines.any(has_header_directive) {
        return None;
    }

    let mut out = header_lines.join("\n");
    out.push('\n');
    Some(CanonicalHeader { kind, text: out })
}

fn is_valid_module_ident(rest: &str) -> bool {
    if rest.is_empty() || rest == "all" || rest.contains("--") || rest.contains("/-") {
        return false;
    }
    rest.split('.').all(|seg| {
        let Some(first) = seg.bytes().next() else {
            return false;
        };
        (first.is_ascii_alphabetic() || first == b'_')
            && seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'\''))
    })
}

fn parse_module_import_line(line: &str) -> Option<String> {
    for prefix in [
        "public meta import ",
        "public import ",
        "meta import ",
        "import ",
    ] {
        if let Some(rest) = line.strip_prefix(prefix) {
            if is_valid_module_ident(rest) {
                return Some(format!("{prefix}{rest}"));
            }
            return None;
        }
    }
    None
}

/// Derives the local-only PCH cache key for Stage-2 `--incr-header-save` / `--incr-load`.
///
/// SECURITY (R1 invariant): Lean 4.36.0 freezes `cmdState.scopes[0].opts` inside the saved v3
/// snapshot and silently ignores ALL load-time `-D*` CLI flags (`-DautoImplicit=false`,
/// `-DmaxHeartbeats=...`, `-DmaxRecDepth=...`, `-DElab.async=...`, `-DwarningAsError=...`, etc.)
/// on the fast path. Every `-D` option passed to Lean MUST therefore be canonicalized, sorted, and
/// length-prefixed into the snapshot key so two distinct option profiles never share a `.snap`.
///
/// TODO(stage2-pch): wire into `LeanEngine` local `pch_cache` once Worker PCH lifecycle lands.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn pch_cache_key(
    toolchain_version: &str,
    base_pack_bao_root: &str,
    canonical_header: &str,
    lean_d_options: &[&str],
) -> Hash {
    let mut sorted_opts: Vec<&str> = lean_d_options
        .iter()
        .copied()
        .filter(|opt| !opt.is_empty())
        .collect();
    sorted_opts.sort_unstable();
    sorted_opts.dedup();

    let mut hasher = blake3::Hasher::new();
    let feed = |h: &mut blake3::Hasher, part: &[u8]| {
        h.update(&(part.len() as u64).to_le_bytes());
        h.update(part);
    };
    feed(&mut hasher, b"pmev-local-pch-v2");
    feed(&mut hasher, toolchain_version.as_bytes());
    feed(&mut hasher, base_pack_bao_root.as_bytes());
    feed(&mut hasher, canonical_header.as_bytes());
    hasher.update(&(sorted_opts.len() as u64).to_le_bytes());
    for opt in sorted_opts {
        feed(&mut hasher, opt.as_bytes());
    }
    hasher.finalize()
}

/// Conservative O(N) classifier identifying tiny submissions (<=3 top-level declarations and
/// <=160 lines) that gain no intra-file parallelism from multi-threaded async elaboration.
///
/// TODO(stage2-pch): combine with PCH adaptive threading policy once local PCH cache lands.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn is_light_submission(source: &[u8]) -> bool {
    const MAX_LIGHT_LINES: usize = 160;
    const MAX_LIGHT_DECLS: usize = 3;
    let Ok(text) = std::str::from_utf8(source) else {
        return false;
    };
    let mut lines = 0usize;
    let mut decls = 0usize;
    for raw in text.lines() {
        lines += 1;
        if lines > MAX_LIGHT_LINES {
            return false;
        }
        let mut rest = raw.trim_start();
        loop {
            let stripped = [
                "private ",
                "protected ",
                "noncomputable ",
                "unsafe ",
                "partial ",
                "meta ",
                "scoped ",
                "local ",
            ]
            .iter()
            .find_map(|prefix| rest.strip_prefix(prefix));
            match stripped {
                Some(next) => rest = next.trim_start(),
                None => break,
            }
        }
        let is_decl = [
            "theorem",
            "lemma",
            "def",
            "abbrev",
            "inductive",
            "structure",
            "class",
            "instance",
            "example",
        ]
        .iter()
        .any(|kw| {
            rest.strip_prefix(kw)
                .is_some_and(|after| after.is_empty() || after.starts_with(char::is_whitespace))
        });
        if is_decl {
            decls += 1;
            if decls > MAX_LIGHT_DECLS {
                return false;
            }
        }
    }
    decls <= MAX_LIGHT_DECLS
}
