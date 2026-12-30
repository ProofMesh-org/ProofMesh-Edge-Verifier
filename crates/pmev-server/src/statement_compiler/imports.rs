use std::collections::HashSet;

fn is_plain_lean_module_name(name: &str) -> bool {
    !name.is_empty()
        && name.split('.').all(|seg| {
            let mut chars = seg.chars();
            let Some(first) = chars.next() else {
                return false;
            };
            (first.is_ascii_alphabetic() || first == '_')
                && chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '\'')
        })
}

/// Masks Lean `--` line comments, nested `/- ... -/` block comments, and `"..."` string literals
/// with spaces (preserving `\n`) so Phase 2 can reliably detect any post-header `import` directive
/// without false positives from commented-out text. Returns `None` on unbalanced block comments.
fn mask_lean_comments_and_strings(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0usize;
    let mut block_depth = 0usize;
    let mut in_line_comment = false;
    let mut in_string = false;

    while i < bytes.len() {
        let b = bytes[i];
        if in_line_comment {
            if b == b'\n' {
                in_line_comment = false;
                out.push('\n');
            } else {
                out.push(' ');
            }
            i += 1;
            continue;
        }
        if block_depth > 0 {
            if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'-' {
                block_depth += 1;
                out.push_str("  ");
                i += 2;
                continue;
            }
            if b == b'-' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                block_depth -= 1;
                out.push_str("  ");
                i += 2;
                continue;
            }
            out.push(if b == b'\n' { '\n' } else { ' ' });
            i += 1;
            continue;
        }
        if in_string {
            if b == b'\\' && i + 1 < bytes.len() {
                out.push_str("  ");
                i += 2;
                continue;
            }
            if b == b'"' {
                in_string = false;
            }
            out.push(if b == b'\n' { '\n' } else { ' ' });
            i += 1;
            continue;
        }
        if b == b'-' && i + 1 < bytes.len() && bytes[i + 1] == b'-' {
            in_line_comment = true;
            out.push_str("  ");
            i += 2;
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'-' {
            block_depth = 1;
            // In Lean 4, `/--` (docstring opener) consumes 3 bytes so `/--/` is NOT closed.
            if i + 2 < bytes.len() && bytes[i + 2] == b'-' {
                out.push_str("   ");
                i += 3;
            } else {
                out.push_str("  ");
                i += 2;
            }
            continue;
        }
        if b == b'"' {
            in_string = true;
            out.push(' ');
            i += 1;
            continue;
        }
        let ch = text[i..].chars().next()?;
        out.push(ch);
        i += ch.len_utf8();
    }
    (block_depth == 0).then_some(out)
}

/// Strictly extracts a pure, contiguous leading `import <Module>` header eligible for Lean 4.36.0
/// `--incr-load` fast-path reuse (zero fallback penalty).
///
/// Lean 4.36.0's incremental header reuse requires byte-exact header trivia matching the `.snap`:
/// leading BOM, leading blank lines or comments, `prelude`/`module`, blank lines or comments
/// between imports, duplicate imports, or non-plain modifiers (`public`/`meta`/`all`) trigger a
/// silent fallback that is ~1.8x slower and uses ~2x RAM. All such inputs safely return `None`
/// (plain cold compile), and Phase 2 scans the comment-masked tail to reject any split `import`
/// header (preventing truncated-prefix mismatch).
pub(super) fn extract_import_header(source: &str) -> Option<String> {
    if source.is_empty() || source.starts_with('\u{feff}') {
        return None;
    }
    let mut header = String::new();
    let mut seen: HashSet<&str> = HashSet::new();
    let mut count = 0usize;
    let mut body_offset = source.len();
    let mut offset = 0usize;

    for raw_line in source.split_inclusive('\n') {
        let line = raw_line
            .strip_suffix('\n')
            .unwrap_or(raw_line)
            .strip_suffix('\r')
            .unwrap_or_else(|| raw_line.strip_suffix('\n').unwrap_or(raw_line));
        if let Some(rest) = line.strip_prefix("import ") {
            if !is_plain_lean_module_name(rest) || !seen.insert(rest) {
                return None;
            }
            header.push_str("import ");
            header.push_str(rest);
            header.push('\n');
            count += 1;
            offset += raw_line.len();
        } else {
            body_offset = offset;
            break;
        }
    }
    if count == 0 {
        return None;
    }

    // Phase 2: Verify no further top-level `import` directive appears after a blank line or
    // comment (which would mean this header was truncated and would mismatch a clean `.snap`).
    let tail = &source[body_offset..];
    let masked_tail = mask_lean_comments_and_strings(tail)?;
    for line in masked_tail.split('\n') {
        let trimmed = line.trim_start();
        if trimmed.starts_with("import ")
            || trimmed.starts_with("import\t")
            || trimmed == "import"
            || trimmed.starts_with("public import")
            || trimmed.starts_with("meta import")
        {
            return None;
        }
    }

    Some(header)
}
