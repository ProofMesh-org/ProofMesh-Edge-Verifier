use super::{ascii_word, space, Issues, MAX_COMMUNITY_IMPORTS};
use pmev_contract::pm_v1::MAX_SOURCE_BYTES;
use std::collections::BTreeSet;

// --- Comments ---------------------------------------------------------------

/// Blank out comments, keeping line breaks and character positions.
/// `None` when the delimiters are unbalanced.
pub(super) fn mask_comments(source: &str) -> Option<String> {
    let mut visible = String::with_capacity(source.len());
    let mut chars = source.chars().peekable();
    let mut depth = 0usize;
    let mut line_comment = false;
    while let Some(c) = chars.next() {
        if c == '\n' {
            visible.push('\n');
            line_comment = false;
        } else if line_comment {
            visible.push(' ');
        } else if c == '/' && chars.peek() == Some(&'-') {
            chars.next();
            depth += 1;
            visible.push_str("  ");
        } else if c == '-' && chars.peek() == Some(&'/') {
            depth = depth.checked_sub(1)?;
            chars.next();
            visible.push_str("  ");
        } else if depth != 0 {
            visible.push(' ');
        } else if c == '-' && chars.peek() == Some(&'-') {
            chars.next();
            line_comment = true;
            visible.push_str("  ");
        } else {
            visible.push(c);
        }
    }
    (depth == 0).then_some(visible)
}

/// Tokens that can swallow the first character of a comment delimiter: all of Lean
/// 4.36.0 and Mathlib v4.36.0 (`fc4f59e5`), scoped notation included. A test in
/// `lean_tests` compares the list with these libraries; run it for every upgrade.
/// Other libraries of a base may add more, which only the kernels make up for.
pub(super) const ABSORBING_TOKENS: [&str; 6] = ["//", "\\/", "<-", "</", "D-", "D/"];

/// Length of the ASCII identifier at the start of `text`, 0 if there is none.
fn ascii_identifier(text: &str) -> usize {
    let first = |c: Option<char>| c.is_some_and(|c| c.is_ascii_alphabetic() || c == '_');
    if !first(text.chars().next()) {
        return 0;
    }
    text.char_indices()
        .find(|&(at, c)| match c {
            '.' => !first(text[at + 1..].chars().next()),
            _ => !ascii_word(c) && !matches!(c, '\'' | '!' | '?'),
        })
        .map_or(text.len(), |(at, _)| at)
}

/// The same mask with the delimiters found the way Lean 4.36's lexer finds them.
pub(super) fn mask_comments_like_lean(source: &str) -> Option<String> {
    fn blank(visible: &mut String, text: &str) {
        visible.extend(text.chars().map(|c| if c == '\n' { c } else { ' ' }));
    }
    let mut visible = String::with_capacity(source.len());
    let mut depth = 0usize;
    let mut rest = source;
    while let Some(c) = rest.chars().next() {
        let len;
        if depth > 0 {
            len = if rest.starts_with("/-") {
                depth += 1;
                2
            } else if rest.starts_with("-/") {
                depth -= 1;
                2
            } else {
                c.len_utf8()
            };
            blank(&mut visible, &rest[..len]);
        } else if let Some(body) = rest.strip_prefix("/-") {
            // `/--` and `/-!` are tokens. After a plain `/-` the lexer steps over
            // one more character without looking at it.
            depth = 1;
            len = 2 + body.chars().next().map_or(0, char::len_utf8);
            blank(&mut visible, &rest[..len]);
        } else if rest.starts_with("--") {
            len = rest.find('\n').unwrap_or(rest.len());
            blank(&mut visible, &rest[..len]);
        } else if rest.starts_with("-/") {
            return None;
        } else {
            // `D-` is a token of its own, but not at the end of `BAD-`.
            len = match ABSORBING_TOKENS.iter().find(|t| rest.starts_with(**t)) {
                Some(token) => token.len(),
                None => ascii_identifier(rest).max(c.len_utf8()),
            };
            visible.push_str(&rest[..len]);
        }
        rest = &rest[len..];
    }
    (depth == 0).then_some(visible)
}

// --- Import header ----------------------------------------------------------

pub(super) struct Header {
    pub(super) imports: Vec<String>,
    pub(super) errors: Issues,
    pub(super) masked: Option<String>,
}

fn import_line(line: &str) -> Option<&str> {
    let rest = line.trim_matches([' ', '\t']).strip_prefix("import")?;
    if !rest.starts_with([' ', '\t']) {
        return None;
    }
    let name = rest.trim_start_matches([' ', '\t']);
    name.split('.')
        .all(|part| {
            part.starts_with(|c: char| c.is_ascii_alphabetic()) && part.chars().all(ascii_word)
        })
        .then_some(name)
}

fn contains_import(line: &str) -> bool {
    line.match_indices("import").any(|(start, word)| {
        !line[..start].ends_with(ascii_word) && !line[start + word.len()..].starts_with(ascii_word)
    })
}

pub(super) fn is_mathlib(name: &str) -> bool {
    name == "Mathlib" || name.starts_with("Mathlib.")
}

fn base_import(name: &str) -> bool {
    is_mathlib(name)
        || matches!(name, "Main" | "Statements")
        || name.starts_with("Lib.")
        || name.starts_with("New.")
}

pub(super) fn is_listed(name: &str, allowed: &BTreeSet<String>) -> bool {
    allowed.contains(name)
        || (allowed.contains("ResearchSupport.GRH")
            && name.starts_with("ResearchSupport.GRHSource."))
}

/// Matches masked text only.
pub(super) fn opens_shared_block(line: &str) -> bool {
    line.split_whitespace()
        .eq(["namespace", "ProofMesh.Shared"])
}

pub(super) fn check_import_header(
    source: &str,
    allowed: &BTreeSet<String>,
    target: Option<&str>,
) -> Header {
    let mut header = Header {
        imports: Vec::new(),
        errors: Issues::default(),
        masked: None,
    };
    let errors = &mut header.errors;
    if source.is_empty() {
        errors.push("proof file is empty".into());
        return header;
    }
    if source.len() > MAX_SOURCE_BYTES {
        errors.push(format!(
            "proof file exceeds {MAX_SOURCE_BYTES} bytes (8 MiB)"
        ));
        return header;
    }
    if source.contains('\0') {
        errors.push("proof file holds a NUL byte".into());
    }
    let mut chars = source.chars().peekable();
    while let Some(c) = chars.next() {
        let line_break = c == '\r' && chars.peek() == Some(&'\n');
        if !line_break && matches!(c, '\0'..='\x08' | '\x0b'..='\x1f' | '\x7f') {
            errors.push("proof file holds control characters".into());
            break;
        }
    }
    if source.contains(|c| {
        matches!(c,
            '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}')
    }) {
        errors.push("proof file holds invisible or direction-changing characters".into());
    }
    header.masked = mask_comments(source);
    if header.masked.is_none() {
        errors.push("unbalanced comment in proof file".into());
    }
    let mut header_lines = 0;
    for (idx, line) in header
        .masked
        .as_deref()
        .unwrap_or(source)
        .split('\n')
        .enumerate()
    {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if !line.chars().all(space) {
            let Some(name) = import_line(line) else {
                break;
            };
            header.imports.push(name.to_owned());
            let listed = is_listed(name, allowed);
            if Some(name) == target || (!base_import(name) && !listed) {
                errors.push(format!("line {}: import {name} is not allowed", idx + 1));
            }
        }
        header_lines += 1;
    }
    let community = header
        .imports
        .iter()
        .filter(|name| name.starts_with("Conjectures."))
        .collect::<BTreeSet<_>>()
        .len();
    if community > MAX_COMMUNITY_IMPORTS {
        errors.push(format!(
            "community imports ({community}) exceed limit of {MAX_COMMUNITY_IMPORTS}"
        ));
    }
    for (idx, line) in header
        .masked
        .as_deref()
        .unwrap_or(source)
        .split('\n')
        .enumerate()
        .skip(header_lines)
    {
        if errors.full() {
            break;
        }
        if contains_import(line) {
            errors.push(format!(
                "line {}: the word \"import\" appears after the import header lines",
                idx + 1
            ));
        }
    }
    header
}
