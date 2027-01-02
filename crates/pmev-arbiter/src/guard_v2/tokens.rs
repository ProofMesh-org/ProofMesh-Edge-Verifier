use super::{ascii_word, space, Issues};

/// Drop whole-word `sorry` for draft jobs; `sorryAx` stays visible to the rules.
pub(super) fn mask_placeholders(source: &str) -> String {
    let mut out = String::with_capacity(source.len());
    let mut copied = 0;
    for (pos, word) in source.match_indices("sorry") {
        let end = pos + word.len();
        if !source[..pos].ends_with(ascii_word) && !source[end..].starts_with(ascii_word) {
            out.push_str(&source[copied..pos]);
            out.push_str("     ");
            copied = end;
        }
    }
    out.push_str(&source[copied..]);
    out
}

/// Remove the resource options that are allowed within bounds. Their line breaks
/// stay so later diagnostics keep their line numbers.
fn mask_options(value: &str, errors: &mut Issues) -> String {
    let mut masked = String::with_capacity(value.len());
    let mut cursor = 0;
    let mut counted = 0;
    let mut line = 1;
    for (start, keyword) in value.match_indices("set_option") {
        let rest = &value[start + keyword.len()..];
        if value[..start].ends_with(ascii_word) || !rest.starts_with(space) {
            continue;
        }
        let Some((name, rest)) = rest.trim_start_matches(space).split_once(space) else {
            continue;
        };
        let max = match name {
            "maxHeartbeats" => 400_000,
            "maxRecDepth" => 4_096,
            "synthInstance.maxSize" => 256,
            "synthInstance.maxHeartbeats" => 80_000,
            _ => continue,
        };
        let Some((digits, rest)) = rest.trim_start_matches(space).split_once(space) else {
            continue;
        };
        let Some(after) = rest.trim_start_matches(space).strip_prefix("in") else {
            continue;
        };
        if after.starts_with(ascii_word) || !digits.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        if !digits.parse::<u32>().is_ok_and(|n| (1..=max).contains(&n)) {
            line += value[counted..start].matches('\n').count();
            counted = start;
            errors.push(format!(
                "line {line}: set_option {name} {digits} out of allowed range [1, {max}]"
            ));
            continue;
        }
        masked.push_str(&value[cursor..start]);
        cursor = value.len() - after.len();
        masked.extend(value[start..cursor].matches('\n'));
    }
    masked.push_str(&value[cursor..]);
    masked
}

/// Check code after both comment masks agreed, preserving source line numbers.
pub(super) fn strict_lean_tokens(source: &str) -> Vec<String> {
    let mut errors = Issues::default();
    let masked = mask_options(source, &mut errors).replace("@[local simp]", " ");
    for (idx, line) in masked.lines().enumerate() {
        if errors.full() {
            break;
        }
        let compact = line
            .as_bytes()
            .windows(2)
            .position(|w| ascii_word(char::from(w[0])) && w[1] == b'%');
        let token = match (compact, forbidden_token(line)) {
            (Some(i), Some(t)) if line.find(t).is_some_and(|pos| pos <= i) => t,
            (Some(i), _) => &line[i..i + 2],
            (_, Some(t)) => t,
            _ => continue,
        };
        let hint = if token.ends_with('%') {
            " (use Nat.mod a b instead of a%b)"
        } else {
            ""
        };
        errors.push(format!(
            "line {}: \"{token}\" is not allowed in proof code{hint}",
            idx + 1
        ));
    }
    errors.0
}

fn take_prefix(text: &str, matches: fn(char) -> bool) -> &str {
    &text[..text.find(|c| !matches(c)).unwrap_or(text.len())]
}

// Match Lean 4.36 Parser.Basic.numberFnAux on the masked code. The first
// non-digit after a numeral can start a new name even without whitespace.
fn numeral_len(text: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    let digits = |start: usize, radix| {
        let mut end = start;
        while let Some(&b) = bytes.get(end) {
            if b != b'_' && !char::from(b).is_digit(radix) {
                break;
            }
            end += 1;
        }
        // Lean permits multiple separators, but a digit must follow them.
        (end > start && bytes[end - 1] != b'_').then_some(end)
    };
    match bytes {
        [b'0', b'b' | b'B', ..] => return digits(2, 2),
        [b'0', b'o' | b'O', ..] => return digits(2, 8),
        [b'0', b'x' | b'X', ..] => return digits(2, 16),
        _ => {}
    }
    let mut end = digits(0, 10)?;
    if bytes.get(end) == Some(&b'.') && bytes.get(end + 1) != Some(&b'.') {
        end += 1;
        if bytes.get(end).is_some_and(u8::is_ascii_digit) {
            end = digits(end, 10)?;
        }
    }
    if matches!(bytes.get(end), Some(b'e' | b'E')) {
        let mut exp = end + 1;
        if matches!(bytes.get(exp), Some(b'+' | b'-')) {
            exp += 1;
        }
        // An exponent must start with a decimal digit, not a separator.
        if !bytes.get(exp).is_some_and(u8::is_ascii_digit) {
            return None;
        }
        end = digits(exp, 10)?;
    }
    Some(end)
}

/// Match identifier components separately on each side of a dot. Keep ASCII
/// boundaries conservative around Unicode notation. A leading numeral does
/// not start an identifier.
fn forbidden_token(line: &str) -> Option<&str> {
    const SYMBOLS: &[&str] = &["\"", "«", "»", "$(", "%[", "@["];
    #[rustfmt::skip]
    const PREFIXES: &[&str] = &[
        "elab", "macro", "infix", "simproc", "dsimproc", "builtin_", "bv_decide", "ofReduce",
        "reduceNat", "reduceBool", "unsafe", "sorry", "register_", "declare_", "lcProof",
        "lcUnreachable",
    ];
    #[rustfmt::skip]
    const WORDS: &[&str] = &[
        "Lean", "System", "IO", "Elab", "Meta", "Lake", "FS", "Process", "EIO", "syntax",
        "attribute", "axiom", "opaque", "partial", "admit", "implemented_by", "extern", "prefix",
        "postfix", "variable", "_root_", "native", "RealWorld", "BaseIO", "include_str",
        "notation", "polyrith", "initialize", "run_cmd", "run_tac", "run_elab", "run_meta",
        "by_elab", "set_option", "binder_predicate", "unif_hint", "unseal", "compile_inductive",
        "irreducible_def",
    ];

    let trimmed = line.trim_start_matches(space);
    for command in ["add_aesop_rules", "add_decl_doc"] {
        if trimmed
            .strip_prefix(command)
            .is_some_and(|rest| !rest.starts_with(ascii_word))
        {
            return Some(command);
        }
    }
    let mut word_end = 0;
    for (i, c) in line.char_indices() {
        if i < word_end {
            continue;
        }
        let rest = &line[i..];
        if c.is_ascii_digit() {
            let left = &line[..i];
            // fieldIdxFn consumes only decimal digits: in p.1.e2foo the
            // second dot starts another field, not a decimal exponent.
            let field = c != '0' && left.ends_with('.') && !left.ends_with("..");
            let digits = || take_prefix(rest, |c| c.is_ascii_digit()).len();
            let len = if field {
                digits()
            } else if let Some(len) = numeral_len(rest) {
                len
            } else if left.ends_with(|c: char| {
                matches!(c, '\'' | '!' | '?') || (!c.is_ascii() && c.is_alphanumeric())
            }) {
                // A digit in e.g. α1_name may be part of a Lean identifier.
                // Keep scanning the next ASCII component conservatively.
                digits()
            } else {
                return Some("incomplete numeral");
            };
            word_end = i + len;
            continue;
        }
        if let Some(token) = SYMBOLS.iter().find(|s| rest.starts_with(**s)) {
            return Some(token);
        }
        if c.is_ascii_alphabetic() || c == '_' {
            let name = take_prefix(rest, ascii_word);
            word_end = i + name.len();
            if WORDS.contains(&name) {
                return Some(name);
            }
            if name.starts_with("native_decide") {
                return Some("native");
            }
            if let Some(prefix) = PREFIXES.iter().find(|p| name.starts_with(**p)) {
                return Some(prefix);
            }
        }
        if let Some(command) = rest.strip_prefix('#') {
            let name = take_prefix(command, |c| c.is_ascii_lowercase() || c == '_');
            if name.len() >= 3 {
                return Some(&rest[..1 + name.len()]);
            }
        }
        if let Some(quote) = rest.strip_prefix("`(") {
            let name = take_prefix(quote, |c| c.is_ascii_lowercase());
            if !name.is_empty() && quote[name.len()..].starts_with('|') {
                return Some(&rest[..3 + name.len()]);
            }
        }
    }
    None
}
