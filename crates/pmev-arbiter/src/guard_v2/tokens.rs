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
        if !rest.starts_with(space) {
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

/// Forbidden words, applied to code and comments alike.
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
            "line {}: \"{token}\" is not allowed in a proof file (code or comment){hint}",
            idx + 1
        ));
    }
    errors.0
}

fn take_prefix(text: &str, matches: fn(char) -> bool) -> &str {
    &text[..text.find(|c| !matches(c)).unwrap_or(text.len())]
}

/// First forbidden token of a line. The rules mix substrings, prefixes and whole
/// words, with ASCII word boundaries even in Unicode source.
fn forbidden_token(line: &str) -> Option<&str> {
    #[rustfmt::skip]
    const SUBSTRINGS: &[&str] = &[
        "\"", "«", "»", "simproc", "builtin_", "native", "bv_decide", "ofReduce", "reduceNat",
        "reduceBool", "RealWorld", "BaseIO", "include_str", "notation", "polyrith", "initialize",
        "run_cmd", "run_tac", "run_elab", "run_meta", "by_elab", "unsafe", "sorry", "$(", "%[",
        "@[", "register_", "declare_", "lcProof", "lcUnreachable", "set_option",
        "binder_predicate", "unif_hint", "unseal", "compile_inductive", "irreducible_def",
    ];
    #[rustfmt::skip]
    const WORDS: &[&str] = &[
        "Lean", "System", "IO", "Elab", "Meta", "Lake", "FS", "Process", "EIO", "syntax",
        "attribute", "axiom", "opaque", "partial", "admit", "implemented_by", "extern", "prefix",
        "postfix", "variable",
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
    for (i, c) in line.char_indices() {
        let rest = &line[i..];
        if let Some(token) = SUBSTRINGS.iter().find(|s| rest.starts_with(**s)) {
            return Some(token);
        }
        if rest
            .strip_prefix("_root_")
            .is_some_and(|tail| !tail.starts_with(ascii_word))
        {
            return Some("_root_");
        }
        if ascii_word(c) && !line[..i].ends_with(ascii_word) {
            let name = take_prefix(rest, ascii_word);
            if WORDS.contains(&name) {
                return Some(name);
            }
            if let Some(prefix) = ["elab", "macro", "infix"]
                .into_iter()
                .find(|p| name.starts_with(p))
            {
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
