use super::{ascii_word, header::opens_shared_block, GuardRejection};
use std::collections::{BTreeSet, HashMap};

fn valid_declaration(name: &str) -> bool {
    name.split('.').all(|part| {
        let mut chars = part.chars();
        chars.next().is_some_and(|c| c.is_ascii_alphabetic())
            && chars.all(|c| c.is_alphanumeric() || c == '_')
    })
}

// --- Frozen signatures ------------------------------------------------------

fn signature_name(signature: &str) -> Option<&str> {
    signature
        .strip_prefix("theorem ")?
        .split_whitespace()
        .next()
        .filter(|name| valid_declaration(name) && signature.contains(':'))
}

/// `theorem name binders : type` as the closed term `(∀ binders, (type))`.
pub(super) fn frozen_type_expr(signature: &str) -> Option<String> {
    let rest = signature.strip_prefix("theorem ")?;
    let name = rest.split_whitespace().next()?;
    let after_name = rest.strip_prefix(name)?.trim_start();
    let mut depth = 0usize;
    let colon = after_name.char_indices().find_map(|(idx, ch)| {
        match ch {
            '(' | '[' | '{' | '⦃' => depth += 1,
            ')' | ']' | '}' | '⦄' => depth = depth.saturating_sub(1),
            ':' if depth == 0 && !after_name[idx..].starts_with(":=") => return Some(idx),
            _ => {}
        }
        None
    })?;
    let binders = after_name[..colon].trim();
    let ty = after_name[colon + 1..].trim();
    if ty.is_empty() {
        None
    } else if binders.is_empty() {
        Some(format!("({ty})"))
    } else {
        Some(format!("(∀ {binders}, ({ty}))"))
    }
}

/// Every signature must open exactly one declaration, verbatim, at the start of a
/// line and followed by `:=`. Returns the declared names and the frozen types.
pub(super) fn match_frozen_signatures<'a>(
    visible: &str,
    signatures: &'a [String],
) -> Result<(Vec<&'a str>, Vec<String>), GuardRejection> {
    let mut declared: HashMap<&str, usize> = signatures
        .iter()
        .filter_map(|s| Some((signature_name(s)?, 0)))
        .collect();
    let mut after_keyword = false;
    for word in visible
        .split(|c: char| !c.is_alphanumeric() && !matches!(c, '_' | '.' | '\''))
        .filter(|w| !w.is_empty())
    {
        if after_keyword {
            if let Some(count) = declared.get_mut(word) {
                *count += 1;
            }
        }
        after_keyword = matches!(word, "theorem" | "lemma" | "def" | "abbrev");
    }
    let mut names = Vec::with_capacity(signatures.len());
    let mut types = Vec::with_capacity(signatures.len());
    let mut seen = BTreeSet::new();
    for signature in signatures {
        let normalized = signature.replace("\r\n", "\n");
        let (Some(name), Some(ty)) = (signature_name(signature), frozen_type_expr(&normalized))
        else {
            return Err(GuardRejection::environment("invalid frozen signature"));
        };
        let openings = visible
            .match_indices(&normalized)
            .filter(|(at, _)| {
                let before = visible[..*at].trim_end_matches([' ', '\t']);
                let tail = &visible[*at + normalized.len()..];
                (before.is_empty() || before.ends_with('\n'))
                    && tail.starts_with(char::is_whitespace)
                    && tail
                        .trim_start()
                        .strip_prefix(":=")
                        .is_some_and(|s| s.is_empty() || s.starts_with(char::is_whitespace))
            })
            .take(2)
            .count();
        if declared.get(name) != Some(&1) || openings != 1 {
            return Err(GuardRejection::proof(
                "expected exactly one frozen theorem signature",
            ));
        }
        if !seen.insert(name) {
            return Err(GuardRejection::environment("duplicate audit target"));
        }
        names.push(name);
        types.push(ty);
    }
    Ok((names, types))
}

// --- Declaration scope ------------------------------------------------------

#[derive(Clone, Copy)]
struct Frame<'a> {
    name: &'a str,
    namespace: bool,
}

fn is_node_namespace(name: &str) -> bool {
    name.strip_prefix("ProofMesh.Node_")
        .is_some_and(|s| !s.is_empty() && s.chars().all(ascii_word))
}

/// Follow the line-oriented layout the Host assembles and qualify every target.
/// Unknown forms give `None` instead of a guessed constant.
pub(super) fn resolve_scope(visible: &str, targets: &[&str]) -> Option<Vec<String>> {
    #[rustfmt::skip]
    const DECL_KEYWORDS: &[&str] = &[
        "def", "abbrev", "theorem", "lemma", "instance", "structure", "inductive", "class",
        "open", "export", "protected", "mutual", "private", "scoped", "local", "noncomputable",
        "namespace", "section", "end", "example", "deriving", "universe",
    ];
    let mut stack: Vec<Frame<'_>> = Vec::new();
    let mut resolved = vec![None; targets.len()];
    for line in visible.lines() {
        let line = line.trim();
        let mut fields = line.split_whitespace();
        let Some(first) = fields.next() else {
            continue;
        };
        let tokens: Vec<&str> = line
            .split(|c: char| !c.is_alphanumeric() && !matches!(c, '_' | '\'' | '.'))
            .filter(|s| !s.is_empty())
            .collect();
        let mut namespaces = stack.iter().filter(|f| f.namespace);
        let namespace = namespaces.next().map(|f| f.name);
        let nested = namespaces.next().is_some();
        let in_node = !nested && namespace.is_some_and(is_node_namespace);
        let in_section = stack.iter().any(|f| !f.namespace);

        // Position of the one `instance` keyword that a line may hold.
        let instance_head = match tokens.as_slice() {
            _ if !in_section => None,
            ["local", "instance", ..] => Some(1),
            ["local", "noncomputable", "instance", ..]
            | ["noncomputable", "local", "instance", ..] => Some(2),
            _ => None,
        };
        // The contracts the Host writes ahead of helpers.
        let contract = match tokens.as_slice() {
            ["private", "abbrev", "proofMeshRootFrozenContract", ..] => true,
            ["private", "abbrev", "proofMeshFrozenType", ..] => in_node,
            _ => false,
        };
        let one_declaration = |from: usize| {
            !tokens[from..]
                .iter()
                .any(|word| DECL_KEYWORDS.contains(word))
        };
        if (contract && !one_declaration(3))
            || instance_head.is_some_and(|head| !one_declaration(head + 1))
        {
            return None;
        }
        for (idx, &word) in tokens.iter().enumerate() {
            let allowed = match word {
                "namespace" | "section" | "end" => idx == 0,
                "open" => !stack.is_empty(),
                "mutual" | "export" | "protected" => false,
                "scoped" => idx > 0 && tokens[idx - 1] == "open" && !stack.is_empty(),
                "private" => idx == 0 && contract,
                "instance" => instance_head == Some(idx),
                _ => true,
            };
            if !allowed {
                return None;
            }
        }
        match first {
            "namespace" | "section" => {
                let name = fields.next().unwrap_or("");
                let namespace = first == "namespace";
                if stack.len() >= 128
                    || fields.next().is_some()
                    || (name.is_empty() && namespace)
                    || (!name.is_empty() && !valid_declaration(name))
                {
                    return None;
                }
                stack.push(Frame { name, namespace });
            }
            "end" => {
                let frame = stack.pop()?;
                if fields.next().is_some_and(|name| name != frame.name) || fields.next().is_some() {
                    return None;
                }
            }
            "theorem" => {
                let name = fields.next()?;
                if let Some(idx) = targets.iter().position(|t| *t == name) {
                    let qualified = match namespace {
                        None => name.to_owned(),
                        Some(outer) if in_node && name == "goal" => format!("{outer}.{name}"),
                        Some(_) => return None,
                    };
                    if resolved[idx].replace(qualified).is_some() {
                        return None;
                    }
                }
            }
            _ => {}
        }
    }
    if !stack.is_empty() {
        return None;
    }
    resolved.into_iter().collect()
}

// --- Expected-type injection ------------------------------------------------

/// Block comment depth at the end of a line that started at `depth`.
fn comment_depth_after(line: &str, mut depth: usize) -> usize {
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        if depth == 0 && c == '-' && chars.peek() == Some(&'-') {
            break;
        } else if c == '/' && chars.peek() == Some(&'-') {
            chars.next();
            depth += 1;
        } else if c == '-' && chars.peek() == Some(&'/') && depth > 0 {
            chars.next();
            depth -= 1;
        }
    }
    depth
}

struct Line<'a> {
    /// Byte offset just past the line, including its line break.
    end: usize,
    /// Masked and trimmed text.
    text: &'a str,
    /// No block comment is open at the end of the line.
    closed: bool,
}

/// Where the expected types go, as a byte offset and a line count: after the imports
/// and after a leading `ProofMesh.Shared` block, which frozen statements may refer
/// to. Everything a submitter writes comes later, so local notation, instances and
/// shadowing names cannot change what the frozen statement means.
pub(super) fn binding_position(source: &str, masked: &str) -> (usize, usize) {
    let mut end = 0;
    let mut depth = 0;
    let lines: Vec<Line<'_>> = source
        .split_inclusive('\n')
        .zip(masked.split('\n'))
        .map(|(raw, text)| {
            end += raw.len();
            depth = comment_depth_after(raw, depth);
            Line {
                end,
                text: text.trim_matches(|c| matches!(c, ' ' | '\t' | '\r' | '\x1c'..='\x1f')),
                closed: depth == 0,
            }
        })
        .collect();
    let position = |idx: usize| (lines[idx].end, idx + 1);
    // A line can end inside a comment; the block then ends where that comment does.
    let close_from = |idx: usize| (idx..lines.len()).find(|&i| lines[i].closed);

    let mut after_imports = (0, 0);
    let mut pending = false;
    for (idx, line) in lines.iter().enumerate() {
        if line.text.is_empty() {
            if pending && line.closed {
                after_imports = position(idx);
                pending = false;
            }
        } else if line
            .text
            .strip_prefix("import")
            .is_some_and(|rest| rest.starts_with([' ', '\t']))
        {
            pending = !line.closed;
            if line.closed {
                after_imports = position(idx);
            }
        } else {
            break;
        }
    }

    let mut body = lines[after_imports.1..]
        .iter()
        .map(|line| line.text)
        .filter(|text| !text.is_empty());
    let wrapped = match (body.next(), body.next()) {
        (Some("section"), Some(second)) if opens_shared_block(second) => true,
        (Some(first), _) if opens_shared_block(first) => false,
        _ => return after_imports,
    };
    let mut depth = 0usize;
    let mut shared_closed = false;
    for (idx, line) in lines.iter().enumerate().skip(after_imports.1) {
        let mut words = line.text.split_whitespace();
        let first = words.next();
        if shared_closed {
            // Anything between the two `end` lines would run in root scope.
            match (first, words.next()) {
                _ if line.text.is_empty() => continue,
                (Some("end"), None) => return close_from(idx).map_or(after_imports, position),
                _ => return after_imports,
            }
        }
        match first {
            Some("section" | "namespace") => depth += 1,
            Some("end") => {
                depth = depth.saturating_sub(1);
                if depth == usize::from(wrapped) {
                    if !matches!(words.next(), None | Some("ProofMesh.Shared"))
                        || words.next().is_some()
                    {
                        return after_imports;
                    }
                    if !wrapped {
                        return close_from(idx).map_or(after_imports, position);
                    }
                    shared_closed = true;
                }
            }
            _ => {}
        }
    }
    after_imports
}
