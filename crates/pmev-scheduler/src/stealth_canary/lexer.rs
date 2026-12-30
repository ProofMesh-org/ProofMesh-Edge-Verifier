use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LexError {
    UnclosedComment,
    UnclosedString,
    UnclosedIdentifier,
}

impl fmt::Display for LexError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::UnclosedComment => "unclosed block comment",
            Self::UnclosedString => "unclosed string literal",
            Self::UnclosedIdentifier => "unclosed quoted identifier",
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Tok {
    Ident,
    /// 纯十进制自然数。
    Nat,
    /// 小数、科学计数、十六进制等，不改。
    OtherNumber,
    /// `h.1` 里的 `.1`。
    Projection,
    /// 字符串或字符字面量，不改。
    Literal,
    Symbol,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct Token {
    pub(super) kind: Tok,
    pub(super) start: usize,
    pub(super) end: usize,
}

const SYMBOLS: [&str; 41] = [
    "<;>", "<|>", "|>.", "<$>", "<*>", "<&>", ">>=", "=<<", "<->", "&&&", "|||", "^^^", "<<<",
    ">>>", "...", "<|", "|>", "$>", "<*", "*>", "<-", "->", "=>", ":=", "<=", ">=", "!=", "==",
    "&&", "||", "++", "::", "..", ">>", "<<", "%[", "#[", "@[", "∘ₗ", "≃ₗ", "→ₗ",
];

fn ident_start(c: char) -> bool {
    c == '_' || (c.is_alphabetic() && !matches!(c, 'λ' | 'Π' | 'Σ'))
}

fn ident_rest(c: char) -> bool {
    ident_start(c)
        || c.is_ascii_digit()
        || matches!(c, '\'' | '!' | '?' | '\u{2080}'..='\u{209c}' | '\u{1d62}'..='\u{1d6a}')
}

/// 词法单元，跳过空白和注释（含嵌套块注释）。
pub(super) fn lex(src: &str) -> Result<Vec<Token>, LexError> {
    let mut out: Vec<Token> = Vec::new();
    let mut i = 0;
    while let Some(c) = src[i..].chars().next() {
        let rest = &src[i..];
        let start = i;
        if c.is_whitespace() {
            i += c.len_utf8();
            continue;
        }
        if rest.starts_with("--") {
            i += rest.find('\n').unwrap_or(rest.len());
            continue;
        }
        if rest.starts_with("/-") {
            i = block_comment_end(src, i)?;
            continue;
        }
        let kind = if c == '"' {
            i = string_end(src, i + 1)?;
            Tok::Literal
        } else if let Some(end) = raw_string_end(src, i)? {
            i = end;
            Tok::Literal
        } else if let Some(end) = char_literal_end(src, i) {
            i = end;
            Tok::Literal
        } else if ident_start(c) || c == '«' {
            i = ident_end(src, i)?;
            Tok::Ident
        } else if c.is_ascii_digit() {
            let (end, plain) = number_end(src, i);
            i = end;
            if plain {
                Tok::Nat
            } else {
                Tok::OtherNumber
            }
        } else if c == '.'
            && rest[1..].starts_with(|c: char| c.is_ascii_digit())
            && out.last().is_some_and(|t| {
                t.end == i
                    && (matches!(t.kind, Tok::Ident | Tok::Projection)
                        || matches!(&src[t.start..t.end], ")" | "]" | "⟩"))
            })
        {
            i += 1 + rest[1..].bytes().take_while(u8::is_ascii_digit).count();
            Tok::Projection
        } else {
            i += SYMBOLS
                .iter()
                .find(|s| rest.starts_with(**s))
                .map_or(c.len_utf8(), |s| s.len());
            Tok::Symbol
        };
        out.push(Token {
            kind,
            start,
            end: i,
        });
    }
    Ok(out)
}

fn block_comment_end(src: &str, start: usize) -> Result<usize, LexError> {
    let bytes = src.as_bytes();
    let (mut i, mut depth) = (start, 0usize);
    while i + 1 < bytes.len() {
        match &bytes[i..i + 2] {
            b"/-" => {
                depth += 1;
                i += 2;
            }
            b"-/" => {
                depth -= 1;
                i += 2;
                if depth == 0 {
                    return Ok(i);
                }
            }
            _ => i += 1,
        }
    }
    Err(LexError::UnclosedComment)
}

/// `start` 指向开引号之后。
fn string_end(src: &str, start: usize) -> Result<usize, LexError> {
    let bytes = src.as_bytes();
    let mut i = start;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i += 2,
            b'"' => return Ok(i + 1),
            _ => i += 1,
        }
    }
    Err(LexError::UnclosedString)
}

/// `r"…"` 与 `r#"…"#`。
fn raw_string_end(src: &str, start: usize) -> Result<Option<usize>, LexError> {
    let Some(rest) = src[start..].strip_prefix('r') else {
        return Ok(None);
    };
    let hashes = rest.bytes().take_while(|b| *b == b'#').count();
    if !rest[hashes..].starts_with('"') {
        return Ok(None);
    }
    let body = start + 1 + hashes + 1;
    let close = format!("\"{}", "#".repeat(hashes));
    src[body..]
        .find(&close)
        .map(|off| Some(body + off + close.len()))
        .ok_or(LexError::UnclosedString)
}

fn char_literal_end(src: &str, start: usize) -> Option<usize> {
    let rest = src[start..].strip_prefix('\'')?;
    let mut chars = rest.char_indices();
    let (_, first) = chars.next()?;
    if first == '\\' {
        // 转义形式最长为 \uXXXX。
        let (_, escaped) = chars.next()?;
        let close = 1 + escaped.len_utf8() + rest[1 + escaped.len_utf8()..].find('\'')?;
        return (close <= 6).then_some(start + 1 + close + 1);
    }
    let (at, close) = chars.next()?;
    (first != '\'' && close == '\'').then_some(start + 1 + at + 1)
}

fn ident_end(src: &str, start: usize) -> Result<usize, LexError> {
    let mut i = start;
    loop {
        if src[i..].starts_with('«') {
            i += src[i..].find('»').ok_or(LexError::UnclosedIdentifier)? + '»'.len_utf8();
        } else {
            i += src[i..]
                .find(|c: char| !ident_rest(c))
                .unwrap_or(src.len() - i);
        }
        match src[i..].strip_prefix('.').and_then(|r| r.chars().next()) {
            Some(c) if ident_start(c) || c == '«' => i += 1,
            _ => return Ok(i),
        }
    }
}

fn number_end(src: &str, start: usize) -> (usize, bool) {
    let bytes = src.as_bytes();
    let run = |mut i: usize| {
        while bytes
            .get(i)
            .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
        {
            i += 1;
        }
        i
    };
    let mut end = run(start);
    if bytes.get(end) == Some(&b'.') && bytes.get(end + 1).is_some_and(u8::is_ascii_digit) {
        end = run(end + 1);
    }
    let plain = src[start..end].bytes().all(|b| b.is_ascii_digit());
    (end, plain)
}
