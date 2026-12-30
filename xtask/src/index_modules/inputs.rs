use super::{is_valid_module_name, read_regular_no_symlink, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::{fs, io};

const MAX_PROFILES_BYTES: u64 = 16 * 1024 * 1024;
const MAX_EDGE_SOURCE_BYTES: usize = 8 * 1024 * 1024;

// ----------------------------------------------------------------- Profiles TSV

/// Parses offline compile profiles TSV (`module\tcompile_ms\tpeak_rss_mb`).
pub fn parse_profiles_tsv(path: &Path) -> Result<BTreeMap<String, (u64, u32)>> {
    let bytes = read_regular_no_symlink(path, MAX_PROFILES_BYTES)?;
    let text =
        String::from_utf8(bytes).map_err(|_| format!("{}: not valid UTF-8", path.display()))?;
    let mut out = BTreeMap::new();
    let mut saw_data_or_header = false;
    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim_end_matches('\r');
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if !saw_data_or_header && line == "module\tcompile_ms\tpeak_rss_mb" {
            saw_data_or_header = true;
            continue;
        }
        saw_data_or_header = true;
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() != 3 {
            return Err(format!(
                "{}:{line_no}: expected 3 tab-separated columns (module, compile_ms, peak_rss_mb)",
                path.display()
            ));
        }
        let module = cols[0];
        if !is_valid_module_name(module) {
            return Err(format!(
                "{}:{line_no}: invalid module name `{module}`",
                path.display()
            ));
        }
        let compile_ms: u64 = cols[1].parse().map_err(|_| {
            format!(
                "{}:{line_no}: invalid compile_ms `{}`",
                path.display(),
                cols[1]
            )
        })?;
        if compile_ms > i64::MAX as u64 {
            return Err(format!(
                "{}:{line_no}: compile_ms `{compile_ms}` exceeds i64::MAX",
                path.display()
            ));
        }
        let peak_rss_mb: u32 = cols[2].parse().map_err(|_| {
            format!(
                "{}:{line_no}: invalid peak_rss_mb `{}`",
                path.display(),
                cols[2]
            )
        })?;
        if out
            .insert(module.to_owned(), (compile_ms, peak_rss_mb))
            .is_some()
        {
            return Err(format!(
                "{}:{line_no}: duplicate profile entry for `{module}`",
                path.display()
            ));
        }
    }
    Ok(out)
}

// ----------------------------------------------------------------- Source reader & Lean import parser

/// Safely locates `<source_dir>/<A>/<B>/<C>.lean` for `module_name = "A.B.C"`,
/// verifying no intermediate component or final file is a symlink.
pub(super) fn read_module_source(source_dir: &Path, module_name: &str) -> Result<Option<String>> {
    if !is_valid_module_name(module_name) {
        return Err(format!("invalid module name `{module_name}`"));
    }
    let parts: Vec<&str> = module_name.split('.').collect();
    let mut cur = source_dir.to_path_buf();
    for dir_part in &parts[..parts.len() - 1] {
        cur.push(dir_part);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(format!(
                        "{}: symlink directory refused inside --source-dir",
                        cur.display()
                    ));
                }
                if !meta.is_dir() {
                    return Err(format!(
                        "{}: expected directory component for module `{module_name}`",
                        cur.display()
                    ));
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(format!("{}: {err}", cur.display())),
        }
    }
    cur.push(format!("{}.lean", parts[parts.len() - 1]));
    match fs::symlink_metadata(&cur) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "{}: symlinked .lean source file refused",
                    cur.display()
                ));
            }
            if !meta.is_file() {
                return Err(format!("{}: not a regular file", cur.display()));
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(format!("{}: {err}", cur.display())),
    }
    let bytes = read_regular_no_symlink(&cur, MAX_EDGE_SOURCE_BYTES as u64)?;
    if bytes.is_empty() || bytes.contains(&0) {
        return Err(format!(
            "{}: .lean source must be non-empty and contain no NUL bytes",
            cur.display()
        ));
    }
    String::from_utf8(bytes)
        .map(Some)
        .map_err(|_| format!("{}: .lean source is not valid UTF-8", cur.display()))
}

/// Extracts imported module names from a Lean 4 / Lean 4.36 file header.
///
/// Supports line comments (`--`), nested block/doc comments (`/- ... -/`),
/// optional `module` and `prelude` header directives, and
/// `[public] [meta] import [all] <ModuleName>` clauses.
pub fn extract_lean_imports(source: &str) -> Result<Vec<String>> {
    let source = source.strip_prefix('\u{FEFF}').unwrap_or(source);
    let mut lexer = HeaderLexer::new(source);
    let mut imports = BTreeSet::new();
    let mut saw_prelude = false;
    let mut saw_import = false;
    let mut saw_module = false;

    while let Some(tok) = lexer.peek_token()? {
        match tok.as_str() {
            "module" if !saw_module && !saw_prelude && !saw_import => {
                lexer.next_token()?;
                saw_module = true;
            }
            "prelude" if !saw_prelude && !saw_import => {
                lexer.next_token()?;
                saw_prelude = true;
            }
            "public" | "meta" | "import" => {
                let mut cur = lexer.next_token()?.unwrap();
                if cur == "public" {
                    let Some(next) = lexer.next_token()? else {
                        break;
                    };
                    cur = next;
                }
                if cur == "meta" {
                    let Some(next) = lexer.next_token()? else {
                        break;
                    };
                    cur = next;
                }
                if cur != "import" {
                    // Start of file body (e.g. `public theorem ...` or `meta def ...`).
                    break;
                }
                saw_import = true;
                let Some(mut target) = lexer.next_token()? else {
                    return Err("expected module name after `import`".into());
                };
                if target == "all" {
                    // Lean 4.36 `import all Foo.Bar`: consume `all` if followed by a module
                    // name on the same line (not another header keyword).
                    if let Some(next) = lexer.peek_same_line_token()? {
                        if !matches!(next.as_str(), "import" | "public" | "meta") {
                            target = lexer.next_token()?.unwrap();
                        }
                    }
                }
                if !is_valid_module_name(&target) {
                    return Err(format!("invalid imported module name `{target}`"));
                }
                imports.insert(target);
            }
            _ => break,
        }
    }

    Ok(imports.into_iter().collect())
}

struct HeaderLexer<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> HeaderLexer<'a> {
    fn new(source: &'a str) -> Self {
        Self {
            bytes: source.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws_and_comments(&mut self, stop_at_newline: bool) -> Result<()> {
        loop {
            while self.pos < self.bytes.len() {
                let b = self.bytes[self.pos];
                if stop_at_newline && (b == b'\n' || b == b'\r') {
                    return Ok(());
                }
                if b.is_ascii_whitespace() {
                    self.pos += 1;
                } else {
                    break;
                }
            }
            if self.pos + 1 < self.bytes.len()
                && self.bytes[self.pos] == b'-'
                && self.bytes[self.pos + 1] == b'-'
            {
                self.pos += 2;
                while self.pos < self.bytes.len() && self.bytes[self.pos] != b'\n' {
                    self.pos += 1;
                }
                if stop_at_newline {
                    return Ok(());
                }
                continue;
            }
            if self.pos + 1 < self.bytes.len()
                && self.bytes[self.pos] == b'/'
                && self.bytes[self.pos + 1] == b'-'
            {
                self.pos += 2;
                let mut depth = 1usize;
                while depth > 0 {
                    if self.pos + 1 >= self.bytes.len() {
                        return Err("unclosed block comment in Lean header".into());
                    }
                    if self.bytes[self.pos] == b'/' && self.bytes[self.pos + 1] == b'-' {
                        depth += 1;
                        self.pos += 2;
                    } else if self.bytes[self.pos] == b'-' && self.bytes[self.pos + 1] == b'/' {
                        depth -= 1;
                        self.pos += 2;
                    } else {
                        self.pos += 1;
                    }
                }
                continue;
            }
            break;
        }
        Ok(())
    }

    fn read_word(&mut self) -> Option<String> {
        let start = self.pos;
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b.is_ascii_whitespace() {
                break;
            }
            if self.pos + 1 < self.bytes.len()
                && ((b == b'-' && self.bytes[self.pos + 1] == b'-')
                    || (b == b'/' && self.bytes[self.pos + 1] == b'-'))
            {
                break;
            }
            self.pos += 1;
        }
        if self.pos == start {
            None
        } else {
            std::str::from_utf8(&self.bytes[start..self.pos])
                .ok()
                .map(str::to_owned)
        }
    }

    fn next_token(&mut self) -> Result<Option<String>> {
        self.skip_ws_and_comments(false)?;
        Ok(self.read_word())
    }

    fn peek_token(&mut self) -> Result<Option<String>> {
        let saved = self.pos;
        let tok = self.next_token()?;
        self.pos = saved;
        Ok(tok)
    }

    fn peek_same_line_token(&mut self) -> Result<Option<String>> {
        let saved = self.pos;
        self.skip_ws_and_comments(true)?;
        let tok = if self.pos < self.bytes.len()
            && self.bytes[self.pos] != b'\n'
            && self.bytes[self.pos] != b'\r'
        {
            self.read_word()
        } else {
            None
        };
        self.pos = saved;
        Ok(tok)
    }
}
