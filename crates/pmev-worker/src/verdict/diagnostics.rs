use super::{Message, Redactor, VERSION_MARKER};
use pmev_contract::pm_v1::{sanitize_detail, truncate_detail, MAX_DETAIL_LEN};

impl Redactor {
    /// 先列出的规则先生效，所以具体目录要排在它的上级目录之前。
    pub fn add(&mut self, path: &std::path::Path, label: &'static str) {
        let text = path.to_string_lossy();
        let text = text.strip_prefix(r"\\?\").unwrap_or(&text).to_owned();
        // 太短的路径（如 `/`）会把无关内容也替换掉。
        if text.len() < 4 {
            return;
        }
        let slashed = text.replace('\\', "/");
        if slashed != text {
            self.rules.push((slashed, label));
        }
        self.rules.push((text, label));
    }

    pub fn clean(&self, text: &str) -> String {
        let mut out = text.to_owned();
        for (path, label) in &self.rules {
            out = replace_path(&out, path, label);
        }
        out
    }
}

/// Windows 路径不分大小写，而且 Lean 会改变盘符的大小写。
fn replace_path(text: &str, path: &str, label: &str) -> String {
    let (haystack, needle) = if cfg!(windows) {
        (text.to_ascii_lowercase(), path.to_ascii_lowercase())
    } else {
        (text.to_owned(), path.to_owned())
    };
    let mut out = String::with_capacity(text.len());
    let mut from = 0;
    // ASCII 小写化不改变字节长度，两边的下标可以通用。
    while let Some(at) = haystack[from..].find(&needle) {
        out.push_str(&text[from..from + at]);
        out.push_str(label);
        from += at + needle.len();
    }
    out.push_str(&text[from..]);
    out
}

pub(super) fn render(messages: &[Message]) -> String {
    let lines: Vec<String> = messages.iter().map(Message::render).collect();
    lines.join("\n")
}

/// 失败时错误排在最前，截断后仍能看到原因。
pub(super) fn diagnostics(messages: &[Message], redact: &Redactor) -> String {
    // Keep axiom evidence where no error is present. Otherwise unlabelled
    // information such as #check output can appear to continue an error.
    let has_error = messages.iter().any(Message::is_error);
    let (errors, others): (Vec<_>, Vec<_>) = messages
        .iter()
        .filter(|message| {
            (!has_error || message.severity != "information")
                && !message.data.starts_with(VERSION_MARKER)
        })
        .cloned()
        .partition(Message::is_error);
    let text = render(&[errors, others].concat());
    sanitize_detail(&redact.clean(&text)).unwrap_or_default()
}

/// 通过时证据在末尾，过长就从中间省略。先脱敏再截断。
pub(super) fn passed_text(messages: &[Message], redact: &Redactor) -> Option<String> {
    const GAP: &str = "\n[...]\n";
    let text = redact.clean(&render(messages));
    if text.len() <= MAX_DETAIL_LEN {
        return sanitize_detail(&text);
    }
    // 各取一半。切口可能落在令牌中间，所以两半都从完整脱敏后的文本里取。
    let masked = mask_tokens(&text);
    let half = (MAX_DETAIL_LEN - GAP.len()) / 2;
    let mut head = half.min(masked.len());
    while !masked.is_char_boundary(head) {
        head -= 1;
    }
    let mut tail = masked.len().saturating_sub(half);
    while !masked.is_char_boundary(tail) {
        tail += 1;
    }
    let joined = if head >= tail {
        masked
    } else {
        format!("{}{GAP}{}", &masked[..head], &masked[tail..])
    };
    Some(truncate_detail(&joined).to_owned())
}

/// 与 `sanitize_detail` 相同的令牌规则，但不截断。
fn mask_tokens(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find("pmt_") {
        out.push_str(&rest[..at]);
        out.push_str("pmt_[REDACTED]");
        rest = rest[at + 4..]
            .trim_start_matches(|c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'));
    }
    out.push_str(rest);
    out
}
