//! 把一次沙箱内的 Lean 运行如实归类。
//!
//! 用 `--json` 让 Lean 每条消息单独成行，这样提交者打印的多行文本不能伪装成别的消息。
//! 上报时再还原成 `<stdin>:行:列: error: ...` 的纯文本，行号不做换算，由中心还原。
//!
//! 标记和报告的格式来自中心的装配器（`pmev-arbiter` 的 `guard_v2`）：
//! 末尾依次是公理报告（草稿允许 `sorry` 时改为模板标记）和版本标记。

mod diagnostics;
mod limits;

#[cfg(test)]
mod tests;

use diagnostics::{diagnostics, passed_text, render};
use limits::lean_limit;
pub use limits::stopped_by_limits;
use pmev_contract::edge_v2::{EdgeResult, FailedReport};
use pmev_contract::pm_v1::FailureClass;
use pmev_sandbox::outcome::{ExecReport, Termination};
use serde::Deserialize;

use crate::loop_runner::{infra_fault, Submission};

const VERSION_MARKER: &str = "ProofMeshSelfcheckLean:";
const TEMPLATE_EVIDENCE: &str = "\"ProofMeshBenchmarkLeanStarted\" : String";
const ALLOWED_AXIOMS: [&str; 3] = ["propext", "Classical.choice", "Quot.sound"];

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Message {
    pub severity: String,
    pub data: String,
    #[serde(default)]
    pub kind: String,
    pub pos: Position,
    #[serde(default, rename = "endPos")]
    pub end_pos: Option<Position>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub struct Position {
    pub line: u64,
    pub column: u64,
}

impl Message {
    fn is_error(&self) -> bool {
        self.severity == "error"
    }

    fn render(&self) -> String {
        let data = self.data.trim_end();
        if self.severity == "information" {
            return data.to_owned();
        }
        format!(
            "<stdin>:{}:{}: {}: {data}",
            self.pos.line, self.pos.column, self.severity
        )
    }

    /// 依赖在运行前已核对齐全，此时仍导入失败说明环境或清单有问题，不是证明有错。
    fn is_import_failure(&self) -> bool {
        self.is_error()
            && self.end_pos.is_none()
            && self.pos.line == 1
            && self.pos.column == 0
            && [
                "unknown module prefix ",
                "object file ",
                "failed to ",
                "import ",
            ]
            .iter()
            .any(|prefix| self.data.starts_with(prefix))
    }
}

pub fn parse_messages(stdout: &[u8]) -> Vec<Message> {
    String::from_utf8_lossy(stdout)
        .lines()
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect()
}

/// 从文本中去掉会暴露主人用户名和目录结构的路径。
#[derive(Debug, Clone, Default)]
pub struct Redactor {
    rules: Vec<(String, &'static str)>,
}

/// 判断一次运行所需的任务参数。
#[derive(Debug, Clone, Copy)]
pub struct Expectation<'a> {
    /// 向沙箱请求的内存上限。
    pub memory_bytes: u64,
    pub lean_version: &'a str,
    pub allow_sorry: bool,
    pub targets: &'a [String],
    /// Only DAG elaboration can use the center's checked upstream theorem seals.
    /// The center substitutes proofs and independently checks the full closure.
    pub seals: Option<&'a std::collections::BTreeSet<String>>,
}

#[derive(Debug)]
pub enum Verdict {
    /// 编译通过且证据齐全。文本是可上报的诊断。
    Passed(Option<String>),
    /// 源码有错，或公理越界。
    Rejected(String),
    /// 资源、超时或环境问题，不说明证明对错。
    Fault(Submission),
}

impl Verdict {
    fn environment(detail: &str) -> Self {
        Self::Fault(infra_fault(FailureClass::Environment, detail))
    }

    fn resource(detail: &str) -> Self {
        Self::Fault(infra_fault(FailureClass::ResourceLimit, detail))
    }
}

pub fn rejected(diagnostics: String) -> Submission {
    EdgeResult::Failed(FailedReport { diagnostics }).into()
}

pub fn classify(report: &ExecReport, want: &Expectation<'_>, redact: &Redactor) -> Verdict {
    if let Some(verdict) = stopped_by_limits(report, want.memory_bytes) {
        return verdict;
    }
    let messages = parse_messages(&report.stdout.bytes);
    if let Some(detail) = messages
        .iter()
        .filter(|message| message.is_error())
        .find_map(|message| lean_limit(&message.data))
    {
        return Verdict::resource(detail);
    }
    if messages.iter().any(Message::is_import_failure) {
        return Verdict::environment(&redact.clean(&render(&messages)));
    }
    match report.termination {
        Termination::Exited(0) => audit(&messages, want, redact),
        Termination::Exited(1) if messages.iter().any(Message::is_error) => {
            Verdict::Rejected(diagnostics(&messages, redact))
        }
        termination => {
            let stderr = String::from_utf8_lossy(&report.stderr.bytes);
            Verdict::environment(&redact.clean(&format!(
                "the compiler stopped abnormally ({termination:?})\n{}",
                stderr.trim()
            )))
        }
    }
}

/// 退出码为 0 时还要有完整证据，防止元程序提前以 0 退出。
fn audit(messages: &[Message], want: &Expectation<'_>, redact: &Redactor) -> Verdict {
    let versions: Vec<&str> = messages
        .iter()
        .filter_map(|message| message.data.trim_end().strip_prefix(VERSION_MARKER))
        .collect();
    let last = messages
        .last()
        .is_some_and(|message| message.data.starts_with(VERSION_MARKER));
    if versions != [want.lean_version] || !last {
        return Verdict::environment("missing or unexpected Lean version evidence");
    }
    if messages.iter().any(Message::is_error) {
        return Verdict::environment("the compiler reported success together with errors");
    }
    if want.allow_sorry {
        let evidence = messages
            .iter()
            .filter(|message| message.data.trim_end() == TEMPLATE_EVIDENCE)
            .count();
        return if evidence == 1 {
            Verdict::Passed(passed_text(messages, redact))
        } else {
            Verdict::environment("missing or ambiguous Lean template evidence")
        };
    }
    let uses_sorry = |message: &Message| {
        message.kind == "hasSorry"
            || message.data.contains("declaration uses 'sorry'")
            || message.data.contains("declaration uses `sorry`")
    };
    if messages.iter().any(uses_sorry) {
        return Verdict::Rejected(diagnostics(messages, redact));
    }
    let reports: Vec<(&str, Vec<&str>)> = messages
        .iter()
        .filter(|message| message.severity == "information")
        .filter_map(|message| axiom_report(&message.data))
        .filter(|(name, _)| want.targets.iter().any(|target| target == name))
        .collect();
    let complete = reports.len() == want.targets.len()
        && reports
            .iter()
            .zip(want.targets)
            .all(|((name, _), target)| name == target);
    if !complete {
        return Verdict::environment("missing or ambiguous Lean axiom report");
    }
    if reports.iter().flat_map(|(_, axioms)| axioms).any(|axiom| {
        !ALLOWED_AXIOMS.contains(axiom) && !want.seals.is_some_and(|names| names.contains(*axiom))
    }) {
        return Verdict::Rejected(diagnostics(messages, redact));
    }
    Verdict::Passed(passed_text(messages, redact))
}

/// 解析一条 `#print axioms` 的输出。格式不对的清单返回 `None`，于是按缺失处理。
fn axiom_report(data: &str) -> Option<(&str, Vec<&str>)> {
    let rest = data.trim_end().strip_prefix('\'')?;
    if let Some(name) = rest.strip_suffix("' does not depend on any axioms") {
        return Some((name, Vec::new()));
    }
    let (name, list) = rest.split_once("' depends on axioms:")?;
    let list = list.trim().strip_prefix('[')?.strip_suffix(']')?;
    let axioms: Vec<&str> = list.split(',').map(str::trim).collect();
    axioms
        .iter()
        .all(|axiom| !axiom.is_empty() && !axiom.contains(['[', ']']))
        .then_some((name, axioms))
}
