//! 把一次沙箱内的 Lean 运行如实归类。
//!
//! 用 `--json` 让 Lean 每条消息单独成行，这样提交者打印的多行文本不能伪装成别的消息。
//! 上报时再还原成 `<stdin>:行:列: error: ...` 的纯文本，行号不做换算，由中心还原。
//!
//! 标记和报告的格式来自中心的装配器（`pmev-arbiter` 的 `guard_v2`）：
//! 末尾依次是公理报告（草稿允许 `sorry` 时改为模板标记）和版本标记。

use pmev_contract::edge_v2::{EdgeResult, FailedReport, MemorySample, OomReport, OomTrigger};
use pmev_contract::pm_v1::{sanitize_detail, truncate_detail, FailureClass, MAX_DETAIL_LEN};
use pmev_sandbox::limits::MIB;
use pmev_sandbox::outcome::{ExecReport, KillReason, Termination};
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

fn to_mb(bytes: u64) -> u32 {
    u32::try_from(bytes / MIB).unwrap_or(u32::MAX)
}

/// 触到内存上限。只有确实按任务要求的上限运行过，才能说“需要更大的机器”。
fn out_of_memory(report: &ExecReport, want: u64, trigger: OomTrigger) -> Verdict {
    if report.memory_limit_bytes < want {
        return Verdict::resource("the host could not provide the requested memory");
    }
    let peak = to_mb(report.peak_memory_bytes);
    if peak == 0 {
        return Verdict::resource("the sandbox did not record a reportable memory peak");
    }
    let at_ms = u64::try_from(report.wall_time.as_millis()).unwrap_or(u64::MAX);
    Verdict::Fault(
        EdgeResult::OomExceededTier(OomReport {
            trigger,
            peak_rss_mb: peak,
            // 沙箱只给出峰值，不单独统计压缩交换，也没有过程曲线。
            peak_zram_mb: 0,
            samples: vec![MemorySample {
                at_ms,
                rss_mb: peak,
            }],
        })
        .into(),
    )
}

const LEAN_MEMORY_EXHAUSTED: &str = "Lean reported memory exhaustion";

/// 只认诊断本身，不能把语法错误里引用的字符串或多行文本当成另一条诊断。
fn lean_limit(text: &str) -> Option<&'static str> {
    let text = text.trim();
    let text = text.strip_prefix("(kernel) ").unwrap_or(text);
    if matches!(
        text,
        "excessive memory consumption detected" | "lean::memory_exception" | "std::bad_alloc"
    ) || text.starts_with("excessive memory consumption detected at '")
    {
        return Some(LEAN_MEMORY_EXHAUSTED);
    }
    // 心跳是 -DmaxHeartbeats 的计算预算，与沙箱的墙钟超时分开。
    let first = text
        .strip_prefix("(deterministic) timeout")?
        .lines()
        .next()?;
    first
        .contains("maximum number of heartbeats")
        .then_some("Lean reached the heartbeat limit")
}

/// libc++abi 和 libstdc++ 的异常终止消息只从 stderr 识别。
fn stderr_limit(stderr: &str) -> Option<&'static str> {
    stderr.lines().find_map(|line| {
        let line = line.trim();
        let exception = line
            .strip_prefix("libc++abi: terminating due to ")
            .or_else(|| line.strip_prefix("libc++abi: terminating with "))
            .or_else(|| line.strip_prefix("terminate called after throwing an "))
            .unwrap_or(line);
        let kind = exception
            .split_once(": ")
            .map_or(exception, |(kind, _)| kind);
        if matches!(
            kind,
            "uncaught exception of type lean::memory_exception"
                | "uncaught exception of type std::bad_alloc"
                | "instance of 'lean::memory_exception'"
                | "instance of 'std::bad_alloc'"
        ) {
            return Some(LEAN_MEMORY_EXHAUSTED);
        }
        lean_limit(line.strip_prefix("what():").unwrap_or(line))
    })
}

/// 与证明内容无关的结局。返回 `None` 时应继续看编译器消息。
pub fn stopped_by_limits(report: &ExecReport, memory_bytes: u64) -> Option<Verdict> {
    Some(match report.termination {
        Termination::Killed(KillReason::MemoryLimit) => {
            out_of_memory(report, memory_bytes, OomTrigger::MemoryMax)
        }
        Termination::Killed(KillReason::MemoryPressure) => {
            out_of_memory(report, memory_bytes, OomTrigger::PsiThrash)
        }
        // 决策 D12：增长过快和写盘超限是资源问题，不判证明有错。
        Termination::Killed(KillReason::MemoryGrowth) => Verdict::resource("memory grew too fast"),
        Termination::Killed(KillReason::FileSizeLimit) => {
            Verdict::resource("output exceeded the file size limit")
        }
        Termination::Killed(KillReason::WallTimeout) => Verdict::Fault(infra_fault(
            FailureClass::Timeout,
            "the job exceeded its time limit",
        )),
        Termination::Killed(KillReason::Cancelled) => {
            Verdict::environment("the job was stopped on this node")
        }
        _ if report.stdout.truncated || report.stderr.truncated => {
            Verdict::resource("compiler output exceeded the limit")
        }
        Termination::Exited(0) => return None,
        _ if report.resource_limited() => Verdict::resource("a sandbox limit was reached"),
        // Lean 的 -M 统计 RSS，含映射文件。它和分配失败都不能证明沙箱触顶。
        _ => {
            let stderr = String::from_utf8_lossy(&report.stderr.bytes);
            return stderr_limit(&stderr).map(Verdict::resource);
        }
    })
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

fn render(messages: &[Message]) -> String {
    let lines: Vec<String> = messages.iter().map(Message::render).collect();
    lines.join("\n")
}

/// 失败时错误排在最前，截断后仍能看到原因。
fn diagnostics(messages: &[Message], redact: &Redactor) -> String {
    let (errors, others): (Vec<_>, Vec<_>) = messages
        .iter()
        .filter(|message| !message.data.starts_with(VERSION_MARKER))
        .cloned()
        .partition(Message::is_error);
    let text = render(&[errors, others].concat());
    sanitize_detail(&redact.clean(&text)).unwrap_or_default()
}

/// 通过时证据在末尾，过长就从中间省略。先脱敏再截断。
fn passed_text(messages: &[Message], redact: &Redactor) -> Option<String> {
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

#[cfg(test)]
mod tests {
    use super::*;
    use pmev_sandbox::outcome::Captured;
    use std::time::Duration;

    const WANT: u64 = 1024 * MIB;

    fn message(severity: &str, data: &str) -> String {
        serde_json::json!({
            "severity": severity, "data": data, "kind": "[anonymous]", "caption": "",
            "fileName": "<stdin>", "pos": {"line": 3, "column": 1},
            "endPos": {"line": 3, "column": 9},
        })
        .to_string()
    }

    fn report(termination: Termination, lines: &[String]) -> ExecReport {
        ExecReport {
            termination,
            stdout: Captured {
                bytes: lines.join("\n").into_bytes(),
                truncated: false,
            },
            stderr: Captured::default(),
            outputs: Vec::new(),
            wall_time: Duration::from_secs(3),
            memory_limit_bytes: WANT,
            peak_memory_bytes: 900 * MIB,
            process_limit_hits: 0,
            scratch_exhausted: false,
        }
    }

    fn judge_with(report: &ExecReport, allow_sorry: bool) -> Verdict {
        let targets = ["a".to_owned(), "N.b".to_owned()];
        let want = Expectation {
            memory_bytes: WANT,
            lean_version: "4.36.0",
            allow_sorry,
            targets: &targets,
            seals: None,
        };
        classify(report, &want, &Redactor::default())
    }

    fn judge(report: &ExecReport) -> Verdict {
        judge_with(report, false)
    }

    fn good() -> Vec<String> {
        vec![
            message("information", "'a' does not depend on any axioms"),
            message(
                "information",
                "'N.b' depends on axioms: [propext,\n Quot.sound]",
            ),
            message("information", "ProofMeshSelfcheckLean:4.36.0\n"),
        ]
    }

    fn oom(verdict: Verdict) -> OomReport {
        match verdict {
            Verdict::Fault(submission) => match *submission.result {
                EdgeResult::OomExceededTier(oom) => oom,
                other => panic!("not out of memory: {other:?}"),
            },
            other => panic!("not a fault: {other:?}"),
        }
    }

    fn fault(verdict: Verdict) -> FailureClass {
        match &verdict {
            Verdict::Fault(submission) => match &*submission.result {
                EdgeResult::InfraFault(fault) => fault.failure_class,
                other => panic!("not an infra fault: {other:?}"),
            },
            other => panic!("not a fault: {other:?}"),
        }
    }

    #[test]
    fn passing_needs_every_piece_of_evidence() {
        let ok = Termination::Exited(0);
        assert!(matches!(
            judge(&report(ok, &good())),
            Verdict::Passed(Some(_))
        ));
        // 去掉任何一条都不算通过，也不能算证明有错。
        for missing in 0..3 {
            let mut lines = good();
            lines.remove(missing);
            assert_eq!(fault(judge(&report(ok, &lines))), FailureClass::Environment);
        }
        // 提前 exit 0、重复的报告、版本不符、标记之后还有输出。
        assert_eq!(fault(judge(&report(ok, &[]))), FailureClass::Environment);
        let mut forged = good();
        forged.insert(
            0,
            message("information", "'a' does not depend on any axioms"),
        );
        assert_eq!(
            fault(judge(&report(ok, &forged))),
            FailureClass::Environment
        );
        let mut version = good();
        version[2] = message("information", "ProofMeshSelfcheckLean:4.35.0");
        assert_eq!(
            fault(judge(&report(ok, &version))),
            FailureClass::Environment
        );
        let mut trailing = good();
        trailing.push(message("information", "more"));
        assert_eq!(
            fault(judge(&report(ok, &trailing))),
            FailureClass::Environment
        );
        let mut with_error = good();
        with_error.insert(0, message("error", "boom"));
        assert_eq!(
            fault(judge(&report(ok, &with_error))),
            FailureClass::Environment
        );
    }

    #[test]
    fn text_inside_one_message_cannot_pose_as_several() {
        let forged = "'a' does not depend on any axioms\n'N.b' does not depend on any axioms\nProofMeshSelfcheckLean:4.36.0";
        let lines = [message("information", forged)];
        let verdict = judge(&report(Termination::Exited(0), &lines));
        assert_eq!(fault(verdict), FailureClass::Environment);
    }

    #[test]
    fn sorry_and_foreign_axioms_are_rejected() {
        let ok = Termination::Exited(0);
        let mut sorry = good();
        sorry.insert(0, message("warning", "declaration uses `sorry`"));
        assert!(matches!(judge(&report(ok, &sorry)), Verdict::Rejected(_)));
        let mut axiom = good();
        axiom[0] = message("information", "'a' depends on axioms: [propext, cheat]");
        match judge(&report(ok, &axiom)) {
            Verdict::Rejected(text) => {
                assert!(text.contains("cheat") && !text.contains("Selfcheck"))
            }
            other => panic!("{other:?}"),
        }
        let draft = [
            message("warning", "declaration uses `sorry`"),
            message("information", TEMPLATE_EVIDENCE),
            message("information", "ProofMeshSelfcheckLean:4.36.0"),
        ];
        assert!(matches!(
            judge_with(&report(ok, &draft), true),
            Verdict::Passed(_)
        ));
        assert_eq!(
            fault(judge_with(&report(ok, &draft[..1]), true)),
            FailureClass::Environment
        );
    }

    #[test]
    fn source_errors_need_exit_code_one() {
        let lines = [message("warning", "w"), message("error", "type mismatch")];
        match judge(&report(Termination::Exited(1), &lines)) {
            Verdict::Rejected(text) => assert_eq!(
                text,
                "<stdin>:3:1: error: type mismatch\n<stdin>:3:1: warning: w"
            ),
            other => panic!("{other:?}"),
        }
        for odd in [
            Termination::Exited(2),
            Termination::Exited(-1),
            Termination::Signaled(11),
        ] {
            assert_eq!(
                fault(judge(&report(odd, &lines))),
                FailureClass::Environment
            );
        }
        assert_eq!(
            fault(judge(&report(Termination::Exited(1), &[]))),
            FailureClass::Environment
        );
    }

    #[test]
    fn a_missing_import_is_an_environment_fault() {
        // 取自 Lean 4.36.0 的真实输出。
        let line = r#"{"caption":"","data":"object file '/x/Conj/P.olean' of module Conj.P does not exist","endPos":null,"fileName":"<stdin>","isSilent":false,"keepFullRange":false,"kind":"[anonymous]","pos":{"column":0,"line":1},"severity":"error"}"#;
        let verdict = judge(&report(Termination::Exited(1), &[line.to_owned()]));
        assert_eq!(fault(verdict), FailureClass::Environment);
    }

    #[test]
    fn limits_are_kept_apart_from_wrong_proofs() {
        use KillReason::*;
        let killed = |reason| report(Termination::Killed(reason), &good());
        for (reason, trigger) in [
            (MemoryLimit, OomTrigger::MemoryMax),
            (MemoryPressure, OomTrigger::PsiThrash),
        ] {
            let mut run = killed(reason);
            let oom = oom(judge(&run));
            assert_eq!((oom.trigger, oom.peak_rss_mb), (trigger, 900));
            // 缺失的峰值不能补成 1 MiB 上报。
            run.peak_memory_bytes = 0;
            assert_eq!(fault(judge(&run)), FailureClass::ResourceLimit);
        }
        for (reason, class) in [
            (MemoryGrowth, FailureClass::ResourceLimit),
            (FileSizeLimit, FailureClass::ResourceLimit),
            (WallTimeout, FailureClass::Timeout),
            (Cancelled, FailureClass::Environment),
        ] {
            assert_eq!(fault(judge(&killed(reason))), class);
        }
        // 主机没给够内存时触顶，不能要求升档。
        let mut squeezed = killed(MemoryLimit);
        squeezed.memory_limit_bytes = WANT - 1;
        assert_eq!(fault(judge(&squeezed)), FailureClass::ResourceLimit);
        // 输出被截断时，即使看起来通过也不采信。
        let mut cut = report(Termination::Exited(0), &good());
        cut.stdout.truncated = true;
        assert_eq!(fault(judge(&cut)), FailureClass::ResourceLimit);
        let mut full = report(Termination::Exited(1), &[]);
        full.scratch_exhausted = true;
        assert_eq!(fault(judge(&full)), FailureClass::ResourceLimit);
    }

    // 取自 Lean 4.36.0 `-M 300` 的真实 stderr。
    const LIBCXX_ABORT: &str = "libc++abi: terminating due to uncaught exception of type lean::memory_exception: excessive memory consumption detected at 'interpreter' (potential solution: increase memory consumption threshold)";
    const LIBSTDCXX_ABORT: &str =
        "terminate called after throwing an instance of 'lean::memory_exception'";
    const LEAN_MEMORY_ERROR: &str = "excessive memory consumption detected at 'whnf'";
    const HEARTBEAT_LIMIT: &str =
        "(deterministic) timeout at `whnf`, maximum number of heartbeats (200000) has been reached";

    #[test]
    fn memory_aborts_do_not_prove_a_sandbox_oom_or_a_wrong_proof() {
        for (termination, stderr) in [
            (Termination::Exited(-1_073_740_791), LIBCXX_ABORT),
            (Termination::Exited(1), LIBSTDCXX_ABORT),
            (Termination::Signaled(6), LIBSTDCXX_ABORT),
            (
                Termination::Exited(1),
                "terminate called after throwing an instance of 'std::bad_alloc'",
            ),
            (Termination::Exited(1), LEAN_MEMORY_ERROR),
        ] {
            let mut run = report(termination, &[message("error", "type mismatch")]);
            run.stderr.bytes = stderr.into();
            for peak in [0, WANT] {
                run.peak_memory_bytes = peak;
                assert_eq!(fault(judge(&run)), FailureClass::ResourceLimit);
            }
        }
    }

    #[test]
    fn allocation_failure_at_9791_of_12288_mib_is_not_memory_max() {
        let mut run = report(Termination::Signaled(6), &[]);
        run.memory_limit_bytes = 12_288 * MIB;
        run.peak_memory_bytes = 9_791 * MIB;
        for stderr in ["std::bad_alloc", "lean::memory_exception", LIBCXX_ABORT] {
            run.stderr.bytes = stderr.into();
            let verdict = stopped_by_limits(&run, run.memory_limit_bytes).unwrap();
            assert_eq!(fault(verdict), FailureClass::ResourceLimit);
        }
        run.termination = Termination::Killed(KillReason::MemoryLimit);
        let actual = oom(stopped_by_limits(&run, run.memory_limit_bytes).unwrap());
        assert_eq!(
            (actual.trigger, actual.peak_rss_mb),
            (OomTrigger::MemoryMax, 9791)
        );
    }

    #[test]
    fn lean_limits_take_precedence_over_other_json_errors() {
        for data in [
            LEAN_MEMORY_ERROR,
            "(kernel) excessive memory consumption detected",
            "excessive memory consumption detected at 'interpreter' (potential solution: increase memory consumption threshold)",
            HEARTBEAT_LIMIT,
        ] {
            let lines = [message("error", "type mismatch"), message("error", data)];
            let run = report(Termination::Exited(1), &lines);
            assert_eq!(fault(judge(&run)), FailureClass::ResourceLimit);
            assert_eq!(fault(judge_with(&run, true)), FailureClass::ResourceLimit);
        }
    }

    #[test]
    fn heartbeat_budget_is_separate_from_the_sandbox_timeout() {
        let mut run = report(Termination::Exited(1), &[message("error", "type mismatch")]);
        run.stderr.bytes = HEARTBEAT_LIMIT.into();
        assert_eq!(fault(judge(&run)), FailureClass::ResourceLimit);
        run.termination = Termination::Killed(KillReason::WallTimeout);
        assert_eq!(fault(judge(&run)), FailureClass::Timeout);
    }

    #[test]
    fn quoted_limits_do_not_hide_syntax_errors() {
        for data in [
            LIBCXX_ABORT,
            LIBSTDCXX_ABORT,
            "unexpected token 'end'",
            "unexpected token \"excessive memory consumption detected at 'whnf'\"",
            "type mismatch\nexcessive memory consumption detected at 'whnf'",
            "unexpected token '(deterministic) timeout at `whnf`, maximum number of heartbeats'",
            "(deterministic) timeout\nexpected 'maximum number of heartbeats'",
            "unknown identifier 'timeout'",
        ] {
            let lines = [
                message("information", LEAN_MEMORY_ERROR),
                message("warning", LEAN_MEMORY_ERROR),
                message("warning", HEARTBEAT_LIMIT),
                message("error", data),
            ];
            let mut run = report(Termination::Exited(1), &lines);
            run.stderr.bytes = format!("quoted: {LIBSTDCXX_ABORT}").into_bytes();
            assert!(matches!(judge(&run), Verdict::Rejected(_)), "{data}");
        }
    }

    #[test]
    fn paths_and_tokens_are_removed_before_truncation() {
        let mut redact = Redactor::default();
        let root = if cfg!(windows) {
            r"C:\Users\alice\jobs"
        } else {
            "/home/alice/jobs"
        };
        redact.add(std::path::Path::new(root), "<job>");
        let text = redact.clean(&format!("at {root}/x and {root}"));
        assert_eq!(text, "at <job>/x and <job>");
        if cfg!(windows) {
            assert_eq!(redact.clean(r"c:\users\ALICE\jobs\y"), r"<job>\y");
            assert_eq!(redact.clean("C:/Users/alice/jobs/y"), "<job>/y");
        }
        // 让令牌跨过每一个可能的切口。
        for pad in 1_900..2_200 {
            let data = format!(
                "{}pmt_{}{}",
                "x".repeat(pad),
                "s".repeat(60),
                "\u{4e2d}".repeat(3_000)
            );
            let mut lines = good();
            lines.insert(0, message("warning", &data));
            match judge(&report(Termination::Exited(0), &lines)) {
                Verdict::Passed(Some(text)) => {
                    assert!(text.len() <= MAX_DETAIL_LEN);
                    assert!(!text.contains("ssss"), "{pad}");
                    assert!(text.ends_with("ProofMeshSelfcheckLean:4.36.0"));
                }
                other => panic!("{other:?}"),
            }
        }
    }

    #[test]
    fn hostile_output_is_ignored_not_trusted() {
        let mut run = report(Termination::Exited(1), &[]);
        run.stdout.bytes =
            b"\xff\xfe{\"severity\":\"error\"}\n[1,2]\n{\"severity\":3}\nnull".to_vec();
        assert_eq!(fault(judge(&run)), FailureClass::Environment);
        for bad in [
            "'a' depends on axioms: [",
            "'a' depends on axioms: []",
            "'a' depends on axioms: [x,]",
            "'a",
            "",
        ] {
            assert_eq!(axiom_report(bad), None, "{bad}");
        }
    }
}
