//! Classify Lean output while keeping infrastructure faults inconclusive.

use super::CheckVerdict;
use pmev_sandbox::outcome::{ExecReport, Termination};
use serde::Deserialize;

const SELFCHECK_PREFIX: &str = "ProofMeshSelfcheckLean:";

#[derive(Deserialize, PartialEq, Eq)]
struct DiagnosticPos {
    line: u32,
    column: u32,
}

#[derive(Deserialize)]
struct LeanDiagnostic {
    severity: String,
    data: String,
    #[serde(default)]
    kind: String,
    #[serde(default)]
    pos: Option<DiagnosticPos>,
    #[serde(rename = "endPos", default)]
    end_pos: Option<DiagnosticPos>,
}

impl LeanDiagnostic {
    fn is_error(&self) -> bool {
        self.severity == "error"
    }

    fn is_import_failure(&self) -> bool {
        if !self.is_error() {
            return false;
        }
        let at_header =
            self.pos == Some(DiagnosticPos { line: 1, column: 0 }) && self.end_pos.is_none();
        let lower = self.data.to_ascii_lowercase();
        at_header
            || lower.contains("unknown module prefix ")
            || lower.contains("object file ")
            || lower.contains("failed to open")
            || lower.contains("failed to read")
            || lower.starts_with("import ")
    }

    fn is_resource_or_internal(&self) -> bool {
        let lower = self.data.to_ascii_lowercase();
        [
            "excessive memory consumption detected",
            "(deterministic) timeout",
            "maximum number of heartbeats",
            "maximum recursion depth",
            "lean::memory_exception",
            "std::bad_alloc",
            "stack overflow",
            "system error",
        ]
        .iter()
        .any(|needle| lower.contains(needle))
    }

    fn uses_sorry(&self) -> bool {
        self.kind == "hasSorry"
            || self.data.contains("declaration uses 'sorry'")
            || self.data.contains("declaration uses `sorry`")
    }
}

fn parse_diagnostics(stdout: &[u8]) -> Vec<LeanDiagnostic> {
    String::from_utf8_lossy(stdout)
        .lines()
        .filter_map(|line| serde_json::from_str::<LeanDiagnostic>(line).ok())
        .collect()
}

fn has_selfcheck_marker(stdout: &[u8]) -> bool {
    let text = String::from_utf8_lossy(stdout);
    let Some(last) = text.lines().rev().find(|line| !line.trim().is_empty()) else {
        return false;
    };
    if last.starts_with(SELFCHECK_PREFIX) {
        return true;
    }
    serde_json::from_str::<LeanDiagnostic>(last)
        .ok()
        .is_some_and(|msg| msg.data.starts_with(SELFCHECK_PREFIX))
}

fn aborted_for_memory(stderr: &str) -> bool {
    stderr.lines().any(|line| {
        line.contains("uncaught exception of type lean::memory_exception")
            || line.contains("instance of 'lean::memory_exception'")
            || line.contains("uncaught exception of type std::bad_alloc")
            || line.contains("instance of 'std::bad_alloc'")
            || line.contains("excessive memory consumption detected")
    })
}

pub(super) fn classify_report(report: &ExecReport, allow_sorry: bool) -> CheckVerdict {
    if report.stdout.truncated || report.stderr.truncated || report.resource_limited() {
        return CheckVerdict::Inconclusive;
    }
    let stderr = String::from_utf8_lossy(&report.stderr.bytes);
    if aborted_for_memory(&stderr) {
        return CheckVerdict::Inconclusive;
    }
    let diagnostics = parse_diagnostics(&report.stdout.bytes);
    if diagnostics
        .iter()
        .any(|msg| msg.is_import_failure() || msg.is_resource_or_internal())
    {
        return CheckVerdict::Inconclusive;
    }
    match report.termination {
        Termination::Exited(0) => {
            let has_error = diagnostics.iter().any(LeanDiagnostic::is_error);
            let bad_sorry = !allow_sorry && diagnostics.iter().any(LeanDiagnostic::uses_sorry);
            if !has_error && !bad_sorry && has_selfcheck_marker(&report.stdout.bytes) {
                CheckVerdict::Accepted
            } else {
                CheckVerdict::Inconclusive
            }
        }
        // Only a clean Lean elaboration failure (`Exited(1)`) proves a deterministic rejection;
        // crashes or other exit codes (e.g. Windows NTSTATUS codes) must remain inconclusive.
        Termination::Exited(1) => {
            let errors: Vec<String> = diagnostics
                .into_iter()
                .filter(LeanDiagnostic::is_error)
                .map(|msg| msg.data.trim().to_owned())
                .filter(|text| !text.is_empty())
                .collect();
            if errors.is_empty() {
                CheckVerdict::Inconclusive
            } else {
                CheckVerdict::Rejected { errors }
            }
        }
        Termination::Exited(_) | Termination::Killed(_) | Termination::Signaled(_) => {
            CheckVerdict::Inconclusive
        }
    }
}
