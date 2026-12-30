//! Classify Lean and exporter reports and bound their logged output.

use super::{CompileError, LOG_TARGET};

use pmev_contract::pm_v1::sanitize_detail;
use pmev_sandbox::outcome::{ExecReport, KillReason, Termination};
use serde::Deserialize;
use std::io;

const MAX_LOGGED_BYTES: usize = 2_000;

fn head(bytes: &[u8]) -> String {
    String::from_utf8_lossy(&bytes[..bytes.len().min(MAX_LOGGED_BYTES)]).into_owned()
}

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

    fn is_resource_limit(&self) -> bool {
        let lower = self.data.to_ascii_lowercase();
        [
            "excessive memory consumption detected",
            "(deterministic) timeout",
            "maximum number of heartbeats",
            "maximum recursion depth",
            "lean::memory_exception",
            "std::bad_alloc",
            "stack overflow",
        ]
        .iter()
        .any(|needle| lower.contains(needle))
    }

    fn is_internal_error(&self) -> bool {
        let lower = self.data.to_ascii_lowercase();
        lower.contains("system error") || lower.contains("internal exception")
    }

    fn uses_sorry(&self) -> bool {
        self.kind == "hasSorry"
            || self.data.contains("declaration uses 'sorry'")
            || self.data.contains("declaration uses `sorry`")
    }
}

fn parse_lean_diagnostics(stdout: &[u8]) -> Vec<LeanDiagnostic> {
    String::from_utf8_lossy(stdout)
        .lines()
        .filter_map(|line| serde_json::from_str::<LeanDiagnostic>(line).ok())
        .collect()
}

fn stderr_resource_limited(stderr: &str) -> bool {
    stderr.lines().any(|line| {
        line.contains("lean::memory_exception")
            || line.contains("std::bad_alloc")
            || line.contains("excessive memory consumption detected")
    })
}

pub(super) fn classify_lean_report(
    report: &ExecReport,
    forbid_sorry: bool,
) -> Result<(), CompileError> {
    if matches!(
        report.termination,
        Termination::Killed(KillReason::Cancelled)
    ) {
        return Err(CompileError::Shutdown);
    }
    if matches!(
        report.termination,
        Termination::Killed(KillReason::WallTimeout)
    ) {
        return Err(CompileError::ResourceLimit(
            "Lean compilation exceeded wall time limit".into(),
        ));
    }
    if report.resource_limited() {
        return Err(CompileError::ResourceLimit(
            "Lean compilation exceeded sandbox resource limit".into(),
        ));
    }
    if report.stdout.truncated || report.stderr.truncated {
        return Err(CompileError::ResourceLimit(
            "Lean compiler diagnostics exceeded output limit".into(),
        ));
    }
    let stderr = String::from_utf8_lossy(&report.stderr.bytes);
    if stderr_resource_limited(&stderr) {
        return Err(CompileError::ResourceLimit(
            "Lean aborted due to memory exhaustion".into(),
        ));
    }
    let diagnostics = parse_lean_diagnostics(&report.stdout.bytes);
    if let Some(res) = diagnostics.iter().find(|d| d.is_resource_limit()) {
        return Err(CompileError::ResourceLimit(
            sanitize_detail(res.data.trim()).unwrap_or_else(|| "Lean resource limit".into()),
        ));
    }
    if let Some(imp) = diagnostics
        .iter()
        .find(|d| d.is_import_failure() || d.is_internal_error())
    {
        return Err(CompileError::Inconclusive(
            sanitize_detail(imp.data.trim()).unwrap_or_else(|| "Lean import/system error".into()),
        ));
    }
    match report.termination {
        Termination::Exited(0) => {
            if let Some(err) = diagnostics.iter().find(|d| d.is_error()) {
                return Err(CompileError::Inconclusive(
                    sanitize_detail(err.data.trim())
                        .unwrap_or_else(|| "Lean exited 0 with error diagnostics".into()),
                ));
            }
            if forbid_sorry && diagnostics.iter().any(LeanDiagnostic::uses_sorry) {
                return Err(CompileError::SourceRejected("module contains sorry".into()));
            }
            Ok(())
        }
        Termination::Exited(1) => {
            let errors: Vec<&str> = diagnostics
                .iter()
                .filter(|d| d.is_error())
                .map(|d| d.data.trim())
                .filter(|text| !text.is_empty())
                .collect();
            if errors.is_empty() {
                tracing::warn!(
                    target: LOG_TARGET,
                    stdout = %head(&report.stdout.bytes),
                    stderr = %head(&report.stderr.bytes),
                    "Lean exited 1 without parseable diagnostics"
                );
                Err(CompileError::Inconclusive(
                    "Lean exited 1 without structured diagnostics".into(),
                ))
            } else {
                let joined = errors.join("\n");
                Err(CompileError::SourceRejected(
                    sanitize_detail(&joined)
                        .unwrap_or_else(|| "Lean rejected module source".into()),
                ))
            }
        }
        other => {
            tracing::warn!(
                target: LOG_TARGET,
                termination = ?other,
                stdout = %head(&report.stdout.bytes),
                stderr = %head(&report.stderr.bytes),
                "unexpected Lean termination during DAG compilation"
            );
            Err(CompileError::Inconclusive(format!(
                "Lean terminated unexpectedly: {other:?}"
            )))
        }
    }
}

pub(super) fn classify_exporter_report(report: &ExecReport) -> Result<(), CompileError> {
    if report.success() {
        return Ok(());
    }
    tracing::warn!(
        target: LOG_TARGET,
        termination = ?report.termination,
        stdout = %head(&report.stdout.bytes),
        stderr = %head(&report.stderr.bytes),
        "kproof-export did not succeed"
    );
    match report.termination {
        Termination::Killed(KillReason::Cancelled) => Err(CompileError::Shutdown),
        Termination::Killed(KillReason::WallTimeout) => Err(CompileError::ResourceLimit(
            "kproof-export exceeded wall time limit".into(),
        )),
        _ if report.resource_limited() => Err(CompileError::ResourceLimit(
            "kproof-export exceeded resource limit".into(),
        )),
        _ => Err(CompileError::Inconclusive(
            "kproof-export failed to export compiled module".into(),
        )),
    }
}

pub(super) fn map_output_read_error(what: &str, err: io::Error) -> CompileError {
    if err.kind() == io::ErrorKind::FileTooLarge || err.to_string().contains("too large") {
        CompileError::ResourceLimit(format!("{what} exceeded size limit"))
    } else {
        tracing::warn!(target: LOG_TARGET, %err, what, "cannot read sandbox output");
        CompileError::Inconclusive(format!("cannot read {what}"))
    }
}
