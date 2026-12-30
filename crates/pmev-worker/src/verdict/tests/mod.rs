use super::*;
use pmev_contract::edge_v2::{OomReport, OomTrigger};
use pmev_contract::pm_v1::MAX_DETAIL_LEN;
use pmev_sandbox::limits::MIB;
use pmev_sandbox::outcome::{Captured, KillReason};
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

include!("evidence.rs");
include!("limits.rs");
include!("diagnostics.rs");
