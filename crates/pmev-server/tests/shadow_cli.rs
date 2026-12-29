use rusqlite::{params, Connection};
use serde_json::Value;
use std::path::Path;
use std::process::Command;

fn create_journal(path: &Path) -> Connection {
    let connection = Connection::open(path.join("shadow.db")).unwrap();
    connection
        .execute_batch(
            "CREATE TABLE submissions (
                 id INTEGER PRIMARY KEY, lane TEXT NOT NULL, request_id TEXT NOT NULL,
                 endpoint TEXT NOT NULL, primary_status INTEGER NOT NULL,
                 primary_code TEXT NOT NULL, candidate_status INTEGER,
                 candidate_code TEXT, class TEXT, kind TEXT, at_ms INTEGER NOT NULL
             );
             CREATE TABLE jobs (
                 lane TEXT NOT NULL, request_id TEXT NOT NULL,
                 primary_verdict TEXT, candidate_verdict TEXT, class TEXT,
                 kind TEXT, effective_category TEXT, at_ms INTEGER NOT NULL
             );
             CREATE TABLE lost (id INTEGER PRIMARY KEY, count INTEGER NOT NULL);
             INSERT INTO lost VALUES (1, 0);",
        )
        .unwrap();
    connection
}

fn insert_job(connection: &Connection, id: &str, primary: &str, candidate: &str, category: &str) {
    connection
        .execute(
            "INSERT INTO jobs
             (lane, request_id, primary_verdict, candidate_verdict, class, kind,
              effective_category, at_ms)
             VALUES ('L1', ?1, ?2, ?3, 'match', 'verdict', ?4, 0)",
            params![id, primary, candidate, category],
        )
        .unwrap();
}

#[test]
fn strict_cli_reports_effective_gate_and_exit_code_in_json() {
    let dir = tempfile::tempdir().unwrap();
    let connection = create_journal(dir.path());
    insert_job(
        &connection,
        "timeout",
        "fault:timeout",
        "fault:timeout",
        "common_fault",
    );
    drop(connection);

    let output = Command::new(env!("CARGO_BIN_EXE_pmev-shadow"))
        .args([
            "report",
            dir.path().to_str().unwrap(),
            "1",
            "--strict",
            "--min-effective",
            "1",
            "--min-coverage",
            "0",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(4));
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["total_compared"], 1);
    assert_eq!(report["effective_same_verdicts"], 0);
    assert_eq!(report["common_faults"], 1);
    assert_eq!(report["coverage"]["numerator"], 1);
    assert_eq!(report["coverage"]["denominator"], 1);
    assert_eq!(report["gate"]["passed"], false);
    assert_eq!(report["gate"]["reason"], "insufficient_effective");
    assert_eq!(report["gate"]["exit_code"], 4);
}

#[test]
fn strict_cli_passes_real_agreement_and_reports_both_verdict_polarities() {
    let dir = tempfile::tempdir().unwrap();
    let connection = create_journal(dir.path());
    insert_job(
        &connection,
        "passed",
        "passed",
        "passed",
        "effective_same_passed",
    );
    insert_job(
        &connection,
        "rejected",
        "rejected",
        "rejected",
        "effective_same_rejected",
    );
    drop(connection);

    let output = Command::new(env!("CARGO_BIN_EXE_pmev-shadow"))
        .args([
            "report",
            dir.path().to_str().unwrap(),
            "2",
            "--strict",
            "--min-effective",
            "2",
            "--min-coverage",
            "100",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0));
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["effective_same_verdicts"], 2);
    assert_eq!(report["effective_same_passed"], 1);
    assert_eq!(report["effective_same_rejected"], 1);
    assert_eq!(report["coverage"]["percent"], 100.0);
    assert_eq!(report["gate"]["passed"], true);
}

#[test]
fn strict_cli_counts_missing_incomplete_and_legacy_unknown_as_coverage_debt() {
    let dir = tempfile::tempdir().unwrap();
    let connection = create_journal(dir.path());
    connection
        .execute(
            "INSERT INTO jobs
             (lane, request_id, primary_verdict, candidate_verdict, class, kind,
              at_ms)
             VALUES ('L1', 'legacy', 'fault:timeout', 'fault:timeout',
                     'match', 'verdict', 0)",
            [],
        )
        .unwrap();
    connection
        .execute(
            "INSERT INTO jobs
             (lane, request_id, class, kind, effective_category, at_ms)
             VALUES ('L1', 'incomplete', 'inconclusive', 'candidate_unsettled',
                     'incomplete', 0)",
            [],
        )
        .unwrap();
    connection
        .execute("UPDATE lost SET count = 1 WHERE id = 1", [])
        .unwrap();
    drop(connection);

    let output = Command::new(env!("CARGO_BIN_EXE_pmev-shadow"))
        .args([
            "report",
            dir.path().to_str().unwrap(),
            "1",
            "--strict",
            "--min-effective",
            "0",
            "--min-coverage",
            "100",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(4));
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["effective_same_verdicts"], 0);
    assert_eq!(report["missing"], 1);
    assert_eq!(report["incomplete"], 1);
    assert_eq!(report["unknown"], 1);
    assert_eq!(report["coverage"]["numerator"], 0);
    assert_eq!(report["coverage"]["denominator"], 3);
    assert_eq!(report["gate"]["reason"], "insufficient_coverage");
}
