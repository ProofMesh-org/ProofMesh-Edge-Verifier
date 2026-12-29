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

fn run_json(state: &Path, args: &[&str]) -> (i32, Value) {
    let output = Command::new(env!("CARGO_BIN_EXE_pmev-shadow"))
        .args(["report", state.to_str().unwrap()])
        .args(args)
        .output()
        .unwrap();
    let code = output.status.code().expect("report exits with a code");
    let report = serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "report JSON is invalid: {error}: {}",
            String::from_utf8_lossy(&output.stdout)
        )
    });
    (code, report)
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

    let (code, report) = run_json(
        dir.path(),
        &[
            "1",
            "--strict",
            "--min-effective",
            "1",
            "--min-coverage",
            "0",
            "--json",
        ],
    );
    assert_eq!(code, 4);
    assert_eq!(report["total_compared"], 1);
    assert_eq!(report["effective_same_verdicts"], 0);
    assert_eq!(report["common_faults"], 1);
    assert_eq!(report["coverage"]["numerator"], 0);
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

    let (code, report) = run_json(
        dir.path(),
        &[
            "2",
            "--strict",
            "--min-effective",
            "2",
            "--min-coverage",
            "100",
            "--json",
        ],
    );
    assert_eq!(code, 0);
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

    let (code, report) = run_json(
        dir.path(),
        &[
            "1",
            "--strict",
            "--min-effective",
            "0",
            "--min-coverage",
            "100",
            "--json",
        ],
    );
    assert_eq!(code, 4);
    assert_eq!(report["effective_same_verdicts"], 0);
    assert_eq!(report["missing"], 1);
    assert_eq!(report["incomplete"], 1);
    assert_eq!(report["unknown"], 1);
    assert_eq!(report["coverage"]["numerator"], 0);
    assert_eq!(report["coverage"]["denominator"], 3);
    assert_eq!(report["gate"]["reason"], "insufficient_coverage");
}

#[test]
fn strict_cli_defaults_effective_floor_to_compared_and_coverage_counts_only_agreements() {
    let dir = tempfile::tempdir().unwrap();
    let connection = create_journal(dir.path());
    let transaction = connection.unchecked_transaction().unwrap();
    insert_job(
        &transaction,
        "one-real-agreement",
        "passed",
        "passed",
        "effective_same_passed",
    );
    for index in 0..999 {
        insert_job(
            &transaction,
            &format!("timeout-{index}"),
            "fault:timeout",
            "fault:timeout",
            "common_fault",
        );
    }
    transaction.commit().unwrap();
    drop(connection);

    let (code, report) = run_json(dir.path(), &["--strict", "--json"]);
    assert_eq!(code, 4);
    assert_eq!(report["effective_same_verdicts"], 1);
    assert_eq!(report["classified_compared"], 1_000);
    assert_eq!(report["coverage"]["numerator"], 1);
    assert_eq!(report["coverage"]["denominator"], 1_000);
    assert_eq!(report["gate"]["minimum_effective"], 1_000);
    assert_eq!(report["gate"]["reason"], "insufficient_effective");
}

#[test]
fn strict_cli_never_counts_a_thousand_non_verdicts_as_agreements() {
    for (primary, candidate, class, kind, category, counter) in [
        (
            "fault:timeout",
            "fault:timeout",
            "match",
            "verdict",
            "common_fault",
            "common_faults",
        ),
        (
            "not_run",
            "not_run",
            "match",
            "verdict",
            "common_fault",
            "common_faults",
        ),
        (
            "not_run",
            "passed",
            "expected",
            "primary_undecided",
            "single_sided_no_verdict",
            "single_sided_no_verdict",
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let connection = create_journal(dir.path());
        connection
            .execute(
                "WITH RECURSIVE ids(n) AS (
                     VALUES(1) UNION ALL SELECT n+1 FROM ids WHERE n<1000
                 )
                 INSERT INTO jobs (lane, request_id, primary_verdict, candidate_verdict,
                                   class, kind, effective_category, at_ms)
                 SELECT 'L1', 'test-' || n, ?1, ?2, ?3, ?4, ?5, 0 FROM ids",
                params![primary, candidate, class, kind, category],
            )
            .unwrap();
        drop(connection);

        let (code, report) = run_json(dir.path(), &["--strict", "--json"]);
        assert_eq!(code, 4, "{primary} / {candidate}");
        assert_eq!(report[counter], 1_000);
        assert_eq!(report["effective_same_verdicts"], 0);
        assert_eq!(report["coverage"]["numerator"], 0);
        assert_eq!(report["coverage"]["denominator"], 1_000);
        assert_eq!(report["gate"]["passed"], false);
        assert_eq!(report["gate"]["reason"], "insufficient_effective");
    }
}

#[test]
fn strict_cli_keeps_a_nonzero_effective_floor_when_compared_is_zero() {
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

    let (code, report) = run_json(
        dir.path(),
        &["0", "--strict", "--min-coverage", "0", "--json"],
    );
    assert_eq!(code, 4);
    assert_eq!(report["gate"]["minimum_effective"], 1);
    assert_eq!(report["gate"]["reason"], "insufficient_effective");
}

#[test]
fn strict_cli_blocks_submission_divergence_without_adding_it_to_coverage() {
    let dir = tempfile::tempdir().unwrap();
    let connection = create_journal(dir.path());
    insert_job(
        &connection,
        "same",
        "passed",
        "passed",
        "effective_same_passed",
    );
    connection
        .execute(
            "INSERT INTO submissions
             (lane, request_id, endpoint, primary_status, primary_code,
              candidate_status, candidate_code, class, kind, at_ms)
             VALUES ('L1', 'submission', 'enqueue', 200, 'enqueued',
                     409, 'request_conflict', 'divergence',
                     'candidate_refuses_request', 1)",
            [],
        )
        .unwrap();
    drop(connection);

    let (code, report) = run_json(
        dir.path(),
        &["1", "--strict", "--min-effective", "1", "--json"],
    );
    assert_eq!(code, 1);
    assert_eq!(report["job_divergences"], 0);
    assert_eq!(report["submission_divergences"], 1);
    assert_eq!(report["divergences"], 1);
    assert_eq!(report["coverage"]["numerator"], 1);
    assert_eq!(report["coverage"]["denominator"], 1);
}

#[test]
fn strict_cli_reads_old_schema_and_keeps_missing_categories_unknown() {
    let legacy_dir = tempfile::tempdir().unwrap();
    let legacy_connection = create_journal(legacy_dir.path());
    legacy_connection
        .execute_batch("ALTER TABLE jobs DROP COLUMN effective_category;")
        .unwrap();
    legacy_connection
        .execute(
            "INSERT INTO jobs
             (lane, request_id, primary_verdict, candidate_verdict, class, kind, at_ms)
             VALUES ('L1', 'legacy-match', 'passed', 'passed', 'match', 'verdict', 0)",
            [],
        )
        .unwrap();
    drop(legacy_connection);

    let (code, report) = run_json(legacy_dir.path(), &["1", "--strict", "--json"]);
    assert_eq!(code, 4);
    assert_eq!(report["unknown"], 1);
    assert_eq!(report["effective_same_verdicts"], 0);
    assert_eq!(report["coverage"]["numerator"], 0);
    assert_eq!(report["coverage"]["denominator"], 1);

    let old_divergence_dir = tempfile::tempdir().unwrap();
    let old_divergence_connection = create_journal(old_divergence_dir.path());
    old_divergence_connection
        .execute_batch("ALTER TABLE jobs DROP COLUMN effective_category;")
        .unwrap();
    old_divergence_connection
        .execute(
            "INSERT INTO jobs
             (lane, request_id, primary_verdict, candidate_verdict, class, kind, at_ms)
             VALUES ('L1', 'legacy-divergence', 'rejected', 'passed',
                     'divergence', 'candidate_accepts', 0)",
            [],
        )
        .unwrap();
    drop(old_divergence_connection);

    let (code, report) = run_json(
        old_divergence_dir.path(),
        &[
            "--strict",
            "--min-effective",
            "0",
            "--min-coverage",
            "0",
            "--json",
        ],
    );
    assert_eq!(code, 1);
    assert_eq!(report["job_divergences"], 1);
    assert_eq!(report["divergences"], 1);
    assert_eq!(report["unknown"], 0);
}
