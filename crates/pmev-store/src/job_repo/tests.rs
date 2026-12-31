//! SQLite query plans and statement reuse.

use super::claim::candidate_sql;
use super::verification::pending_verifications_sql;
use super::waiting::{
    waiting_sql, WAITING_HISTORY, WAITING_LATER, WAITING_LOWER, WAITING_SAME_TIME,
};
use crate::db::Store;
use rusqlite::Connection;

fn plan(conn: &Connection, sql: &str) -> String {
    let mut stmt = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
    let mut rows = stmt.raw_query();
    let mut out = String::new();
    while let Some(row) = rows.next().unwrap() {
        out += &row.get::<_, String>(3).unwrap();
        out.push('\n');
    }
    out
}

fn migrated_memory() -> Connection {
    let mut conn = Connection::open_in_memory().unwrap();
    crate::db::migrate(&mut conn).unwrap();
    conn
}

#[test]
fn dispatch_reads_one_ordered_index_range() {
    let conn = migrated_memory();
    let any = plan(&conn, &candidate_sql(false));
    let range = "idx_jobs_dispatch (lane_id=? AND capability=? AND min_memory_tier=?)";
    assert!(any.contains(range), "{any}");
    assert!(
        any.contains("SEARCH h USING INDEX idx_jobs_claim_resource_history"),
        "{any}"
    );
    assert!(!any.contains("SCAN j\n"), "{any}");
    assert!(!any.contains("SCAN jobs"), "{any}");
    assert!(!any.contains("TEMP B-TREE"), "{any}");
    let named = plan(&conn, &candidate_sql(true));
    assert!(named.contains("(lane_id=? AND request_id=?)"), "{named}");
}

#[test]
fn idle_probation_visits_stock_instead_of_historical_business_jobs() {
    let conn = migrated_memory();
    let p = plan(&conn, &super::claim::idle::sql(None));
    assert!(p.contains("SEARCH j USING INTEGER PRIMARY KEY"), "{p}");
    assert!(p.contains("idx_canaries_worker (worker_id=?)"), "{p}");
    assert!(
        p.contains("idx_jobs_work (project_id=? AND work_id=?)"),
        "{p}"
    );
    assert!(
        !p.contains("SCAN j\n") && !p.contains("SCAN canaries"),
        "{p}"
    );
}

#[test]
fn waiting_jobs_are_read_in_index_order() {
    let conn = migrated_memory();
    for (range, seek) in [
        (
            WAITING_SAME_TIME,
            "priority=? AND queue_at_ms=? AND rowid>?",
        ),
        (WAITING_LATER, "priority=? AND queue_at_ms>?"),
        (WAITING_LOWER, "priority<?"),
    ] {
        let query = plan(&conn, &waiting_sql(range));
        assert!(
            query.contains(&format!("idx_jobs_waiting (lane_id=? AND {seek})")),
            "{query}"
        );
        assert!(!query.contains("TEMP B-TREE"), "{query}");
    }
    let history = plan(&conn, WAITING_HISTORY);
    assert_eq!(history.matches("SEARCH job_leases").count(), 1, "{history}");
    assert!(!history.contains("SCAN job_leases"), "{history}");
    assert!(!history.contains("TEMP B-TREE"), "{history}");
}

#[test]
fn d33_fault_shortcircuit_and_repeat_timeout_use_indexes() {
    let conn = migrated_memory();
    let fault_plan = plan(
        &conn,
        "SELECT
                COALESCE(SUM(NOT (
                    l.lease_state = 'faulted'
                    AND l.reported_failure_class = 'timeout'
                    AND j.canary_kind IS NULL
                    AND l.released_at_ms IS NOT NULL
                    AND (l.released_at_ms - l.started_at_ms) >= (j.timeout_secs * 900)
                    AND (
                        j.state NOT IN ('completed', 'exhausted')
                        OR (j.outcome = 'infra_fault' AND j.failure_class = 'timeout')
                    )
                )), 0),
                COALESCE(SUM(
                    l.lease_state = 'faulted'
                    AND l.reported_failure_class = 'timeout'
                    AND j.canary_kind IS NULL
                    AND l.released_at_ms IS NOT NULL
                    AND (l.released_at_ms - l.started_at_ms) >= (j.timeout_secs * 900)
                    AND j.state NOT IN ('completed', 'exhausted')
                ), 0)
             FROM job_leases l JOIN jobs j USING (job_id)
             WHERE l.fault = 1
               AND l.member_id = ?1 COLLATE NOCASE
               AND l.started_at_ms >= ?2
               AND l.reported_failure_class IS NOT 'resource_limit'
               AND l.ip_prefix_16 <> 'center'
               AND j.capability <> 'lean4:l1-draft'",
    );
    assert!(
        fault_plan.contains("idx_leases_member_faults (member_id=? AND started_at_ms>?)"),
        "{fault_plan}"
    );
    assert!(!fault_plan.contains("SCAN job_leases"), "{fault_plan}");
    assert!(!fault_plan.contains("SCAN l"), "{fault_plan}");
    assert!(!fault_plan.contains("TEMP B-TREE"), "{fault_plan}");

    let repeat_plan = plan(
        &conn,
        "SELECT EXISTS (
                SELECT 1 FROM jobs INDEXED BY idx_jobs_content_p16
                WHERE SUBSTR(content_sha256, 1, 16) = SUBSTR(?1, 1, 16)
                  AND content_sha256 = ?1
                  AND environment_id = ?2
                  AND capability = ?3
                  AND timeout_secs >= ?4
                  AND state = 'completed'
                  AND outcome = 'infra_fault'
                  AND failure_class = 'timeout'
                  AND updated_at_ms >= ?5
                  AND canary_kind IS NULL
                  AND EXISTS (
                      SELECT 1 FROM job_leases l
                      WHERE l.job_id = jobs.job_id
                        AND l.trusted = 1
                        AND l.lease_state = 'faulted'
                        AND l.reported_failure_class = 'timeout'
                  )
            )",
    );
    assert!(
        repeat_plan.contains("idx_jobs_content_p16 (<expr>=?)"),
        "{repeat_plan}"
    );
    assert!(!repeat_plan.contains("SCAN jobs"), "{repeat_plan}");
    assert!(!repeat_plan.contains("SCAN job_leases"), "{repeat_plan}");

    let pending_cert_plan = plan(
        &conn,
        "SELECT COUNT(*) FROM job_leases
             WHERE released_at_ms IS NULL
               AND lease_state = 'submitted'
               AND kproof_sha256 IS NOT NULL
               AND member_id = ?1 COLLATE NOCASE",
    );
    assert!(
        pending_cert_plan.contains("idx_leases_member_pending_certs (member_id=?)"),
        "{pending_cert_plan}"
    );
    assert!(
        !pending_cert_plan.contains("SCAN job_leases"),
        "{pending_cert_plan}"
    );
    assert!(
        !pending_cert_plan.contains("TEMP B-TREE"),
        "{pending_cert_plan}"
    );

    let accepted_plan = plan(
        &conn,
        "SELECT EXISTS (
                 SELECT 1
                 FROM job_leases l
                 JOIN jobs j USING (job_id)
                 WHERE l.member_id = ?1 COLLATE NOCASE
                   AND l.started_at_ms >= ?2
                   AND l.lease_state = 'submitted'
                   AND l.reported_outcome = 'passed'
                   AND l.kproof_sha256 IS NOT NULL
                   AND l.released_at_ms IS NOT NULL
                   AND l.evidence_rejected_at_ms IS NULL
                   AND l.fault = 0
                   AND l.disputed = 0
                   AND j.state = 'completed'
                   AND j.outcome = 'passed'
                   AND j.winner_lease_id = l.lease_id
                   AND j.canary_kind IS NULL
                   AND j.capability <> 'lean4:l1-draft'
                 ORDER BY l.started_at_ms DESC
                 LIMIT 1 OFFSET ?3
             )",
    );
    assert!(
        accepted_plan.contains("idx_leases_member_runs (member_id=? AND started_at_ms>?)"),
        "{accepted_plan}"
    );
    assert!(
        !accepted_plan.contains("SCAN job_leases"),
        "{accepted_plan}"
    );
    assert!(!accepted_plan.contains("SCAN jobs"), "{accepted_plan}");
    assert!(!accepted_plan.contains("TEMP B-TREE"), "{accepted_plan}");
}

#[test]
fn pending_verifications_seek_by_lease_id_without_scanning_history() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), crate::StoreOptions::default()).unwrap();
    let plan = store
        .read(|conn| Ok(plan(conn, &pending_verifications_sql())))
        .unwrap();
    assert!(
        plan.contains("idx_leases_pending_verifications (lease_id>?)"),
        "{plan}"
    );
    assert!(!plan.contains("TEMP B-TREE"), "{plan}");
}

/// Partial indexes make SQLite compile a statement again for new parameters,
/// unless the connection turns that off.
#[test]
fn new_parameters_do_not_recompile_the_dispatch_query() {
    let conn = migrated_memory();
    crate::db::configure(&conn).unwrap();
    let sql = candidate_sql(false);
    let mut stmt = conn.prepare(&sql).unwrap();
    for round in 0..3 {
        for i in 1..=stmt.parameter_count() {
            stmt.raw_bind_parameter(i, round).unwrap();
        }
        assert!(stmt.raw_query().next().unwrap().is_none());
    }
    assert_eq!(stmt.get_status(rusqlite::StatementStatus::RePrepare), 0);
}

#[test]
fn wave6_pruned_and_prefix_indexes_never_scan_tables() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), crate::StoreOptions::default()).unwrap();
    store
        .read(|conn| {
            let checks = [
                (
                    "overdue_give_up",
                    "SELECT j.job_id FROM jobs j
                         WHERE j.state = 'queued' AND NOT j.isolated
                           AND j.give_up_at_ms <= ?1 ORDER BY j.give_up_at_ms LIMIT 16",
                    "idx_jobs_give_up",
                ),
                (
                    "overdue_deadline",
                    "SELECT j.job_id FROM jobs j
                         WHERE j.state = 'queued' AND NOT j.isolated
                           AND j.deadline_ms <= ?1 AND j.give_up_at_ms > ?1
                         ORDER BY j.deadline_ms LIMIT 16",
                    "idx_jobs_deadline",
                ),
                (
                    "active_leases",
                    "SELECT COUNT(*) FROM job_leases
                         WHERE worker_id = ?1 AND released_at_ms IS NULL
                           AND lease_state <> 'submitted' AND expires_at_ms > ?2",
                    "idx_leases_worker_active",
                ),
                (
                    "payload_refcheck",
                    "SELECT EXISTS (SELECT 1 FROM jobs
                                        WHERE SUBSTR(payload_sha256, 1, 16) = SUBSTR(?1, 1, 16)
                                          AND payload_sha256 = ?1)",
                    "idx_jobs_payload_p16",
                ),
                (
                    "canary_content",
                    "SELECT EXISTS (SELECT 1 FROM jobs
                                        WHERE SUBSTR(content_sha256, 1, 16) = SUBSTR(?1, 1, 16)
                                          AND content_sha256 = ?1)",
                    "idx_jobs_content_p16",
                ),
            ];
            for (name, sql, expected_index) in checks {
                let qp = plan(conn, sql);
                assert!(
                    qp.contains(expected_index),
                    "{name}: expected {expected_index}, got:\n{qp}"
                );
                assert!(
                    !qp.contains("SCAN jobs"),
                    "{name}: unexpected SCAN jobs:\n{qp}"
                );
                assert!(
                    !qp.contains("SCAN job_leases"),
                    "{name}: unexpected SCAN job_leases:\n{qp}"
                );
                assert!(
                    !qp.contains("TEMP B-TREE"),
                    "{name}: unexpected TEMP B-TREE:\n{qp}"
                );
            }
            Ok(())
        })
        .unwrap();
}

#[test]
fn wave7_prune_idle_and_dag_checks_use_indexes() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path(), crate::StoreOptions::default()).unwrap();
    store
        .read(|conn| {
            let idle_qp = plan(
                conn,
                "SELECT EXISTS (
                         SELECT 1 FROM jobs
                         WHERE state IN ('completed', 'exhausted') AND updated_at_ms < ?1
                     )",
            );
            assert!(idle_qp.contains("idx_jobs_settled"), "{idle_qp}");
            assert!(!idle_qp.contains("SCAN jobs"), "{idle_qp}");
            assert!(!idle_qp.contains("TEMP B-TREE"), "{idle_qp}");

            let dag_qp = plan(conn, "SELECT EXISTS (SELECT 1 FROM dag_sources)");
            assert!(dag_qp.contains("dag_sources"), "{dag_qp}");
            assert!(!dag_qp.contains("TEMP B-TREE"), "{dag_qp}");
            Ok(())
        })
        .unwrap();
    store.optimize().unwrap();
}
