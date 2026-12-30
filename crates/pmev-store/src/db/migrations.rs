use crate::{Result, StoreError};
use rusqlite::{Connection, TransactionBehavior};

/// "PMEV", so a foreign database is never migrated by accident.
pub(super) const APPLICATION_ID: i64 = 0x504d_4556;
/// `MIGRATIONS[n]` upgrades `user_version` n to n + 1.
pub(super) const MIGRATIONS: &[&str] = &[
    include_str!("../schema.sql"),
    include_str!("../002_pending_verifications.sql"),
    include_str!("../003_timeout_fairness.sql"),
    include_str!("../004_timeout_fairness_v2.sql"),
    include_str!("../005_anti_forged_cert_flood.sql"),
    include_str!("../006_index_pruning.sql"),
    include_str!("../007_worker_client_version.sql"),
];
// 008 shipped on dev. Reserve its number even though new stores stay readable by v0.4.0.
const LEGACY_BACKOFF_VERSION: i64 = 8;

pub(super) fn pragma_i64(conn: &Connection, name: &str) -> Result<i64> {
    Ok(conn.pragma_query_value(None, name, |row| row.get(0))?)
}

pub(super) fn check_identity(conn: &Connection) -> Result<()> {
    let version = pragma_i64(conn, "user_version")?;
    let supported = LEGACY_BACKOFF_VERSION;
    if version > supported {
        return Err(StoreError::SchemaTooNew {
            found: version,
            supported,
        });
    }
    let tables: i64 = conn.query_row("SELECT COUNT(*) FROM sqlite_schema", [], |r| r.get(0))?;
    let ours = pragma_i64(conn, "application_id")? == APPLICATION_ID;
    if version < 0 || (tables > 0 && !ours) || (version == 0) != (tables == 0) {
        return Err(StoreError::DatabaseCorrupt(
            "not a pmev-store database".into(),
        ));
    }
    Ok(())
}

pub(crate) fn migrate(conn: &mut Connection) -> Result<()> {
    let version = pragma_i64(conn, "user_version")?;
    for (index, sql) in MIGRATIONS.iter().enumerate().skip(version as usize) {
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch(sql)?;
        tx.pragma_update(None, "application_id", APPLICATION_ID)?;
        tx.pragma_update(None, "user_version", index as i64 + 1)?;
        tx.commit()?;
    }
    ensure_resource_backoff(conn, version == LEGACY_BACKOFF_VERSION)
}

const ADD_CLAIM_PROFILE: &str = "ALTER TABLE job_leases ADD COLUMN claim_resource_profile BLOB";
const CLAIM_HISTORY_INDEX: &str = "CREATE INDEX IF NOT EXISTS idx_jobs_claim_resource_history
         ON jobs (SUBSTR(content_sha256, 1, 16), updated_at_ms DESC, job_id DESC)
         WHERE state = 'completed' AND canary_kind IS NULL
           AND (failure_class = 'resource_limit' OR outcome IN ('passed', 'failed'))";

// Compare SQLite's stored DDL against the shipped migrations, including constraints,
// expression indexes and predicates. Ignore SQLite-owned objects such as sqlite_stat1.
fn validate_schema_eight(conn: &Connection, mixed: bool) -> Result<()> {
    fn schema(db: &Connection) -> rusqlite::Result<Vec<String>> {
        let mut stmt = db.prepare(
            "SELECT sql FROM main.sqlite_schema WHERE name NOT GLOB 'sqlite_*' ORDER BY type, name",
        )?;
        let rows = stmt.query_map([], |r| r.get(0))?;
        rows.collect()
    }

    let mut expected = Connection::open_in_memory()?;
    for sql in MIGRATIONS {
        expected.execute_batch(sql)?;
    }
    if mixed {
        expected.execute_batch(ADD_CLAIM_PROFILE)?;
        expected.execute_batch(CLAIM_HISTORY_INDEX)?;
    }
    expected.execute_batch(include_str!("../008_resource_backoff.sql"))?;
    // A rollback preserves each optional v7 extension independently. Use
    // presence only to choose the expected schema. Still compare every DDL
    // statement, including indexes, constraints and predicates.
    if conn.table_exists(None, "dag_artifacts")? {
        crate::dag_repo::ensure_dag_storage(&expected)?;
    }
    if conn.table_exists(None, "uptime_cursor")? {
        crate::uptime::initialize(&mut expected, 0)?;
    }
    if schema(conn)? != schema(&expected)? {
        return Err(StoreError::DatabaseCorrupt("unrecognized schema 8".into()));
    }
    if mixed
        && conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM job_leases
             WHERE claim_resource_profile IS NOT NULL AND resource_profile IS NOT NULL
               AND claim_resource_profile != resource_profile)",
            [],
            |r| r.get::<_, bool>(0),
        )?
    {
        return Err(StoreError::DatabaseCorrupt(
            "conflicting schema 8 resource profiles".into(),
        ));
    }
    Ok(())
}

// v0.4.0 inserts leases by column name, leaving the claim snapshot NULL (no evidence).
// Use distinct names so a rollback to a dev binary can still run its original 008.
fn ensure_resource_backoff(conn: &mut Connection, legacy: bool) -> Result<()> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let installed: bool = tx.query_row(
        "SELECT EXISTS (SELECT 1 FROM pragma_table_info('job_leases')
         WHERE name = 'claim_resource_profile' AND type = 'BLOB' AND [notnull] = 0
           AND dflt_value IS NULL)",
        [],
        |r| r.get(0),
    )?;
    if legacy {
        validate_schema_eight(&tx, installed)?;
        tx.execute_batch("DROP INDEX idx_jobs_resource_history")?;
        if installed {
            // An intervening 008 binary wrote only its own leases. Keep both histories.
            tx.execute_batch(
                "UPDATE job_leases SET claim_resource_profile = resource_profile
                 WHERE resource_profile IS NOT NULL AND claim_resource_profile IS NULL;
                 ALTER TABLE job_leases DROP COLUMN resource_profile;",
            )?;
        } else {
            tx.execute_batch(
                "ALTER TABLE job_leases RENAME COLUMN resource_profile TO claim_resource_profile",
            )?;
        }
        tx.pragma_update(None, "user_version", MIGRATIONS.len() as i64)?;
    } else if !installed {
        tx.execute_batch(ADD_CLAIM_PROFILE)?;
    }
    tx.execute_batch(CLAIM_HISTORY_INDEX)?;
    tx.commit()?;
    Ok(())
}
