use crate::{Result, StoreError};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior};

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
    // Opening an older rollback-journal database would otherwise rewrite its
    // header before rejecting a damaged extension. WAL stores are checked
    // under the migration transaction below.
    if matches!(version, 7 | 8) {
        let mode: String = conn.pragma_query_value(None, "journal_mode", |r| r.get(0))?;
        if mode != "wal" {
            validate_schema(conn, version == LEGACY_BACKOFF_VERSION)?;
        }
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

// Only this exact, pre-versioned prototype can be upgraded. Its trigger
// removed blocks along with qualifications. Never infer a lost restriction
// or a current qualification from a missing record.
pub(super) const LEGACY_DRAFT: &str = "CREATE TABLE IF NOT EXISTS draft_progress (
            worker_id TEXT PRIMARY KEY REFERENCES workers(worker_id) ON DELETE CASCADE,
            scope TEXT NOT NULL,
            passed INTEGER NOT NULL CHECK(passed >= 0),
            failed INTEGER NOT NULL CHECK(failed >= 0),
            positive INTEGER NOT NULL CHECK(positive >= 0),
            missed INTEGER NOT NULL CHECK(missed >= 0),
            updated_ms INTEGER NOT NULL CHECK(updated_ms >= 0),
            ready INTEGER NOT NULL CHECK(ready IN (0, 1)),
            blocked INTEGER NOT NULL CHECK(blocked IN (0, 1)),
            consecutive_failures INTEGER NOT NULL CHECK(consecutive_failures >= 0),
            cooldown_until_ms INTEGER NOT NULL CHECK(cooldown_until_ms >= 0)
         ) STRICT, WITHOUT ROWID;
         CREATE INDEX IF NOT EXISTS idx_draft_blocked ON draft_progress(worker_id) WHERE blocked = 1;
         CREATE TRIGGER IF NOT EXISTS clear_quarantined_draft_progress
         AFTER UPDATE OF trust_state ON workers WHEN NEW.trust_state = 'quarantined'
         BEGIN
            DELETE FROM draft_progress WHERE worker_id = NEW.worker_id;
         END;";

const ARCHIVE_DRAFT: &str = "DROP TRIGGER clear_quarantined_draft_progress;
    DROP INDEX idx_draft_blocked;
    ALTER TABLE draft_progress RENAME TO draft_progress_legacy;";

// Compare SQLite's stored DDL against the shipped migrations, including constraints,
// expression indexes and predicates. Ignore SQLite-owned objects such as sqlite_stat1.
struct Extensions {
    claim_profile: bool,
    upgrade_draft: bool,
}

fn validate_schema(conn: &Connection, legacy: bool) -> Result<Extensions> {
    fn schema(db: &Connection) -> rusqlite::Result<Vec<String>> {
        let mut stmt = db.prepare(
            "SELECT sql FROM main.sqlite_schema WHERE name NOT GLOB 'sqlite_*' ORDER BY type, name",
        )?;
        // A Windows checkout can embed CRLF in the shipped SQL files.
        let rows = stmt.query_map([], |r| Ok(r.get::<_, String>(0)?.replace("\r\n", "\n")))?;
        rows.collect()
    }

    let mut expected = Connection::open_in_memory()?;
    for sql in MIGRATIONS {
        expected.execute_batch(sql)?;
    }
    let claim_profile: bool = conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM pragma_table_info('job_leases')
         WHERE name = 'claim_resource_profile')",
        [],
        |r| r.get(0),
    )?;
    if claim_profile {
        expected.execute_batch(ADD_CLAIM_PROFILE)?;
        expected.execute_batch(CLAIM_HISTORY_INDEX)?;
    }
    if legacy {
        expected.execute_batch(include_str!("../008_resource_backoff.sql"))?;
    }
    // A rollback preserves each optional v7 extension independently. Use
    // presence only to choose the expected schema. Still compare every DDL
    // statement, including indexes, constraints and predicates.
    if conn.table_exists(None, "dag_artifacts")? {
        crate::dag_repo::ensure_dag_storage(&expected)?;
    }
    if conn.table_exists(None, "uptime_cursor")? {
        crate::uptime::initialize(&mut expected, 0)?;
    }
    let formal = conn.table_exists(None, "formal_permits")?;
    if formal {
        crate::formal_repo::ensure_storage(&expected)?;
    }
    if conn.table_exists(None, "admission_orders")? {
        crate::admission::ensure_storage(&expected)?;
    }
    let current = conn.table_exists(None, "draft_restrictions")?;
    let upgrade_draft = !current && conn.table_exists(None, "draft_progress")?;
    if upgrade_draft {
        expected.execute_batch(LEGACY_DRAFT)?;
    }
    let archived = conn.table_exists(None, "draft_progress_legacy")?;
    if current {
        if archived {
            expected.execute_batch(LEGACY_DRAFT)?;
            expected.execute_batch(ARCHIVE_DRAFT)?;
        }
        crate::canary_repo::ensure_draft_storage(&expected)?;
    }
    let unrecognized = || {
        StoreError::DatabaseCorrupt(if legacy {
            "unrecognized schema 8".into()
        } else {
            "unrecognized schema 7".into()
        })
    };
    if schema(conn)? != schema(&expected)? {
        return Err(unrecognized());
    }
    let marker = |db: &Connection, key: &str| {
        db.query_row("SELECT value FROM meta WHERE key = ?1", [key], |r| {
            r.get::<_, i64>(0)
        })
        .optional()
    };
    for key in [
        "draft_extension_version",
        "admission_extension_version",
        "formal_extension_version",
    ] {
        if marker(conn, key)? != marker(&expected, key)? {
            return Err(unrecognized());
        }
    }
    if formal {
        crate::formal_repo::validate(conn)?;
    }
    validate_draft_records(conn, current, upgrade_draft, archived)?;
    if legacy
        && claim_profile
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
    Ok(Extensions {
        claim_profile,
        upgrade_draft,
    })
}

// The prototype's SQLite counters were only constrained to be nonnegative.
// Reject unrepresentable data before importing anything or accepting work.
fn validate_draft_records(
    conn: &Connection,
    current: bool,
    prototype: bool,
    archived: bool,
) -> Result<()> {
    let invalid = || StoreError::DatabaseCorrupt("invalid draft records".into());
    let exists = |sql: &str| conn.query_row(sql, [], |r| r.get::<_, bool>(0));
    if (current || prototype)
        && exists(
            "SELECT EXISTS(SELECT 1 FROM pragma_foreign_key_check('draft_progress'))
                 OR EXISTS(SELECT 1 FROM draft_progress WHERE passed NOT BETWEEN 0 AND 4294967295
                               OR positive NOT BETWEEN 0 AND 4294967295)",
        )?
    {
        return Err(invalid());
    }
    if current && exists(
        "SELECT EXISTS(SELECT 1 FROM pragma_foreign_key_check('draft_restrictions'))
             OR EXISTS(SELECT 1 FROM draft_restrictions WHERE jobs_remaining NOT BETWEEN 0 AND 4294967295)"
    )? {
        return Err(invalid());
    }
    if current || prototype {
        let table = if current {
            "draft_restrictions"
        } else {
            "draft_progress"
        };
        if exists(&format!(
            "SELECT EXISTS(SELECT 1 FROM {table} WHERE failed NOT BETWEEN 0 AND 4294967295
                OR missed NOT BETWEEN 0 AND 4294967295
                OR consecutive_failures NOT BETWEEN 0 AND 4294967295)"
        ))? {
            return Err(invalid());
        }
    }
    let imported: Option<i64> = conn
        .query_row(
            "SELECT value FROM meta WHERE key = 'draft_imported_rows'",
            [],
            |r| r.get(0),
        )
        .optional()?;
    if archived != imported.is_some() {
        return Err(invalid());
    }
    if let Some(imported) = imported {
        // An old block has no automatic expiry. Clearing one requires an
        // explicit reviewed reversal, which this version does not support.
        let complete: bool = conn.query_row(
            "SELECT (SELECT COUNT(*) FROM draft_progress_legacy) = ?1
                AND NOT EXISTS(SELECT 1 FROM draft_progress_legacy old
                    LEFT JOIN draft_restrictions r USING(worker_id)
                    WHERE r.worker_id IS NULL OR (old.blocked AND NOT r.blocked))",
            [imported],
            |r| r.get(0),
        )?;
        if !complete {
            return Err(invalid());
        }
    }
    Ok(())
}

// The prototype did not bind a client version to its assessments. Preserve
// its history for inspection and carry restrictions forward, but require new
// evidence. A failed import rolls back both the extension and any 008 merge.
fn upgrade_draft_storage(conn: &Connection) -> Result<()> {
    conn.execute_batch(ARCHIVE_DRAFT)?;
    crate::canary_repo::ensure_draft_storage(conn)?;
    let inserted = conn.execute(
        "INSERT INTO draft_restrictions
         (worker_id, blocked, failed, missed, consecutive_failures, cooldown_until_ms,
          retest_due_ms, retest_positive_pending, retest_negative_pending, jobs_remaining)
         SELECT worker_id, blocked, failed, missed, consecutive_failures, cooldown_until_ms,
                0, 0, 0, 0 FROM draft_progress_legacy",
        [],
    )?;
    let source: i64 = conn.query_row("SELECT COUNT(*) FROM draft_progress_legacy", [], |r| {
        r.get(0)
    })?;
    if i64::try_from(inserted) != Ok(source) {
        return Err(StoreError::DatabaseCorrupt(
            "incomplete draft migration".into(),
        ));
    }
    conn.execute(
        "INSERT INTO meta VALUES ('draft_imported_rows', ?1)",
        [source],
    )?;
    Ok(())
}

// v0.4.0 inserts leases by column name, leaving the claim snapshot NULL (no evidence).
// Use distinct names so a rollback to a dev binary can still run its original 008.
fn ensure_resource_backoff(conn: &mut Connection, legacy: bool) -> Result<()> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let extensions = validate_schema(&tx, legacy)?;
    if legacy {
        tx.execute_batch("DROP INDEX idx_jobs_resource_history")?;
        if extensions.claim_profile {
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
    } else if !extensions.claim_profile {
        tx.execute_batch(ADD_CLAIM_PROFILE)?;
    }
    tx.execute_batch(CLAIM_HISTORY_INDEX)?;
    if extensions.upgrade_draft {
        upgrade_draft_storage(&tx)?;
    }
    // Older writers could leave drafts on a blocked member's other devices.
    // The cleanup clamps this clock to the last activity of each affected job.
    let now = tx.query_row(
        "SELECT CAST(unixepoch('subsec') * 1000 AS INTEGER)",
        [],
        |r| r.get(0),
    )?;
    crate::job_repo::reclaim_blocked_drafts(&tx, None, now)?;
    tx.commit()?;
    Ok(())
}
