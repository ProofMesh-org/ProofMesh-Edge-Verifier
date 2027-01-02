//! Track continuity, not a synthetic UTC. A signed definitive verdict starts
//! a new streak. Its AUTOINCREMENT job ID is an opaque token, not a timestamp
//! or an ordering key. Membership and the receipt commit or roll back together.

use crate::error::Result;
use rusqlite::{params, Connection};

/// The key contains exactly the D66 scope, without the offer, build or budget.
/// JSON gives the fields unambiguous boundaries, including empty values.
const KEY: &str = concat!(
    "SELECT ",
    include_str!("../resource_key.sql"),
    " FROM jobs j WHERE j.job_id = ?1"
);

pub(super) fn record(conn: &Connection, job: i64, definitive: bool) -> Result<()> {
    let key: String = conn.prepare_cached(KEY)?.query_row([job], |r| r.get(0))?;
    if definitive {
        // A negative token means no subsequent resource limit. In particular,
        // all-pass workloads never scan the history of the same content.
        conn.prepare_cached(
            "INSERT INTO meta(key, value) VALUES (?1, -?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        )?
        .execute(params![key, job])?;
    } else {
        // No token yet: keep eligible pre-upgrade runs in the same streak (0).
        conn.prepare_cached("UPDATE meta SET value = -value WHERE key = ?1 AND value < 0")?
            .execute([&key])?;
        conn.prepare_cached(
            "INSERT INTO meta(key, value) VALUES ('resource_streak:' || ?1,
                coalesce((SELECT value FROM meta WHERE key = ?2), 0))",
        )?
        .execute(params![job, key])?;
    }
    Ok(())
}

pub(super) fn prune(conn: &Connection, job: i64) -> Result<()> {
    conn.prepare_cached("DELETE FROM meta WHERE key = 'resource_streak:' || ?1")?
        .execute([job])?;
    // The token must outlive its original job if older runs remain. Otherwise
    // pruning in UTC order after a rollback could resurrect a broken streak.
    static PRUNE: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
        format!(
            "DELETE FROM meta WHERE key = (
            SELECT {key} FROM jobs j WHERE j.job_id = ?1 AND NOT EXISTS (
                SELECT 1 FROM jobs h INDEXED BY idx_jobs_claim_resource_history
                WHERE {scope} AND h.job_id <> j.job_id
            )
        )",
            key = include_str!("../resource_key.sql"),
            scope = include_str!("../resource_scope.sql"),
        )
    });
    conn.prepare_cached(&PRUNE)?.execute([job])?;
    Ok(())
}
