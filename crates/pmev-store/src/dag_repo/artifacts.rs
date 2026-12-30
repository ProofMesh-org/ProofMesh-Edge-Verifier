//! Storage generations, legacy directories and garbage collection.

use crate::{
    convert::{int, uint},
    db::{Durability, Store},
    error::{Result, StoreError},
};
use rusqlite::{params, Connection, OptionalExtension};

// Optional DAG storage, installed transactionally on first use. The parent
// job ID is AUTOINCREMENT. Its deletion detaches the directory for GC, but
// removes the reverse bindings immediately, in the very same transaction.
pub(crate) fn ensure_dag_storage(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS dag_artifacts (
            generation INTEGER PRIMARY KEY,
            job_id INTEGER UNIQUE REFERENCES dags(job_id) ON DELETE SET NULL,
            lane_id TEXT NOT NULL,
            request_id TEXT NOT NULL,
            legacy INTEGER NOT NULL DEFAULT 0
         ) STRICT;
         CREATE INDEX IF NOT EXISTS dag_retired ON dag_artifacts(lane_id, generation)
            WHERE job_id IS NULL;
         CREATE TABLE IF NOT EXISTS dag_dispatch (
            job_id INTEGER NOT NULL REFERENCES dags(job_id) ON DELETE CASCADE,
            module_id TEXT NOT NULL,
            binding BLOB NOT NULL,
            PRIMARY KEY(job_id, module_id)
         ) STRICT, WITHOUT ROWID;
         CREATE INDEX IF NOT EXISTS dag_reverse ON dag_dispatch(module_id);",
    )?;
    Ok(())
}

impl Store {
    /// Adopt pre-generation directories only for DAGs already present at upgrade.
    pub fn prepare_dag_storage(&self) -> Result<()> {
        self.write(Durability::Full, |conn, _| {
            ensure_dag_storage(conn)?;
            conn.execute(
                "INSERT OR IGNORE INTO dag_artifacts(generation, job_id, lane_id, request_id, legacy)
                 SELECT job_id, job_id, lane_id, request_id, 1 FROM dags JOIN jobs USING(job_id)",
                [],
            )?;
            Ok(())
        })
    }

    /// Only these requests can own unsuffixed directories. Older versions
    /// did not record cleanup intent when deleting a DAG.
    pub fn legacy_dag_requests(&self, lane: &str) -> Result<Vec<String>> {
        self.read_single(|conn| {
            Ok(conn
                .prepare_cached(
                    "SELECT request_id FROM dag_artifacts WHERE lane_id = ?1 AND legacy = 1",
                )?
                .query_map([lane], |r| r.get(0))?
                .collect::<rusqlite::Result<_>>()?)
        })
    }

    /// None denotes the original unsuffixed layout, never a filesystem fallback.
    pub fn dag_generation(&self, lane: &str, parent: &str) -> Result<Option<u64>> {
        self.read_single(|conn| {
            let found = conn
                .prepare_cached(
                    "SELECT generation, legacy FROM dag_artifacts JOIN jobs USING(job_id)
                 WHERE jobs.lane_id = ?1 AND jobs.request_id = ?2",
                )?
                .query_row([lane, parent], |r| Ok((r.get(0)?, r.get::<_, bool>(1)?)))
                .optional()?;
            let (id, legacy) = found.ok_or(StoreError::UnknownJob)?;
            Ok((!legacy).then(|| uint(id)))
        })
    }

    /// Page through detached generations, including interrupted deletions.
    pub fn retired_dags(
        &self,
        lane: &str,
        after: u64,
        limit: u32,
    ) -> Result<Vec<(u64, String, bool)>> {
        self.read(|conn| {
            Ok(conn
                .prepare_cached(
                    "SELECT generation, request_id, legacy FROM dag_artifacts
                 WHERE job_id IS NULL AND lane_id = ?1 AND generation > ?2
                 ORDER BY generation LIMIT ?3",
                )?
                .query_map(params![lane, int(after)?, limit], |r| {
                    Ok((uint(r.get(0)?), r.get(1)?, r.get(2)?))
                })?
                .collect::<rusqlite::Result<_>>()?)
        })
    }

    pub fn forget_retired_dag(&self, generation: u64) -> Result<()> {
        self.write(Durability::Normal, move |conn, _| {
            conn.prepare_cached(
                "DELETE FROM dag_artifacts WHERE generation = ?1 AND job_id IS NULL",
            )?
            .execute([int(generation)?])?;
            Ok(())
        })
    }
}
