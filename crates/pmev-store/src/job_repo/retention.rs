//! Settled job pruning and payload garbage collection.

use super::queries::texts;
use crate::convert::int;
use crate::db::{Durability, Store};
use crate::error::Result;
use rusqlite::params;

/// Max digests verified and unlinked per exclusive payload-stripe hold. Bounds per-stripe
/// critical section time even during a large startup `sweep_payloads()`.
const PAYLOAD_REMOVE_CHUNK: usize = 16;
/// Max digests pre-filtered per lock-free reader snapshot so a large startup sweep never
/// trips the 2 s reader snapshot timeout or pins WAL reclamation.
const PAYLOAD_PREFILTER_CHUNK: usize = 1_024;
const PAYLOAD_REFERENCED_SQL: &str = "SELECT EXISTS (SELECT 1 FROM jobs
                                WHERE SUBSTR(payload_sha256, 1, 16) = SUBSTR(?1, 1, 16)
                                  AND payload_sha256 = ?1)
                     OR EXISTS (SELECT 1 FROM dag_sources WHERE source_sha256 = ?1)";

impl Store {
    /// Delete jobs settled before `before_ms`, oldest first, at most `limit`, with
    /// their leases, receipts and unshared payloads. Nothing is ever deleted unless
    /// this is called: the host treats an unknown request as a permanent failure.
    pub fn prune_settled(&self, before_ms: u64, limit: u32) -> Result<Vec<(String, String)>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let before = int(before_ms)?;
        // Idle fast-path: probe `idx_jobs_settled` on a reader connection before
        // enqueueing a writer transaction or touching any payload lock stripe.
        let has_due: bool = self.read_single(|conn| {
            Ok(conn
                .prepare_cached(
                    "SELECT EXISTS (
                         SELECT 1 FROM jobs
                         WHERE state IN ('completed', 'exhausted') AND updated_at_ms < ?1
                     )",
                )?
                .query_row([before], |r| r.get(0))?)
        })?;
        if !has_due {
            return Ok(Vec::new());
        }
        let (pruned, files) = self.write(Durability::Normal, move |conn, _| {
            let rows: Vec<(i64, String, String, String)> = conn
                .prepare_cached(
                    "SELECT job_id, lane_id, request_id, payload_sha256 FROM jobs
                     WHERE state IN ('completed', 'exhausted') AND updated_at_ms < ?1
                     ORDER BY updated_at_ms, job_id LIMIT ?2",
                )?
                .query_map(params![before, limit], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                })?
                .collect::<rusqlite::Result<_>>()?;
            if rows.is_empty() {
                return Ok((rows, Vec::new()));
            }
            // Most deployments have zero DAG rows; checking once avoids `limit` wasted
            // `dag_sources` lookups inside the single writer thread.
            let has_dags: bool = conn
                .prepare_cached("SELECT EXISTS (SELECT 1 FROM dag_sources)")?
                .query_row([], |r| r.get(0))?;
            if has_dags {
                crate::dag_repo::ensure_dag_storage(conn)?;
            }
            let mut files = Vec::with_capacity(rows.len());
            for row in &rows {
                files.push(row.3.clone());
                if has_dags {
                    // Pruning may run before the first upgraded driver starts.
                    // The FK detaches this row on delete, preserving the GC intent.
                    conn.prepare_cached(
                        "INSERT OR IGNORE INTO dag_artifacts(generation, job_id, lane_id, request_id, legacy)
                         SELECT job_id, job_id, ?2, ?3, 1 FROM dags WHERE job_id = ?1",
                    )?.execute(params![row.0, row.1, row.2])?;
                    files.extend(texts(
                        conn,
                        "SELECT source_sha256 FROM dag_sources WHERE job_id = ?1",
                        [row.0],
                    )?);
                }
                super::resource::prune(conn, row.0)?;
                conn.prepare_cached("DELETE FROM jobs WHERE job_id = ?1")?
                    .execute([row.0])?;
            }
            Ok((rows, files))
        })?;
        if !files.is_empty() {
            self.remove_unused_payloads(files)?;
        }
        Ok(pruned.into_iter().map(|row| (row.1, row.2)).collect())
    }

    /// Ask SQLite to refresh query-planner statistics for tables whose shape changed
    /// significantly (for example, after a retention prune drain cycle). Fast (~1-6 ms)
    /// and safe to run online under `Durability::Normal`.
    pub fn optimize(&self) -> Result<()> {
        self.write(Durability::Normal, |conn, _| {
            conn.execute_batch("PRAGMA optimize")?;
            Ok(())
        })
    }

    /// Remove payload and DAG source files no job refers to, left behind by a crash between writing
    /// the file and committing the job. Returns how many were removed.
    pub fn sweep_payloads(&self) -> Result<usize> {
        self.remove_unused_payloads(self.inner.payloads.list()?)
    }

    pub(crate) fn remove_unused_payloads(&self, mut digests: Vec<String>) -> Result<usize> {
        if digests.is_empty() {
            return Ok(0);
        }
        digests.sort_unstable();
        digests.dedup();

        // Pre-filter still-referenced digests lock-free in bounded reader snapshots so
        // shared payloads never contend on exclusive payload stripes.
        let mut by_stripe: [Vec<String>; crate::payload::STRIPE_COUNT] =
            std::array::from_fn(|_| Vec::new());
        for batch in digests.chunks(PAYLOAD_PREFILTER_CHUNK) {
            let unreferenced = self.read(|conn| {
                let mut stmt = conn.prepare_cached(PAYLOAD_REFERENCED_SQL)?;
                let mut keep = Vec::new();
                for (idx, sha256) in batch.iter().enumerate() {
                    if !stmt.query_row([sha256], |r| r.get::<_, bool>(0))? {
                        keep.push(idx);
                    }
                }
                Ok(keep)
            })?;
            for idx in unreferenced {
                let sha256 = &batch[idx];
                by_stripe[crate::payload::PayloadStore::stripe_index(sha256)].push(sha256.clone());
            }
        }

        // Re-verify and unlink one stripe at a time in micro-chunks of `PAYLOAD_REMOVE_CHUNK`,
        // dropping the SQLite reader snapshot before filesystem `unlink` so file deletion
        // never pins WAL reclamation while the exclusive stripe lock still prevents races
        // with concurrent `enqueue_prepared` / `enqueue_rejected` / `insert_canary`.
        let mut removed = 0;
        for (stripe, stripe_digests) in by_stripe.into_iter().enumerate() {
            for chunk in stripe_digests.chunks(PAYLOAD_REMOVE_CHUNK) {
                let _held = self.inner.payloads.hold_exclusive_stripe(stripe);
                let dead_indices = self.read(|conn| {
                    let mut stmt = conn.prepare_cached(PAYLOAD_REFERENCED_SQL)?;
                    let mut dead = Vec::new();
                    for (idx, sha256) in chunk.iter().enumerate() {
                        if !stmt.query_row([sha256], |r| r.get::<_, bool>(0))? {
                            dead.push(idx);
                        }
                    }
                    Ok(dead)
                })?;
                for idx in dead_indices {
                    self.inner.payloads.remove(&chunk[idx])?;
                    removed += 1;
                }
            }
        }
        Ok(removed)
    }
}
