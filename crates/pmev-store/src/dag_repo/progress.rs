//! Enqueue DAGs, load their sources and track progress across restarts.

use super::{ensure_dag_storage, find_dag, unsettled, DagRecord, NewDag, DAG_CAPABILITY};
use crate::{
    convert::{check, int, parse_enum, uint},
    db::{Durability, Store},
    error::{Result, StoreError},
    job_repo::prepare_job,
    payload::sha256_hex,
};
use pmev_contract::pm_v1::{is_valid_sha256_hex, EnqueueAck};
use rusqlite::{params, Connection, OptionalExtension};
use std::collections::BTreeMap;

/// 64 user modules + 1 Host `PmSeal.Anchor` seal root module.
const MAX_SOURCES: usize = 64 + 1;
const MAX_SOURCE_BYTES: usize = 4 * 1024 * 1024;
/// 16 MiB user sources + 64 KiB Host `PmSeal.Anchor` seal headroom.
const MAX_SOURCES_BYTES: usize = 16 * 1024 * 1024 + 64 * 1024;
const MAX_PROGRESS_BYTES: usize = 2 * 1024 * 1024;

fn check_progress(progress: &str) -> Result<()> {
    check(progress.len() <= MAX_PROGRESS_BYTES, "progress too large")
}

impl Store {
    /// Add a DAG with all its sources. As for `enqueue`, an equal one answers
    /// `Replayed` and keeps its progress; other sources or another payload are a
    /// `RequestConflict`.
    pub fn enqueue_dag(&self, new: NewDag, now_ms: u64) -> Result<EnqueueAck> {
        let NewDag {
            job,
            sources,
            progress,
        } = new;
        check(
            job.payload.request.capability == DAG_CAPABILITY && job.schedule.canary_kind.is_none(),
            "not a DAG",
        )?;
        check_progress(&progress)?;
        check(
            (1..=MAX_SOURCES).contains(&sources.len())
                && sources.iter().all(|s| s.len() <= MAX_SOURCE_BYTES)
                && sources.iter().map(String::len).sum::<usize>() <= MAX_SOURCES_BYTES,
            "too many or too large sources",
        )?;
        let (lane_id, request_id) = (job.lane_id.clone(), job.payload.request.request_id.clone());
        let mut files: BTreeMap<String, Vec<u8>> = sources
            .into_iter()
            .map(|source| (sha256_hex(source.as_bytes()), source.into_bytes()))
            .collect();
        let digests: Vec<String> = files.keys().cloned().collect();
        let (job, bytes) = prepare_job(job)?;
        files.insert(job.sha256.clone(), bytes);
        let files: Vec<_> = files.into_iter().collect();
        let added = digests.clone();
        let also = move |conn: &Connection, job_id: i64| {
            conn.prepare_cached(
                "INSERT INTO dags (job_id, revision, progress) VALUES (?1, 1, ?2)",
            )?
            .execute(params![job_id, progress])?;
            ensure_dag_storage(conn)?;
            conn.prepare_cached(
                "INSERT INTO dag_artifacts(generation, job_id, lane_id, request_id)
                 SELECT job_id, job_id, lane_id, request_id FROM jobs WHERE job_id = ?1",
            )?
            .execute([job_id])?;
            for sha256 in &added {
                conn.prepare_cached(
                    "INSERT INTO dag_sources (job_id, source_sha256) VALUES (?1, ?2)",
                )?
                .execute(params![job_id, sha256])?;
            }
            Ok(())
        };
        let ack = self.enqueue_prepared(job, &files, also, int(now_ms)?)?;
        let known = self.read(|conn| {
            let (job_id, _) = find_dag(conn, &lane_id, &request_id)?;
            Ok(conn
                .prepare_cached(
                    "SELECT source_sha256 FROM dag_sources WHERE job_id = ?1 ORDER BY source_sha256",
                )?
                .query_map([job_id], |r| r.get(0))?
                .collect::<rusqlite::Result<Vec<String>>>()?)
        })?;
        if known != digests {
            return Err(StoreError::RequestConflict);
        }
        Ok(ack)
    }

    /// One of the sources given with this DAG.
    pub fn dag_source(&self, lane_id: &str, request_id: &str, sha256: &str) -> Result<String> {
        check(is_valid_sha256_hex(sha256), "invalid sha256")?;
        self.read(|conn| {
            let (job_id, _) = find_dag(conn, lane_id, request_id)?;
            let known: bool = conn
                .prepare_cached(
                    "SELECT EXISTS (SELECT 1 FROM dag_sources WHERE job_id = ?1 AND source_sha256 = ?2)",
                )?
                .query_row(params![job_id, sha256], |r| r.get(0))?;
            check(known, "the DAG has no such source")
        })?;
        String::from_utf8(self.inner.payloads.load(sha256)?)
            .map_err(|_| StoreError::Corrupt("stored source is not text".into()))
    }

    pub fn dag(&self, lane_id: &str, request_id: &str) -> Result<Option<DagRecord>> {
        let found = self.read(|conn| {
            Ok(conn
                .prepare_cached(
                    "SELECT payload_sha256, progress, revision, state FROM dags JOIN jobs USING (job_id)
                     WHERE lane_id = ?1 AND request_id = ?2",
                )?
                .query_row([lane_id, request_id], |r| {
                    let state: String = r.get(3)?;
                    Ok((r.get::<_, String>(0)?, r.get(1)?, r.get(2)?, state))
                })
                .optional()?)
        })?;
        let Some((sha256, progress, revision, state)) = found else {
            return Ok(None);
        };
        Ok(Some(DagRecord {
            payload: self.parse_payload(&sha256)?,
            progress,
            revision: uint(revision),
            state: parse_enum(state)?,
        }))
    }

    /// Replace the progress read at `expected_revision`, synced to disk. Returns the new
    /// revision; `RevisionConflict` means it changed in between. A settled DAG answers
    /// `AlreadySettled`.
    pub fn save_dag(
        &self,
        lane_id: &str,
        request_id: &str,
        expected_revision: u64,
        progress: String,
        now_ms: u64,
    ) -> Result<u64> {
        check_progress(&progress)?;
        let (expected, now) = (int(expected_revision)?, int(now_ms)?);
        let (lane_id, request_id) = (lane_id.to_owned(), request_id.to_owned());
        self.write(Durability::Full, move |conn, _| {
            let (job_id, state) = find_dag(conn, &lane_id, &request_id)?;
            unsettled(state)?;
            let revision: Option<i64> = conn
                .prepare_cached(
                    "UPDATE dags SET progress = ?3, revision = revision + 1
                     WHERE job_id = ?1 AND revision = ?2 RETURNING revision",
                )?
                .query_row(params![job_id, expected, progress], |r| r.get(0))
                .optional()?;
            let revision = revision.ok_or(StoreError::RevisionConflict)?;
            conn.prepare_cached("UPDATE jobs SET updated_at_ms = ?2 WHERE job_id = ?1")?
                .execute([job_id, now])?;
            Ok(uint(revision))
        })
    }

    /// Request IDs of the DAGs not settled yet, oldest first. Resume these after a
    /// restart.
    pub fn open_dags(&self, lane_id: &str, limit: u32) -> Result<Vec<String>> {
        self.open_dags_after(lane_id, None, limit)
    }

    /// Paginated cursor listing of unsettled DAG request IDs, ordered by `job_id`.
    /// Prevents head-of-line starvation when more than `limit` DAGs are open (Audit MEDIUM #11).
    pub fn open_dags_after(
        &self,
        lane_id: &str,
        after_request_id: Option<&str>,
        limit: u32,
    ) -> Result<Vec<String>> {
        self.read(|conn| {
            let after_job_id: i64 = match after_request_id {
                Some(req_id) => conn
                    .prepare_cached(
                        "SELECT job_id FROM jobs WHERE lane_id = ?1 AND request_id = ?2",
                    )?
                    .query_row(params![lane_id, req_id], |r| r.get(0))
                    .optional()?
                    .unwrap_or(0),
                None => 0,
            };
            Ok(conn
                .prepare_cached(
                    "SELECT request_id FROM dags JOIN jobs USING (job_id)
                     WHERE lane_id = ?1
                       AND job_id > ?2
                       AND state NOT IN ('completed', 'exhausted')
                     ORDER BY job_id LIMIT ?3",
                )?
                .query_map(params![lane_id, after_job_id, limit], |r| r.get(0))?
                .collect::<rusqlite::Result<_>>()?)
        })
    }
}
