//! Source payloads and insertion of confirmed canaries.

use super::NewCanary;
use crate::{
    convert::{check, int},
    db::{Durability, Store},
    error::Result,
    job_repo::{insert_job, prepare_job},
    payload::MAX_PAYLOAD_BYTES,
};
use pmev_contract::pm_v1::{is_valid_identifier, LeanPayload, DRAFT_CAPABILITY};
use rusqlite::params;

/// The record repeats the source, so allow for it and some metadata.
const MAX_RECORD_BYTES: usize = 2 * MAX_PAYLOAD_BYTES;

impl Store {
    /// Skip an already known mutation before launching the expensive central checker.
    /// This is a hint only. `insert_canary` still enforces uniqueness in the transaction.
    pub fn canary_content_in_use(&self, content_sha256: &str) -> Result<bool> {
        self.read(|conn| {
            Ok(conn
                .prepare_cached(
                    "SELECT EXISTS (SELECT 1 FROM jobs
                       WHERE SUBSTR(content_sha256, 1, 16) = SUBSTR(?1, 1, 16)
                         AND content_sha256 = ?1)",
                )?
                .query_row([content_sha256], |r| r.get(0))?)
        })
    }

    /// Add a confirmed canary. Returns false, storing nothing, if its canary ID or
    /// content digest is in use anywhere, or its request ID in its lane.
    pub fn insert_canary(&self, new: NewCanary, now_ms: u64) -> Result<bool> {
        let NewCanary {
            canary_id,
            record,
            job,
        } = new;
        check(is_valid_identifier(&canary_id), "invalid canary_id")?;
        check(
            (1..=MAX_RECORD_BYTES).contains(&record.len()),
            "invalid canary record",
        )?;
        check(job.schedule.canary_kind.is_some(), "canary_kind is missing")?;
        let now = int(now_ms)?;
        let (job, bytes) = prepare_job(job)?;
        let _held = self.inner.payloads.hold_one(&job.sha256);
        self.inner.payloads.put(&job.sha256, &bytes)?;
        self.write(Durability::Normal, move |conn, ctx| {
            let taken: bool = conn
                .prepare_cached(
                    "SELECT EXISTS (SELECT 1 FROM canaries WHERE canary_id = ?1)
                         OR EXISTS (SELECT 1 FROM jobs
                                    WHERE SUBSTR(content_sha256, 1, 16) = SUBSTR(?2, 1, 16)
                                      AND content_sha256 = ?2)
                         OR EXISTS (SELECT 1 FROM jobs WHERE lane_id = ?3 AND request_id = ?4)",
                )?
                .query_row(
                    params![
                        canary_id,
                        job.request.content_sha256,
                        job.lane_id,
                        job.request.request_id
                    ],
                    |r| r.get(0),
                )?;
            if taken {
                return Ok(false);
            }
            let job_id = insert_job(conn, ctx, &job, now)?;
            conn.prepare_cached(
                "INSERT INTO canaries (canary_id, job_id, record) VALUES (?1, ?2, ?3)",
            )?
            .execute(params![canary_id, job_id, record])?;
            Ok(true)
        })
    }

    /// Payloads of signed real jobs that passed most recently, submitter included, to forge
    /// canaries from. Unreadable ones are skipped. Center only, in the background: it
    /// may walk through many settled jobs.
    pub fn canary_origins(
        &self,
        lane_id: &str,
        capability: &str,
        environment_id: &str,
        limit: u32,
    ) -> Result<Vec<LeanPayload>> {
        self.canary_origin_batch(lane_id, capability, environment_id, limit)
            .map(|(origins, _)| origins)
    }

    /// Return the formal origins and the number of unreadable payloads in the bounded
    /// sample. This distinguishes an empty draft pilot from damaged local storage.
    pub fn canary_origin_batch(
        &self,
        lane_id: &str,
        capability: &str,
        environment_id: &str,
        limit: u32,
    ) -> Result<(Vec<LeanPayload>, usize)> {
        if capability == DRAFT_CAPABILITY {
            return Ok((Vec::new(), 0));
        }
        // Keeps `prune_settled` from removing the files in between.
        let _held = self.inner.payloads.hold_all();
        let digests: Vec<String> = self.read(|conn| {
            let mut stmt = conn.prepare_cached(
                "SELECT payload_sha256 FROM jobs
                 WHERE state IN ('completed', 'exhausted') AND state = 'completed'
                   AND outcome = 'passed' AND canary_kind IS NULL AND lane_id = ?1
                   AND signed_payload IS NOT NULL AND signed_mac IS NOT NULL
                   AND capability = ?2 AND environment_id = ?3
                 ORDER BY updated_at_ms DESC, job_id DESC LIMIT ?4",
            )?;
            let rows = stmt.query_map(
                params![lane_id, capability, environment_id, limit.min(256)],
                |r| r.get(0),
            )?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })?;
        let origins: Vec<_> = digests
            .iter()
            .filter_map(|sha256| self.parse_payload(sha256).ok())
            .collect();
        let unreadable = digests.len() - origins.len();
        Ok((origins, unreadable))
    }
}
