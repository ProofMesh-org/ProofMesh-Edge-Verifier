//! Payload preparation, idempotent insertion and replay.

use super::transitions::conclude;
use super::validation::check_detail;
use super::{
    center_lease, NewJob, PreparedJob, Reported, VerificationMode, MAX_RUN_BUDGET_MS,
    PAYLOAD_FORMAT, PRIORITY_BACKGROUND,
};
use crate::convert::{check, enum_text, int, uint};
use crate::dag_repo::{DAG_CAPABILITY, DAG_MODULE_CAPABILITY};
use crate::db::{Durability, Store, WriterCtx};
use crate::error::{Result, StoreError};
use crate::payload::{relative_path, sha256_hex, MAX_PAYLOAD_BYTES};
use pmev_contract::pm_v1::{
    is_valid_identifier, EnqueueAck, EnqueueStatus, FailureClass, LeanPayload, Outcome, Request,
    DRAFT_CAPABILITY, LARGE_SINGLE_FILE_MIN_MEMORY_MB, LARGE_SINGLE_FILE_SOURCE_BYTES,
    MAX_ATTEMPTS_LIMIT,
};
use pmev_contract::tier::MemoryTier;
use rusqlite::{params, Connection, OptionalExtension};

const MAX_ENVELOPE_BYTES: usize = 16 * 1024;

enum Existing {
    Absent,
    Same {
        job_id: i64,
    },
    Conflict,
    /// Written under another encoding; compare the stored payload itself.
    OtherFormat {
        job_id: i64,
        sha256: String,
    },
}

fn find_existing(conn: &Connection, job: &PreparedJob) -> Result<Existing> {
    let row = conn
        .prepare_cached(
            "SELECT job_id, payload_format, payload_sha256 FROM jobs
             WHERE lane_id = ?1 AND request_id = ?2",
        )?
        .query_row([&job.lane_id, &job.request.request_id], |r| {
            Ok((r.get(0)?, r.get::<_, i64>(1)?, r.get::<_, String>(2)?))
        })
        .optional()?;
    Ok(match row {
        None if crate::admission::fenced(conn, &job.request.request_id)? => Existing::Conflict,
        None => Existing::Absent,
        Some((job_id, _, sha256)) if sha256 == job.sha256 => Existing::Same { job_id },
        Some((_, format, _))
            if format == i64::from(PAYLOAD_FORMAT)
                || format == i64::from(super::LARGE_PAYLOAD_FORMAT) =>
        {
            Existing::Conflict
        }
        Some((job_id, _, sha256)) => Existing::OtherFormat { job_id, sha256 },
    })
}

fn has_recent_trusted_timeout(
    conn: &Connection,
    request: &Request,
    timeout_secs: u32,
    since_ms: i64,
) -> Result<bool> {
    let found: bool = conn
        .prepare_cached(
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
                        AND l.lease_state IN ('faulted', 'submitted')
                        AND l.reported_failure_class = 'timeout'
                  )
            )",
        )?
        .query_row(
            params![
                request.content_sha256,
                request.environment_id,
                request.capability,
                timeout_secs,
                since_ms,
            ],
            |r| r.get(0),
        )?;
    Ok(found)
}

pub(crate) fn repeat_timeout(
    conn: &Connection,
    ctx: &WriterCtx,
    job: &PreparedJob,
    now: i64,
) -> Result<bool> {
    if job.schedule.canary_kind.is_some() || ctx.repeat_timeout_window_ms == 0 {
        return Ok(false);
    }
    has_recent_trusted_timeout(
        conn,
        &job.request,
        job.schedule.timeout_secs,
        now.saturating_sub(int(ctx.repeat_timeout_window_ms)?),
    )
}

pub(crate) fn insert_job(
    conn: &Connection,
    ctx: &mut WriterCtx,
    job: &PreparedJob,
    now: i64,
) -> Result<i64> {
    let canary = job.schedule.canary_kind.is_some();
    if !canary {
        if ctx.unsettled >= ctx.max_unsettled {
            return Err(StoreError::CapacityExceeded);
        }
        ctx.unsettled += 1;
    }
    let r = &job.request;
    let s = &job.schedule;
    let mode = if r.capability == DRAFT_CAPABILITY {
        VerificationMode::DraftRaw
    } else {
        VerificationMode::KproofCentral
    };
    let demote_repeat_timeout = repeat_timeout(conn, ctx, job, now)?;
    let priority = if demote_repeat_timeout {
        PRIORITY_BACKGROUND
    } else {
        s.priority
    };
    let max_attempts = if demote_repeat_timeout {
        1
    } else {
        s.max_attempts
    };
    let trusted_only = demote_repeat_timeout && mode == VerificationMode::KproofCentral;
    conn.prepare_cached(
        "INSERT INTO jobs (lane_id, request_id, schema_version, project_id, bench_id,
            manifest_version, work_id, work_version, delivery_id, capability, environment_id,
            content_sha256, request_envelope, payload_format, payload_sha256, payload_path,
            submitter_member_id, allow_sorry, canary_kind, required_closure_id, minhash_a1,
            minhash_a2, minhash_a3, priority, min_memory_tier, est_peak_ram_mb, timeout_secs,
            verification_mode, escalation_allowed, run_budget_ms, max_attempts, created_at_ms,
            queue_at_ms, updated_at_ms, preferred_tier, trusted_only)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18,
            ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28, ?29, ?30, ?31, ?32, ?32, ?32, ?25, ?33)",
    )?
    .execute(params![
        job.lane_id,
        r.request_id,
        r.schema_version,
        r.project_id,
        r.bench_id,
        r.manifest_version,
        r.work_id,
        r.work_version as i64,
        r.delivery_id,
        r.capability,
        r.environment_id,
        r.content_sha256,
        job.envelope,
        if job.payload.source.len() > LARGE_SINGLE_FILE_SOURCE_BYTES {
            super::LARGE_PAYLOAD_FORMAT
        } else {
            PAYLOAD_FORMAT
        },
        job.sha256,
        relative_path(&job.sha256),
        job.payload.submitter_member_id,
        job.payload.allow_sorry,
        s.canary_kind,
        s.required_closure_id,
        s.minhash[0] as i64,
        s.minhash[1] as i64,
        s.minhash[2] as i64,
        priority,
        s.min_memory_tier.as_u8(),
        s.est_peak_ram_mb,
        s.timeout_secs,
        enum_text(&mode)?,
        s.escalation_allowed,
        s.run_budget_ms.map(int).transpose()?,
        max_attempts,
        now,
        trusted_only,
    ])?;
    Ok(conn.last_insert_rowid())
}

fn encode_payload(payload: &LeanPayload) -> Result<Vec<u8>> {
    serde_json::to_vec(payload).map_err(|_| StoreError::Invalid("payload is not serializable"))
}

/// Validate a job and encode its payload.
pub(crate) fn prepare_job(new: NewJob) -> Result<(PreparedJob, Vec<u8>)> {
    let NewJob {
        lane_id,
        payload,
        request_envelope,
        mut schedule,
    } = new;
    if payload.source.len() > LARGE_SINGLE_FILE_SOURCE_BYTES {
        schedule.min_memory_tier = schedule.min_memory_tier.max(MemoryTier::T2_32G);
        schedule.est_peak_ram_mb = schedule
            .est_peak_ram_mb
            .max(LARGE_SINGLE_FILE_MIN_MEMORY_MB);
    }
    check(is_valid_identifier(&lane_id), "invalid lane_id")?;
    check(payload.validate().is_ok(), "invalid payload")?;
    check(
        is_valid_identifier(&schedule.required_closure_id),
        "invalid required_closure_id",
    )?;
    check(
        (1..=MAX_ATTEMPTS_LIMIT).contains(&schedule.max_attempts),
        "invalid max_attempts",
    )?;
    check(schedule.timeout_secs > 0, "invalid timeout_secs")?;
    check(
        schedule
            .run_budget_ms
            .is_none_or(|ms| (1..=MAX_RUN_BUDGET_MS).contains(&ms)),
        "invalid run_budget_ms",
    )?;
    check(
        schedule
            .canary_kind
            .as_deref()
            .is_none_or(is_valid_identifier),
        "invalid canary_kind",
    )?;
    let request = payload.request.clone();
    let envelope = match request_envelope {
        Some(text) => {
            check(
                text.len() <= MAX_ENVELOPE_BYTES
                    && serde_json::from_str::<Request>(&text).is_ok_and(|r| r == request),
                "request_envelope does not match the payload",
            )?;
            text
        }
        None => serde_json::to_string(&request)
            .map_err(|_| StoreError::Invalid("request is not serializable"))?,
    };
    let bytes = encode_payload(&payload)?;
    check(bytes.len() <= MAX_PAYLOAD_BYTES, "payload too large")?;
    let job = PreparedJob {
        sha256: sha256_hex(&bytes),
        lane_id,
        request,
        envelope,
        payload,
        schedule,
    };
    Ok((job, bytes))
}

impl Store {
    /// Add a job and return once it is on disk. Repeating the call with an equal
    /// payload answers `Replayed`; any difference in the payload is a
    /// `RequestConflict`. Lanes do not see each other's request IDs.
    pub fn enqueue(&self, new: NewJob, now_ms: u64) -> Result<EnqueueAck> {
        check(new.schedule.canary_kind.is_none(), "use insert_canary")?;
        check(
            new.payload.request.capability != DAG_CAPABILITY,
            "use enqueue_dag",
        )?;
        let (job, bytes) = prepare_job(new)?;
        let files = vec![(job.sha256.clone(), bytes)];
        self.enqueue_prepared(job, &files, |_, _| Ok(()), int(now_ms)?)
    }

    /// Record a job refuted immediately at enqueue time by the central text guard,
    /// bypassing the edge worker queue while preserving idempotency (`Replayed` /
    /// `RequestConflict`) and the signed-receipt contract (`verifying_central` -> `Settler`).
    pub fn enqueue_rejected(&self, new: NewJob, detail: &str, now_ms: u64) -> Result<EnqueueAck> {
        check(
            !matches!(
                new.payload.request.capability.as_str(),
                DAG_CAPABILITY | DAG_MODULE_CAPABILITY
            ),
            "use enqueue_dag",
        )?;
        check(
            new.schedule.canary_kind.is_none(),
            "canaries cannot be guard-rejected at enqueue",
        )?;
        check_detail(Some(detail))?;
        let now = int(now_ms)?;
        let (job, bytes) = prepare_job(new)?;
        let existing = self.read(|conn| find_existing(conn, &job))?;
        if !matches!(existing, Existing::Absent) {
            return self.replay(&job, existing);
        }
        let _held = self.inner.payloads.hold_one(&job.sha256);
        self.inner.payloads.put(&job.sha256, &bytes)?;
        let detail = detail.to_owned();
        let (job, existing) = self.write(Durability::Full, move |conn, ctx| {
            let existing = match find_existing(conn, &job)? {
                Existing::Absent => {
                    let job_id = insert_job(conn, ctx, &job, now)?;
                    let held = center_lease(conn, ctx, job_id, "center-guard", "center", now)?;
                    let reported = Reported {
                        outcome: Some(Outcome::Failed),
                        failure_class: Some(FailureClass::ProofRejected),
                        detail: Some(&detail),
                    };
                    conclude(conn, ctx, &held, &reported, now)?;
                    return Ok((job, Ok(job_id)));
                }
                other => other,
            };
            Ok((job, Err(existing)))
        })?;
        match existing {
            Ok(job_id) => Ok(ack(&job, EnqueueStatus::Enqueued, job_id)),
            Err(existing) => self.replay(&job, existing),
        }
    }

    /// Write `files`, then the job row, and in the same transaction whatever `also` adds
    /// for the new job ID. Nothing is written for a repeated job.
    pub(crate) fn enqueue_prepared(
        &self,
        job: PreparedJob,
        files: &[(String, Vec<u8>)],
        also: impl FnOnce(&Connection, i64) -> Result<()> + Send + 'static,
        now: i64,
    ) -> Result<EnqueueAck> {
        // Settle repeats without touching the payload directory.
        let existing = self.read(|conn| find_existing(conn, &job))?;
        if !matches!(existing, Existing::Absent) {
            return self.replay(&job, existing);
        }
        let _held = self
            .inner
            .payloads
            .hold_for(files.iter().map(|(sha256, _)| sha256.as_str()));
        for (sha256, bytes) in files {
            self.inner.payloads.put(sha256, bytes)?;
        }
        let (job, existing) = self.write(Durability::Full, move |conn, ctx| {
            let existing = match find_existing(conn, &job)? {
                Existing::Absent => {
                    let job_id = insert_job(conn, ctx, &job, now)?;
                    also(conn, job_id)?;
                    return Ok((job, Ok(job_id)));
                }
                other => other,
            };
            Ok((job, Err(existing)))
        })?;
        match existing {
            Ok(job_id) => {
                self.observe_enqueue(job_id);
                Ok(ack(&job, EnqueueStatus::Enqueued, job_id))
            }
            // Another thread was faster.
            Err(existing) => self.replay(&job, existing),
        }
    }

    fn replay(&self, job: &PreparedJob, existing: Existing) -> Result<EnqueueAck> {
        let job_id = match existing {
            Existing::Same { job_id } => job_id,
            Existing::OtherFormat { job_id, sha256 }
                if self.parse_payload(&sha256)? == job.payload =>
            {
                job_id
            }
            _ => return Err(StoreError::RequestConflict),
        };
        Ok(ack(job, EnqueueStatus::Replayed, job_id))
    }
}

pub(crate) fn ack(job: &PreparedJob, status: EnqueueStatus, job_id: i64) -> EnqueueAck {
    EnqueueAck {
        status,
        request_id: job.request.request_id.clone(),
        enqueue_seq: (job.request.capability != DRAFT_CAPABILITY).then(|| uint(job_id)),
    }
}
