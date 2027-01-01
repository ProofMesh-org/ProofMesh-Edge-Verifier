//! Job and lease row decoding, status, history and lane statistics.

use super::{
    ActiveAllocation, JobEscalation, JobLease, JobRecord, JobSchedule, JobStatus, LaneStats,
    LeaseLookup, LeaseRecord, QueueCounts,
};
use crate::convert::{int, parse_enum, small, uint};
use crate::dag_repo::DAG_MODULE_CAPABILITY;
use crate::db::Store;
use crate::error::{Result, StoreError};
use pmev_contract::edge_v2::MAX_EDGE_TIMEOUT_SECS;
use pmev_contract::metrics::StatusMetrics;
use pmev_contract::pm_v1::{
    DraftResult, InternalJobState, JobState, Request, SignedReceipt, StatusView, DRAFT_CAPABILITY,
};
use pmev_contract::tier::MemoryTier;
use rusqlite::{params, Connection, Row};

pub(super) fn tier(value: i64) -> Result<MemoryTier> {
    u8::try_from(value)
        .ok()
        .and_then(|v| MemoryTier::try_from(v).ok())
        .ok_or_else(|| StoreError::BadRecord("invalid memory tier".into()))
}

pub(super) fn optional_enum<T: serde::de::DeserializeOwned>(
    text: Option<String>,
) -> Result<Option<T>> {
    text.map(parse_enum).transpose()
}

pub(super) const JOB_COLUMNS: &str =
    "j.lane_id, j.request_envelope, j.payload_sha256, j.submitter_member_id,
    j.allow_sorry, j.required_closure_id, j.minhash_a1, j.minhash_a2, j.minhash_a3,
    j.min_memory_tier, j.est_peak_ram_mb, j.timeout_secs, j.priority, j.escalation_allowed,
    j.run_budget_ms, j.max_attempts, j.canary_kind, j.verification_mode, j.state,
    j.authoritative_attempts, j.infra_oom_escalations, j.created_at_ms, j.updated_at_ms,
    j.first_started_at_ms";

pub(super) fn parse_envelope(text: &str) -> Result<Request> {
    serde_json::from_str(text)
        .map_err(|_| StoreError::BadRecord("stored request is invalid".into()))
}

pub(super) fn job_record(r: &Row<'_>) -> Result<JobRecord> {
    let hash = |index| -> Result<u64> { Ok(r.get::<_, i64>(index)? as u64) };
    Ok(JobRecord {
        lane_id: r.get(0)?,
        request: parse_envelope(&r.get::<_, String>(1)?)?,
        payload_sha256: r.get(2)?,
        submitter_member_id: r.get(3)?,
        allow_sorry: r.get(4)?,
        schedule: JobSchedule {
            required_closure_id: r.get(5)?,
            minhash: [hash(6)?, hash(7)?, hash(8)?],
            min_memory_tier: tier(r.get(9)?)?,
            est_peak_ram_mb: small(r.get(10)?),
            timeout_secs: small(r.get(11)?),
            priority: r.get(12)?,
            escalation_allowed: r.get(13)?,
            run_budget_ms: r.get::<_, Option<i64>>(14)?.map(uint),
            max_attempts: small(r.get(15)?),
            canary_kind: r.get(16)?,
        },
        mode: parse_enum(r.get(17)?)?,
        state: parse_enum(r.get(18)?)?,
        attempts: small(r.get(19)?),
        oom_escalations: small(r.get(20)?),
        created_at_ms: uint(r.get(21)?),
        updated_at_ms: uint(r.get(22)?),
        first_started_at_ms: r.get::<_, Option<i64>>(23)?.map(uint),
    })
}

/// Lease columns in the order `lease_from_row` expects.
pub(crate) const LEASE_COLUMNS: &str =
    "l.lease_id, j.request_id, l.worker_id, l.epoch, l.attempt_no, l.acquired_at_ms, l.expires_at_ms";

pub(crate) fn lease_from_row(r: &Row<'_>) -> Result<JobLease> {
    Ok(JobLease {
        lease_id: r.get(0)?,
        request_id: r.get(1)?,
        worker_id: r.get(2)?,
        epoch: uint(r.get(3)?),
        attempt: small(r.get(4)?),
        acquired_at_ms: uint(r.get(5)?),
        expires_at_ms: uint(r.get(6)?),
    })
}

const EXCLUDED_MEMBERS: &str =
    "SELECT DISTINCT member_id FROM job_leases WHERE job_id = ?1 AND member_excluded";

/// First column of all rows.
pub(super) fn texts<const N: usize>(
    conn: &Connection,
    sql: &str,
    values: [i64; N],
) -> Result<Vec<String>> {
    let mut stmt = conn.prepare_cached(sql)?;
    let rows = stmt.query_map(rusqlite::params_from_iter(values), |r| r.get(0))?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

impl Store {
    /// What the host may know about a job. Canaries, internal DAG module jobs, and
    /// jobs of other lanes are absent. Reads only.
    pub fn job_status(&self, lane_id: &str, request_id: &str) -> Result<Option<JobStatus>> {
        self.read_single(|conn| {
            let mut stmt = conn.prepare_cached(
                "SELECT request_envelope, state, authoritative_attempts, outcome, failure_class,
                        detail, winner_worker_id, signed_payload, signed_mac, signed_kid,
                        created_at_ms, first_started_at_ms,
                        (SELECT l.submission_reply FROM job_leases l
                         WHERE l.job_id = jobs.job_id AND l.epoch = jobs.last_epoch)
                 FROM jobs
                 WHERE lane_id = ?1 AND request_id = ?2
                   AND canary_kind IS NULL AND capability <> ?3",
            )?;
            let mut rows = stmt.query([lane_id, request_id, DAG_MODULE_CAPABILITY])?;
            let Some(r) = rows.next()? else {
                return Ok(None);
            };
            let request_envelope: String = r.get(0)?;
            let request = parse_envelope(&request_envelope)?;
            let state = JobState::from(parse_enum::<InternalJobState>(r.get(1)?)?);
            let attempts = small(r.get(2)?);
            let mut view = if state != JobState::Completed {
                StatusView::unsettled(request, state, attempts)
            } else if request.capability == DRAFT_CAPABILITY {
                let result = DraftResult {
                    outcome: parse_enum(r.get(3)?)?,
                    failure_class: optional_enum(r.get(4)?)?,
                    detail: r.get(5)?,
                    worker_id: r.get(6)?,
                };
                StatusView::draft(request, attempts, result)
            } else {
                let signed = SignedReceipt {
                    payload: r.get(7)?,
                    mac: r.get(8)?,
                    kid: r.get(9)?,
                };
                StatusView::signed(request, attempts, signed)
            };
            // One snapshot. Never borrow measurements from a previous attempt,
            // even if both leases used the same authoritative attempt number.
            #[derive(serde::Deserialize)]
            struct StoredTelemetry {
                metrics: StatusMetrics,
            }
            let mut metrics = r
                .get::<_, Option<String>>(12)?
                .and_then(|reply| serde_json::from_str::<StoredTelemetry>(&reply).ok())
                .map(|entry| entry.metrics)
                .unwrap_or_default();
            let created = uint(r.get(10)?);
            metrics.queue_wait_ms = r
                .get::<_, Option<i64>>(11)?
                .and_then(|start| uint(start).checked_sub(created));
            if metrics != StatusMetrics::default() {
                view.metrics = Some(metrics);
            }
            Ok(Some(JobStatus {
                request_envelope,
                view,
            }))
        })
    }

    /// Internal view, including canaries.
    pub fn job(&self, lane_id: &str, request_id: &str) -> Result<Option<JobRecord>> {
        self.read(|conn| {
            let mut stmt = conn.prepare_cached(&format!(
                "SELECT {JOB_COLUMNS} FROM jobs j WHERE j.lane_id = ?1 AND j.request_id = ?2"
            ))?;
            let mut rows = stmt.query([lane_id, request_id])?;
            rows.next()?.map(job_record).transpose()
        })
    }

    /// All leases of a job, oldest first.
    pub fn lease_history(&self, lane_id: &str, request_id: &str) -> Result<Vec<LeaseRecord>> {
        self.read(|conn| {
            let mut stmt = conn.prepare_cached(&format!(
                "SELECT {LEASE_COLUMNS}, l.member_id, l.lease_state, l.released_at_ms IS NULL,
                        l.reported_outcome, l.reported_failure_class, l.reported_detail,
                        l.kproof_sha256
                 FROM job_leases l JOIN jobs j USING (job_id)
                 WHERE j.lane_id = ?1 AND j.request_id = ?2 ORDER BY l.epoch"
            ))?;
            let mut rows = stmt.query([lane_id, request_id])?;
            let mut out = Vec::new();
            while let Some(r) = rows.next()? {
                out.push(LeaseRecord {
                    lease: lease_from_row(r)?,
                    member_id: r.get(7)?,
                    state: parse_enum(r.get(8)?)?,
                    active: r.get(9)?,
                    reported_outcome: optional_enum(r.get(10)?)?,
                    reported_failure_class: optional_enum(r.get(11)?)?,
                    reported_detail: r.get(12)?,
                    kproof_sha256: r.get(13)?,
                });
            }
            Ok(out)
        })
    }

    /// Where the escalation of a job stands. `None` for unknown jobs and canaries.
    pub fn escalation(&self, lane_id: &str, request_id: &str) -> Result<Option<JobEscalation>> {
        self.read(|conn| {
            let mut stmt = conn.prepare_cached(
                "SELECT job_id, min_memory_tier, infra_oom_escalations, escalation_allowed,
                        trusted_only, escalation_state, first_started_at_ms, preferred_tier
                 FROM jobs WHERE lane_id = ?1 AND request_id = ?2 AND canary_kind IS NULL",
            )?;
            let mut rows = stmt.query([lane_id, request_id])?;
            let Some(r) = rows.next()? else {
                return Ok(None);
            };
            Ok(Some(JobEscalation {
                excluded_members: texts(conn, EXCLUDED_MEMBERS, [r.get::<_, i64>(0)?])?,
                min_tier: tier(r.get(1)?)?,
                preferred_tier: tier(r.get(7)?)?,
                escalations: small(r.get(2)?),
                escalation_allowed: r.get(3)?,
                trusted_only: r.get(4)?,
                state: r.get(5)?,
                first_started_at_ms: r.get::<_, Option<i64>>(6)?.map(uint),
            }))
        })
    }

    /// Find a lease by its ID alone, also one that is over. Proves nothing about the
    /// caller: every worker call still checks the full lease and the worker.
    pub fn find_lease(&self, lease_id: &str) -> Result<Option<LeaseLookup>> {
        self.read(|conn| {
            let mut stmt = conn.prepare_cached(&format!(
                "SELECT {LEASE_COLUMNS}, j.lane_id, j.canary_kind IS NOT NULL, l.worker_tier,
                        l.memory_cap_mb
                 FROM job_leases l JOIN jobs j USING (job_id) WHERE l.lease_id = ?1"
            ))?;
            let mut rows = stmt.query([lease_id])?;
            let Some(r) = rows.next()? else {
                return Ok(None);
            };
            Ok(Some(LeaseLookup {
                lease: lease_from_row(r)?,
                lane_id: r.get(7)?,
                canary: r.get(8)?,
                worker_tier: tier(r.get(9)?)?,
                memory_cap_mb: small(r.get(10)?),
            }))
        })
    }

    /// One indexed snapshot per nonempty plan, independent of lease history.
    /// Expiry fences liveness, but the renewable lease can be much shorter
    /// than the execution budget. Anchor the estimate to start (or claim
    /// during setup), with the live expiry as a floor. The planner pins
    /// the first reservation so later renewals cannot extend the window.
    pub fn active_allocations(&self, now_ms: u64) -> Result<Vec<ActiveAllocation>> {
        let now = int(now_ms)?;
        self.read_single(|conn| {
            let mut stmt = conn.prepare_cached(
                "SELECT l.worker_id, l.memory_cap_mb, l.expires_at_ms,
                        COALESCE(l.started_at_ms, l.acquired_at_ms), j.timeout_secs,
                        j.submitter_member_id, j.canary_kind IS NOT NULL
                 FROM job_leases l INDEXED BY idx_leases_expiry
                 JOIN jobs j USING (job_id)
                 WHERE l.released_at_ms IS NULL AND l.lease_state <> 'submitted'
                   AND l.expires_at_ms > ?1 ORDER BY l.expires_at_ms",
            )?;
            let mut rows = stmt.query([now])?;
            let mut active = Vec::new();
            while let Some(r) = rows.next()? {
                let start = uint(r.get(3)?);
                let timeout = u64::from(small(r.get(4)?).min(MAX_EDGE_TIMEOUT_SECS)) * 1_000;
                active.push(ActiveAllocation {
                    worker_id: r.get(0)?,
                    memory_cap_mb: small(r.get(1)?),
                    release_ms: uint(r.get(2)?).max(start.saturating_add(timeout)),
                    submitter_member_id: r.get(5)?,
                    canary: r.get(6)?,
                });
            }
            Ok(active)
        })
    }

    /// Leases a worker is holding now, canaries included, submitted ones not. Cheap
    /// enough for every poll.
    pub fn active_leases(&self, worker_id: &str, now_ms: u64) -> Result<u32> {
        let now = int(now_ms)?;
        self.read_single(|conn| active_lease_count(conn, worker_id, now))
    }

    /// Counts for `GET /v1/stats`. Touches unfinished jobs only. As in the previous
    /// verifier, a job whose lease has run out counts as queued.
    pub fn lane_stats(&self, lane_id: &str, now_ms: u64) -> Result<LaneStats> {
        let now = int(now_ms)?;
        self.read(|conn| LaneStats::load(conn, lane_id, now, true))
    }
}

/// Use the same definition of a live slot for poll snapshots and writer admission.
pub(super) fn active_lease_count(conn: &Connection, worker_id: &str, now: i64) -> Result<u32> {
    let count = conn
        .prepare_cached(
            "SELECT COUNT(*) FROM job_leases
             WHERE worker_id = ?1 AND released_at_ms IS NULL
               AND lease_state <> 'submitted' AND expires_at_ms > ?2",
        )?
        .query_row(params![worker_id, now], |r| r.get(0))?;
    Ok(small(count))
}

impl LaneStats {
    pub(crate) fn load(
        conn: &Connection,
        lane_id: &str,
        now: i64,
        by_worker: bool,
    ) -> Result<Self> {
        let mut stats = LaneStats::default();
        let mut queued = conn.prepare_cached(
            "SELECT capability = ?3, COUNT(*) FROM jobs
             WHERE state = 'queued' AND canary_kind IS NULL
               AND capability <> ?2
               AND lane_id = ?1 GROUP BY capability",
        )?;
        let mut rows = queued.query([lane_id, DAG_MODULE_CAPABILITY, DRAFT_CAPABILITY])?;
        while let Some(r) = rows.next()? {
            stats.counts(r.get(0)?).queued += uint(r.get(1)?);
        }
        // CROSS JOIN keeps the open-lease index on the outside of the loop,
        // avoiding a scan of historical jobs in this lane. Stream the counts
        // without a GROUP BY sort or a per-worker map for the Host.
        let mut leased = conn.prepare_cached(
            "SELECT j.capability = ?4, l.worker_id, l.lease_state = 'submitted',
                    l.expires_at_ms > ?2
             FROM job_leases l INDEXED BY idx_leases_one_active
             CROSS JOIN jobs j USING (job_id)
             WHERE l.released_at_ms IS NULL AND j.canary_kind IS NULL
               AND j.capability <> ?3 AND j.lane_id = ?1",
        )?;
        let mut rows = leased.query(params![
            lane_id,
            now,
            DAG_MODULE_CAPABILITY,
            DRAFT_CAPABILITY
        ])?;
        while let Some(r) = rows.next()? {
            let counts = stats.counts(r.get(0)?);
            if r.get::<_, bool>(2)? {
                // The Host still sees a leased job, but the worker is free.
                counts.leased += 1;
            } else if r.get::<_, bool>(3)? {
                counts.leased += 1;
                if by_worker {
                    *stats.active_by_worker.entry(r.get(1)?).or_default() += 1;
                }
            } else {
                counts.queued += 1;
            }
        }
        Ok(stats)
    }

    fn counts(&mut self, draft: bool) -> &mut QueueCounts {
        if draft {
            &mut self.draft
        } else {
            &mut self.formal
        }
    }
}
