//! Optional pool-wide admission. A refusal is a durable, terminal decision.
//! Reservations expire with a heartbeat. Orders and refusals outlive pruned
//! jobs, so expiry never means permission to submit elsewhere.
use crate::convert::{check, int};
use crate::db::Durability;
use crate::job_repo::{ack, active_lease_count, insert_job, prepare_job};
use crate::{FormalPermit, HostCapacityWorker, NewJob, Result, Store, StoreError};
use pmev_contract::pm_v1::{is_valid_identifier, EnqueueAck, EnqueueStatus, DRAFT_CAPABILITY};
use rusqlite::{params, Connection, OptionalExtension};
use std::collections::{HashMap, HashSet};

/// Maximum age of a newly due exam and upper bound on its admission grace.
pub const RETEST_GRACE_MS: u64 = 6_000;

#[cfg(test)]
mod tests;

pub(crate) fn ensure_storage(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS admission_pool (
            singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
            pool_id TEXT NOT NULL
         ) STRICT;
         CREATE TABLE IF NOT EXISTS admission_orders (
            request_id TEXT PRIMARY KEY,
            lane_id TEXT NOT NULL,
            payload_sha256 TEXT NOT NULL CHECK(length(payload_sha256) = 64),
            public_l1 INTEGER NOT NULL CHECK(public_l1 IN (0,1)),
            job_id INTEGER UNIQUE,
            decided_ms INTEGER NOT NULL CHECK(decided_ms >= 0)
         ) STRICT, WITHOUT ROWID;
         CREATE INDEX IF NOT EXISTS idx_admission_request ON jobs(request_id);
         CREATE TRIGGER IF NOT EXISTS admission_fence
         BEFORE INSERT ON jobs WHEN EXISTS (
            SELECT 1 FROM admission_orders WHERE request_id = NEW.request_id)
         BEGIN
            SELECT RAISE(ABORT, 'request already decided');
         END;
         CREATE TABLE IF NOT EXISTS admission_reservations (
            job_id INTEGER PRIMARY KEY REFERENCES jobs(job_id) ON DELETE CASCADE,
            worker_id TEXT NOT NULL REFERENCES workers(worker_id),
            member_id TEXT NOT NULL COLLATE NOCASE,
            public_l1 INTEGER NOT NULL CHECK(public_l1 IN (0,1)),
            slot_limit INTEGER NOT NULL CHECK(slot_limit BETWEEN 1 AND 16),
            expires_ms INTEGER NOT NULL CHECK(expires_ms > 0)
         ) STRICT;
         CREATE INDEX IF NOT EXISTS idx_admission_worker ON admission_reservations(worker_id,expires_ms);
         CREATE INDEX IF NOT EXISTS idx_admission_member ON admission_reservations(member_id,expires_ms) WHERE public_l1 = 1;
         INSERT OR IGNORE INTO meta(key,value) VALUES ('admission_extension_version',1);"
    )?;
    Ok(())
}

fn enabled(conn: &Connection) -> Result<bool> {
    // Read through SQL. Metadata lookups alone can miss DDL committed by
    // another connection since this pooled reader's previous transaction.
    let (tables, version): (i64, Option<i64>) = conn
        .prepare_cached(
            "SELECT (SELECT COUNT(*) FROM sqlite_schema WHERE type='table'
           AND name IN ('admission_orders','admission_pool','admission_reservations')),
           (SELECT value FROM meta WHERE key='admission_extension_version')",
        )?
        .query_row([], |r| Ok((r.get(0)?, r.get(1)?)))?;
    match (tables, version) {
        (0, None) => Ok(false),
        (3, Some(1)) => Ok(true),
        _ => Err(StoreError::DatabaseCorrupt(
            "invalid pool admission extension".into(),
        )),
    }
}

pub(crate) fn fenced(conn: &Connection, id: &str) -> Result<bool> {
    Ok(enabled(conn)?
        && conn
            .prepare_cached("SELECT EXISTS(SELECT 1 FROM admission_orders WHERE request_id = ?1)")?
            .query_row([id], |r| r.get(0))?)
}

pub(crate) fn is_public_l1(conn: &Connection, job_id: i64) -> Result<bool> {
    Ok(enabled(conn)?
        && conn
            .prepare_cached(
                "SELECT EXISTS(SELECT 1 FROM admission_orders WHERE job_id=?1 AND public_l1=1)",
            )?
            .query_row([job_id], |r| r.get(0))?)
}

/// Call after all other checks, immediately before INSERT of the lease.
/// Includes probes and ordinary leases, even if the pilot has since stopped.
pub(crate) fn can_claim(
    conn: &Connection,
    worker_id: &str,
    member_id: &str,
    job_id: i64,
    effective_slots: u32,
    restricted: bool,
    now: i64,
) -> Result<bool> {
    if !enabled(conn)? {
        return Ok(true);
    }
    let blocked: bool = conn
        .prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM admission_reservations
         WHERE job_id=?1 AND expires_ms>?2 AND (worker_id<>?3 OR member_id<>?4 OR public_l1<>?5))
         OR (?5 AND EXISTS(SELECT 1 FROM admission_reservations
         WHERE public_l1=1 AND member_id=?4 AND expires_ms>?2 AND job_id<>?1))",
        )?
        .query_row(
            params![job_id, now, worker_id, member_id, restricted],
            |r| r.get(0),
        )?;
    if blocked {
        return Ok(false);
    }
    let (reserved, ceiling): (u32, Option<u32>) = conn
        .prepare_cached(
            "SELECT COUNT(*), MIN(slot_limit) FROM admission_reservations
         WHERE worker_id=?1 AND expires_ms>?2 AND job_id<>?3",
        )?
        .query_row(params![worker_id, now, job_id], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })?;
    if let Some(ceiling) = ceiling {
        if active_lease_count(conn, worker_id, now)?.saturating_add(reserved)
            >= effective_slots.min(ceiling)
        {
            return Ok(false);
        }
    }
    conn.prepare_cached("DELETE FROM admission_reservations WHERE job_id=?1")?
        .execute([job_id])?;
    Ok(true)
}

#[derive(Debug, Default, PartialEq, Eq, Clone)]
pub struct Reservations {
    pub slots: HashMap<String, u64>,
    pub formal_members: HashSet<String>,
}

pub(crate) fn reservations(conn: &Connection, now: i64) -> Result<Reservations> {
    let mut held = Reservations::default();
    if enabled(conn)? {
        let mut stmt = conn.prepare_cached(
            "SELECT worker_id, member_id, public_l1 FROM admission_reservations WHERE expires_ms > ?1"
        )?;
        let mut rows = stmt.query([now])?;
        while let Some(row) = rows.next()? {
            *held.slots.entry(row.get(0)?).or_default() += 1;
            if row.get::<_, bool>(2)? {
                held.formal_members
                    .insert(row.get::<_, String>(1)?.to_ascii_lowercase());
            }
        }
    }
    Ok(held)
}

/// Read this device's held slots and its member's public L1 reservation
/// in the caller's snapshot, without consuming the order's reservation.
pub(crate) fn reservation_usage(
    conn: &Connection,
    worker_id: &str,
    member_id: Option<&str>,
    now: i64,
) -> Result<(u64, bool)> {
    if !enabled(conn)? {
        return Ok((0, false));
    }
    let Some(member_id) = member_id else {
        return Ok((0, false));
    };
    let (slots, formal): (i64, bool) = conn
        .prepare_cached(
            "SELECT (SELECT COUNT(*) FROM admission_reservations
                     WHERE worker_id=?1 AND expires_ms>?3),
                    EXISTS(SELECT 1 FROM admission_reservations
                           WHERE public_l1=1 AND member_id=?2 AND expires_ms>?3)",
        )?
        .query_row(params![worker_id, member_id, now], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })?;
    let slots = u64::try_from(slots)
        .map_err(|_| StoreError::DatabaseCorrupt("negative reservation count".into()))?;
    Ok((slots, formal))
}

pub struct SlotOffer {
    /// Available in addition to the active leases passed to the callback.
    /// The writer still subtracts all unconverted reservations.
    pub free: u64,
    pub expires_ms: u64,
    pub permit: Option<FormalPermit>,
}

#[derive(Debug)]
pub enum Admission {
    Accepted(EnqueueAck),
    Refused,
}

#[derive(Debug)]
pub enum AdmissionAttempt {
    Decided(Admission),
    /// No decision or reservation. The permit identifies whom to watch.
    Retesting(FormalPermit),
}

fn retest_permit(
    conn: &Connection,
    worker: &HostCapacityWorker,
    environment: &str,
    now_ms: u64,
) -> Result<Option<FormalPermit>> {
    let now = int(now_ms)?;
    let Some((permit, progress)) =
        crate::formal_repo::current_progress(conn, &worker.worker_id, now)?
    else {
        return Ok(None);
    };
    let draft = &worker.draft_progress;
    if !permit.member_id.eq_ignore_ascii_case(&worker.member_id)
        || permit.environment_id != environment
        || progress.positive == 0
        || progress.negative == 0
        || !draft.formal_baseline(
            worker.trust_state,
            worker.custody_failed,
            worker.spot_audit_failed,
            &permit.scope,
            now_ms,
        )
    {
        return Ok(None);
    }
    // A submitted formal lease still holds the member's place. The only
    // outstanding work allowed on this device is its current draft retest.
    let free: bool = conn.prepare_cached(
        "SELECT EXISTS(SELECT 1 FROM workers WHERE worker_id=?1 AND length(client_version)>0)
         AND NOT EXISTS(SELECT 1 FROM job_leases l JOIN formal_leases f USING(lease_id)
             WHERE l.member_id=?2 COLLATE NOCASE AND l.released_at_ms IS NULL)
         AND NOT EXISTS(SELECT 1 FROM job_leases l JOIN jobs j USING(job_id)
             LEFT JOIN canaries c USING(job_id)
             WHERE l.worker_id=?1 AND l.released_at_ms IS NULL AND (
                 j.canary_kind IS NOT 'draft_probe' OR j.environment_id<>?3
                 OR l.acquired_at_ms NOT BETWEEN ?4 AND ?5
                 OR (l.lease_state<>'submitted' AND l.expires_at_ms<=?5)
                 OR CASE WHEN json_valid(c.record) THEN json_extract(c.record,'$.scope') END IS NOT ?6))",
    )?.query_row(
        params![worker.worker_id, worker.member_id, environment, int(draft.retest_due_ms)?, now, draft.scope],
        |r| r.get(0),
    )?;
    Ok(free.then_some(permit))
}

impl Store {
    /// First enablement binds every address of this database to one pool.
    pub fn bind_pool(&self, pool_id: &str) -> Result<()> {
        check(is_valid_identifier(pool_id), "invalid pool id")?;
        let pool_id = pool_id.to_owned();
        self.write(Durability::Full, move |conn, _| {
            if !enabled(conn)? {
                ensure_storage(conn)?;
                conn.execute("INSERT INTO admission_pool VALUES(1,?1)", [&pool_id])?;
            }
            check(
                conn.query_row(
                    "SELECT pool_id=?1 FROM admission_pool WHERE singleton=1",
                    [pool_id],
                    |r| r.get(0),
                )?,
                "admission pool mismatch",
            )
        })
    }

    pub fn is_public_l1(&self, job_id: i64) -> Result<bool> {
        self.read(|conn| is_public_l1(conn, job_id))
    }

    pub fn public_l1_request(&self, lane_id: &str, request_id: &str) -> Result<bool> {
        self.read(|conn| {
            Ok(enabled(conn)?
                && conn
                    .prepare_cached(
                        "SELECT EXISTS(SELECT 1 FROM admission_orders WHERE lane_id=?1
                 AND request_id=?2 AND public_l1=1 AND job_id IS NOT NULL)",
                    )?
                    .query_row([lane_id, request_id], |r| r.get(0))?)
        })
    }

    pub fn public_l1_jobs(&self, job_ids: &[i64]) -> Result<HashSet<i64>> {
        self.read(|conn| {
            if job_ids.is_empty() || !enabled(conn)? {
                return Ok(HashSet::new());
            }
            let ids = serde_json::to_string(job_ids).map_err(|_| StoreError::Invalid("job ids"))?;
            let mut stmt = conn.prepare_cached(
                "SELECT job_id FROM admission_orders WHERE public_l1=1
                 AND job_id IN (SELECT value FROM json_each(?1))",
            )?;
            let rows = stmt.query_map([ids], |r| r.get(0))?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
    }

    pub fn reservations(&self, now_ms: u64) -> Result<HashMap<i64, String>> {
        self.read(|conn| {
            if !enabled(conn)? {
                return Ok(HashMap::new());
            }
            let mut stmt = conn.prepare_cached(
                "SELECT job_id,worker_id FROM admission_reservations WHERE expires_ms>?1",
            )?;
            let rows = stmt.query_map([int(now_ms)?], |r| Ok((r.get(0)?, r.get(1)?)))?;
            Ok(rows.collect::<rusqlite::Result<_>>()?)
        })
    }

    /// The clock and offer callback run on the writer. They may read volatile
    /// heartbeats but must never call the store or perform I/O.
    pub fn admit_lean(
        &self,
        new: NewJob,
        pool_id: String,
        public_l1: bool,
        clock: impl Fn() -> u64 + Send + 'static,
        offer: impl Fn(&HostCapacityWorker, u64) -> Option<SlotOffer> + Send + 'static,
    ) -> Result<Admission> {
        let immediate: Option<fn(&HostCapacityWorker, u64) -> bool> = None;
        match self.admit_lean_or_wait(new, pool_id, public_l1, clock, offer, immediate)? {
            AdmissionAttempt::Decided(decision) => Ok(decision),
            AdmissionAttempt::Retesting(_) => unreachable!("retesting disabled"),
        }
    }

    /// Like [`Store::admit_lean`], but may leave a new public order undecided.
    /// All callbacks run on the writer and must not perform I/O or call the
    /// store. Wait outside the transaction, then use `admit_lean` to decide.
    pub fn admit_lean_or_wait(
        &self,
        new: NewJob,
        pool_id: String,
        public_l1: bool,
        clock: impl Fn() -> u64 + Send + 'static,
        offer: impl Fn(&HostCapacityWorker, u64) -> Option<SlotOffer> + Send + 'static,
        retesting: Option<impl Fn(&HostCapacityWorker, u64) -> bool + Send + 'static>,
    ) -> Result<AdmissionAttempt> {
        use AdmissionAttempt::{Decided, Retesting};
        let payload = &new.payload;
        let request = &payload.request;
        check(
            new.schedule.canary_kind.is_none()
                && (!public_l1 || (!payload.allow_sorry && new.lane_id == "L1"))
                && payload.required_modules.is_empty()
                && payload.target_module.is_none()
                && request.bench_id != "lean4-glue"
                && match request.request_id.strip_prefix("pmformal-") {
                    Some(id) => public_l1 && pmev_contract::pm_v1::is_valid_sha256_hex(id),
                    None => !public_l1,
                }
                && request.capability
                    == if public_l1 {
                        "lean4:l1"
                    } else {
                        DRAFT_CAPABILITY
                    },
            "invalid pool admission",
        )?;
        let submitter = payload
            .submitter_member_id
            .clone()
            .ok_or(StoreError::Invalid("missing submitter"))?;
        let min_tier = new.schedule.min_memory_tier;
        let required_mb = new.schedule.est_peak_ram_mb;
        let (job, bytes) = prepare_job(new)?;
        let digest = job.sha256.clone();
        let held = self.inner.payloads.hold_one(&digest);
        self.inner.payloads.put(&job.sha256, &bytes)?;
        let result = self.write(Durability::Full, move |conn, ctx| {
            let bound = conn.query_row(
                "SELECT pool_id=?1 FROM admission_pool WHERE singleton=1",
                [&pool_id],
                |r| r.get(0),
            )?;
            check(bound, "admission pool mismatch")?;
            let request = &job.request;
            let replay = |id| Decided(Admission::Accepted(ack(&job, EnqueueStatus::Replayed, id)));
            let prior: Option<(bool, Option<i64>)> = conn
                .prepare_cached(
                    "SELECT lane_id=?2 AND payload_sha256=?3 AND public_l1=?4,job_id
                 FROM admission_orders WHERE request_id=?1",
                )?
                .query_row(
                    params![request.request_id, job.lane_id, job.sha256, public_l1],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            match prior {
                Some((false, _)) => return Err(StoreError::RequestConflict),
                Some((true, None)) => return Ok(Decided(Admission::Refused)),
                Some((true, Some(id))) => return Ok(replay(id)),
                None => {}
            }
            // Never upgrade a legacy formal order. Resolve a same-lane
            // draft replay, but never promise a refusal for an existing ID.
            let legacy: Option<(i64, bool)> = conn
                .prepare_cached(
                    "SELECT job_id, lane_id=?2 AND payload_sha256=?3 FROM jobs
                         WHERE request_id=?1 ORDER BY lane_id=?2 LIMIT 1",
                )?
                .query_row(params![request.request_id, job.lane_id, job.sha256], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })
                .optional()?;
            if let Some((id, same)) = legacy {
                if !public_l1 && same {
                    return Ok(replay(id));
                }
                return Err(StoreError::RequestConflict);
            }

            let now = int(clock())?;
            let workers;
            let mut selected = None;
            // A repeated trusted timeout would force this formal order onto
            // trusted-only workers. Never reserve an ordinary worker for it.
            if ctx.unsettled < ctx.max_unsettled
                && !(public_l1 && crate::job_repo::repeat_timeout(conn, ctx, &job, now)?)
            {
                let held = reservations(conn, now)?;
                let since = (now - 120_000).max(0);
                workers = crate::worker_repo::capacity_workers(
                    conn,
                    &job.lane_id,
                    &job.lane_id,
                    now,
                    since,
                    since,
                )?;
                let mut candidates = Vec::new();
                for worker in &workers {
                    if worker.member_id.eq_ignore_ascii_case(&submitter)
                        || worker.memory_tier < min_tier
                        || worker.trust_state == pmev_contract::edge_v2::TrustState::Quarantined
                        || (public_l1
                            && held
                                .formal_members
                                .contains(&worker.member_id.to_ascii_lowercase()))
                    {
                        continue;
                    }
                    let at = clock();
                    let due = worker.draft_progress.retest_due_ms;
                    if public_l1
                        && retesting.is_some()
                        && due > 0
                        && at
                            .checked_sub(due)
                            .is_some_and(|age| age <= RETEST_GRACE_MS)
                        && worker.active_jobs == 0
                        && worker.active_lease_count <= 1
                        && !held.slots.contains_key(&worker.worker_id)
                        && worker.sandbox_cap_ram_mb >= required_mb
                    {
                        candidates.push(worker);
                    }
                    let Some(slot) = offer(worker, at) else {
                        continue;
                    };
                    let limit = u64::from(worker.cpu_logical_cores.clamp(1, 16))
                        .min(worker.active_lease_count.saturating_add(slot.free));
                    let reserved = held.slots.get(&worker.worker_id).copied().unwrap_or(0);
                    if worker.active_lease_count.saturating_add(reserved) >= limit {
                        continue;
                    }
                    let mut expires = int(slot.expires_ms)?;
                    if public_l1 {
                        let Some(permit) = slot.permit else { continue };
                        if permit.worker_id != worker.worker_id
                            || !permit.member_id.eq_ignore_ascii_case(&worker.member_id)
                            || permit.environment_id != request.environment_id
                            || !crate::formal_repo::eligible(conn, &permit, int(clock())?)?
                        {
                            continue;
                        }
                        expires = expires.min(int(permit.expires_at_ms)?);
                    }
                    if expires > int(clock())? {
                        selected = Some((worker, limit, expires));
                        break;
                    }
                }
                // Exhaust normal offers before any extra per-worker queries.
                if let Some(retesting) = retesting.filter(|_| selected.is_none()) {
                    for worker in candidates {
                        let at = clock();
                        let age = at.checked_sub(worker.draft_progress.retest_due_ms);
                        if age.is_none_or(|ms| ms > RETEST_GRACE_MS) || !retesting(worker, at) {
                            continue;
                        }
                        if let Some(permit) =
                            retest_permit(conn, worker, &request.environment_id, at)?
                        {
                            return Ok(Retesting(permit));
                        }
                    }
                }
            }
            // reservations() already excludes expired rows. Defer even this
            // housekeeping until we are certain to record a decision.
            conn.prepare_cached("DELETE FROM admission_reservations WHERE expires_ms<=?1")?
                .execute([now])?;
            let id = if let Some((worker, limit, expires)) = selected {
                let id = insert_job(conn, ctx, &job, now)?;
                conn.execute(
                    "INSERT INTO admission_reservations(
                         job_id,worker_id,member_id,public_l1,slot_limit,expires_ms)
                     VALUES(?1,?2,?3,?4,?5,?6)",
                    params![
                        id,
                        worker.worker_id,
                        worker.member_id,
                        public_l1,
                        int(limit)?,
                        expires
                    ],
                )?;
                Some(id)
            } else {
                None
            };
            conn.execute(
                "INSERT INTO admission_orders(
                    request_id,lane_id,payload_sha256,public_l1,job_id,decided_ms)
                 VALUES(?1,?2,?3,?4,?5,?6)",
                params![
                    request.request_id,
                    job.lane_id,
                    job.sha256,
                    public_l1,
                    id,
                    now
                ],
            )?;
            // An Err would roll back the fence. Only a committed Ok(Refused)
            // may be translated into a sealed capacity response.
            Ok(Decided(match id {
                Some(id) => Admission::Accepted(ack(&job, EnqueueStatus::Enqueued, id)),
                None => Admission::Refused,
            }))
        });
        drop(held);
        if !matches!(result, Ok(Decided(Admission::Accepted(_)))) {
            // Cleanup rechecks references under the payload stripe. Failure
            // leaves a collectible orphan and cannot change a committed fence.
            let _ = self.remove_unused_payloads(vec![digest]);
        }
        result
    }
}
