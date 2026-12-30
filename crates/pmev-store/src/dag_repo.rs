//! Multi-module proofs. The center builds them: it hands the modules out as ordinary
//! jobs and keeps its progress here. The job row of the whole DAG is never dispatched.
use crate::{
    convert::{check, int, parse_enum, uint},
    db::{Durability, Store},
    error::{Result, StoreError},
    job_repo::{
        center_lease, check_lease, check_receipt, prepare_job, replay_completion, settle,
        take_back, CompletionStatus, Held, JobLease, NewJob, MAX_RECEIPT_BYTES,
    },
    payload::sha256_hex,
    quorum_repo::has_quorum,
};
use pmev_contract::{
    edge_v2::LeaseRef,
    pm_v1::{
        is_valid_identifier, is_valid_sha256_hex, is_valid_worker_id, DraftResult, EnqueueAck,
        InternalJobState, LeanPayload, Outcome, SignedReceipt,
    },
};
use rusqlite::{params, Connection, OptionalExtension};
use std::collections::BTreeMap;

pub(crate) const DAG_CAPABILITY: &str = "lean4:dag-l2";
pub(crate) const DAG_MODULE_CAPABILITY: &str = "lean4:dag-module";

const MAX_SOURCES: usize = 1_024;
const MAX_SOURCE_BYTES: usize = 2 * 1024 * 1024;
const MAX_SOURCES_BYTES: usize = 32 * 1024 * 1024;
const MAX_PROGRESS_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct NewDag {
    /// Its capability is `lean4:dag-l2` and its source the manifest.
    pub job: NewJob,
    /// Sources of the modules, in any order. Equal ones are stored once.
    pub sources: Vec<String>,
    pub progress: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DagRecord {
    pub payload: LeanPayload,
    /// As last saved by the caller, who owns the encoding.
    pub progress: String,
    /// Pass to [`Store::save_dag`]. Starts at 1.
    pub revision: u64,
    pub state: InternalJobState,
}

fn check_progress(progress: &str) -> Result<()> {
    check(progress.len() <= MAX_PROGRESS_BYTES, "progress too large")
}

/// Row ID and state of a DAG.
fn find_dag(conn: &Connection, lane_id: &str, request_id: &str) -> Result<(i64, InternalJobState)> {
    let found: Option<(i64, String)> = conn
        .prepare_cached(
            "SELECT job_id, state FROM dags JOIN jobs USING (job_id)
             WHERE lane_id = ?1 AND request_id = ?2",
        )?
        .query_row([lane_id, request_id], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()?;
    let (job_id, state) = found.ok_or(StoreError::UnknownJob)?;
    Ok((job_id, parse_enum(state)?))
}

fn unsettled(state: InternalJobState) -> Result<()> {
    match state {
        InternalJobState::Completed | InternalJobState::Exhausted => {
            Err(StoreError::AlreadySettled)
        }
        _ => Ok(()),
    }
}

// Module request IDs are deterministic across enqueues. A matching ID is
// insufficient: the job must follow this parent, exclude its submitter and
// belong to its dispatch. Only pre-upgrade parents can have file-only bindings.
fn child_start(
    conn: &Connection,
    lane: &str,
    parent: &str,
    module: &str,
) -> Result<Option<Option<i64>>> {
    Ok(conn
        .prepare_cached(
            "SELECT c.first_started_at_ms FROM jobs p
         JOIN dag_artifacts a ON a.job_id = p.job_id
         JOIN jobs c ON c.lane_id = p.lane_id AND c.request_id = ?3
         WHERE p.lane_id = ?1 AND p.request_id = ?2 AND c.job_id > p.job_id
           AND c.capability = 'lean4:dag-module' AND c.canary_kind IS NULL
           AND c.submitter_member_id IS p.submitter_member_id
           AND (a.legacy OR EXISTS (SELECT 1 FROM dag_dispatch
                WHERE job_id = p.job_id AND module_id = c.request_id))",
        )?
        .query_row([lane, parent, module], |r| r.get(0))
        .optional()?)
}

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

    pub fn bind_dag_module(
        &self,
        lane: &str,
        parent: &str,
        module: &str,
        binding: Vec<u8>,
    ) -> Result<()> {
        let (lane, parent, module) = (lane.to_owned(), parent.to_owned(), module.to_owned());
        let stale = self.write(Durability::Full, move |conn, ctx| {
            let (id, state) = find_dag(conn, &lane, &parent)?;
            unsettled(state)?;
            // A pre-upgrade crash can leave even a queued or leased child
            // behind. Delete it and its leases before publishing the binding,
            // atomically with the writer's unfinished-job accounting.
            let stale: Option<(String, bool)> = conn.prepare_cached(
                "DELETE FROM jobs WHERE lane_id = ?1 AND request_id = ?2 AND job_id < ?3
                 AND capability = 'lean4:dag-module' AND canary_kind IS NULL
                 RETURNING payload_sha256, state NOT IN ('completed', 'exhausted')",
            )?.query_row(params![lane, module, id], |r| Ok((r.get(0)?, r.get(1)?))).optional()?;
            if matches!(stale, Some((_, true))) {
                ctx.unsettled = ctx.unsettled.saturating_sub(1);
            }
            let occupied: bool = conn.prepare_cached(
                "SELECT EXISTS(SELECT 1 FROM jobs WHERE lane_id = ?1 AND request_id = ?2)",
            )?.query_row([&lane, &module], |r| r.get(0))?;
            if occupied && child_start(conn, &lane, &parent, &module)?.is_none() {
                return Err(StoreError::RequestConflict);
            }
            conn.prepare_cached(
                "INSERT OR REPLACE INTO dag_dispatch(job_id, module_id, binding) VALUES (?1, ?2, ?3)",
            )?.execute(params![id, module, binding])?;
            Ok(stale)
        })?;
        if let Some((digest, _)) = stale {
            self.remove_unused_payloads(vec![digest])?;
        }
        Ok(())
    }

    pub fn dag_module_binding(&self, lane: &str, module: &str) -> Result<Option<Vec<u8>>> {
        self.read_single(|conn| {
            Ok(conn
                .prepare_cached(
                    "SELECT binding FROM dag_dispatch JOIN jobs USING(job_id)
                 WHERE lane_id = ?1 AND module_id = ?2",
                )?
                .query_row([lane, module], |r| r.get(0))
                .optional()?)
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

    /// Include lanes that have since been disabled or renamed.
    pub fn submitted_dag_lanes(&self) -> Result<Vec<String>> {
        self.read_single(|conn| {
            Ok(conn
                .prepare_cached(
                    "SELECT DISTINCT j.lane_id FROM job_leases l JOIN jobs j USING(job_id)
                 WHERE l.released_at_ms IS NULL AND l.lease_state = 'submitted'
                   AND l.reported_outcome IS NOT NULL AND j.capability = 'lean4:dag-module'
                   AND j.canary_kind IS NULL",
                )?
                .query_map([], |r| r.get(0))?
                .collect::<rusqlite::Result<_>>()?)
        })
    }

    pub fn owns_dag_module(&self, lane: &str, parent: &str, module: &str) -> Result<bool> {
        self.read_single(|conn| Ok(child_start(conn, lane, parent, module)?.is_some()))
    }

    /// Recover the dispatch list even if the parent's progress is unreadable.
    pub fn bound_dag_modules(&self, lane: &str, parent: &str) -> Result<Vec<String>> {
        self.read(|conn| {
            let (id, _) = find_dag(conn, lane, parent)?;
            Ok(conn
                .prepare_cached("SELECT module_id FROM dag_dispatch WHERE job_id = ?1")?
                .query_map([id], |r| r.get(0))?
                .collect::<rusqlite::Result<_>>()?)
        })
    }

    /// Non-expiring submissions left by an earlier driver. At startup the
    /// caller subtracts all orders still under review before retiring any.
    pub fn submitted_dag_modules(&self, lane: &str) -> Result<std::collections::HashSet<String>> {
        self.read(|conn| {
            Ok(conn
                .prepare_cached(
                    "SELECT j.request_id FROM job_leases l JOIN jobs j USING(job_id)
                 WHERE l.released_at_ms IS NULL AND l.lease_state = 'submitted'
                   AND l.reported_outcome IS NOT NULL AND j.capability = 'lean4:dag-module'
                   AND j.lane_id = ?1 AND j.canary_kind IS NULL",
                )?
                .query_map([lane], |r| r.get(0))?
                .collect::<rusqlite::Result<_>>()?)
        })
    }

    /// Read one consistent snapshot of child starts, independent of plan order.
    pub fn first_dag_start(
        &self,
        lane: &str,
        parent: &str,
        modules: &[String],
    ) -> Result<Option<u64>> {
        self.read(|conn| {
            let mut earliest = None;
            for id in modules {
                if let Some(Some(start)) = child_start(conn, lane, parent, id)? {
                    earliest = Some(earliest.unwrap_or(start).min(start));
                }
            }
            Ok(earliest.map(uint))
        })
    }

    /// Take the lease the final receipt of a DAG is signed for; then call `complete`
    /// (for `failed` or `infra_fault`) or [`Store::complete_dag_passed`] (for `passed`
    /// with a verified full-closure certificate digest). Ordinary `complete` refuses
    /// `passed` on a DAG. The lease does not expire. Calling again, for example after a
    /// crash, revokes the previous one and raises the epoch but not the attempt.
    pub fn settle_dag(
        &self,
        lane_id: &str,
        request_id: &str,
        worker_id: &str,
        now_ms: u64,
    ) -> Result<JobLease> {
        check(is_valid_worker_id(worker_id), "invalid worker_id")?;
        let now = int(now_ms)?;
        let (lane_id, request_id, worker_id) = (
            lane_id.to_owned(),
            request_id.to_owned(),
            worker_id.to_owned(),
        );
        self.write(Durability::Full, move |conn, ctx| {
            let (job_id, state) = find_dag(conn, &lane_id, &request_id)?;
            unsettled(state)?;
            take_back(conn, job_id, now)?;
            Ok(center_lease(conn, ctx, job_id, &worker_id, "center", now)?.job_lease())
        })
    }

    /// Retire a `lean4:dag-module` job without producing any receipt (idempotent).
    ///
    /// Releases any active lease (`lease_state = 'revoked'`) and transitions the
    /// module job to `exhausted` with `signed_payload = NULL`. Returns `Ok(true)`
    /// when the job was retired by this call, or `Ok(false)` if it was already in
    /// a terminal state. Refuses non-`lean4:dag-module` jobs with `StoreError::Invalid`.
    pub fn conclude_dag_module(
        &self,
        lane_id: &str,
        request_id: &str,
        now_ms: u64,
    ) -> Result<bool> {
        self.retire_module(lane_id, None, request_id, now_ms)
    }

    /// A missing child or a colliding, unrelated request is not ours to retire.
    pub fn conclude_dag_child(
        &self,
        lane: &str,
        parent: &str,
        module: &str,
        now_ms: u64,
    ) -> Result<bool> {
        self.retire_module(lane, Some(parent.to_owned()), module, now_ms)
    }

    fn retire_module(
        &self,
        lane_id: &str,
        parent: Option<String>,
        request_id: &str,
        now_ms: u64,
    ) -> Result<bool> {
        let now = int(now_ms)?;
        let (lane_id, request_id) = (lane_id.to_owned(), request_id.to_owned());
        self.write(Durability::Full, move |conn, ctx| {
            if let Some(parent) = parent {
                if child_start(conn, &lane_id, &parent, &request_id)?.is_none() {
                    return Ok(false);
                }
            }
            let found: Option<(i64, String, String, bool, Option<String>)> = conn
                .prepare_cached(
                    "SELECT j.job_id, j.capability, j.state, j.canary_kind IS NOT NULL, l.lease_id
                     FROM jobs j
                     LEFT JOIN job_leases l ON l.job_id = j.job_id AND l.released_at_ms IS NULL
                     WHERE j.lane_id = ?1 AND j.request_id = ?2",
                )?
                .query_row([&lane_id, &request_id], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
                })
                .optional()?;
            let (job_id, capability, state, canary, active_lease) =
                found.ok_or(StoreError::UnknownJob)?;
            check(capability == DAG_MODULE_CAPABILITY, "not a dag module job")?;
            let state: InternalJobState = parse_enum(state)?;
            if matches!(
                state,
                InternalJobState::Completed | InternalJobState::Exhausted
            ) {
                return Ok(false);
            }
            if let Some(lease_id) = active_lease {
                conn.prepare_cached(
                    "UPDATE job_leases SET lease_state = 'revoked', released_at_ms = ?2
                     WHERE lease_id = ?1",
                )?
                .execute(params![lease_id, now])?;
            }
            conn.prepare_cached(
                "UPDATE jobs SET state = 'exhausted', isolated = 0, updated_at_ms = ?2
                 WHERE job_id = ?1",
            )?
            .execute(params![job_id, now])?;
            if !canary {
                ctx.unsettled = ctx.unsettled.saturating_sub(1);
            }
            Ok(true)
        })
    }

    /// Record a `passed` verdict for a `lean4:dag-l2` job in `verifying_central`,
    /// gated by a verified full-closure certificate digest (`closure_sha256`, 64
    /// lowercase hex). Ordinary [`Store::complete`] refuses `passed` on `lean4:dag-l2`.
    ///
    /// Replaying the same receipt and `closure_sha256` on the winning lease returns
    /// `CompletionStatus::Replayed`; any other verdict or digest returns
    /// `StoreError::AlreadySettled`.
    pub fn complete_dag_passed(
        &self,
        lease: &LeaseRef,
        worker_id: &str,
        signed: SignedReceipt,
        closure_sha256: &str,
        now_ms: u64,
    ) -> Result<CompletionStatus> {
        check_lease(lease, worker_id)?;
        check(
            is_valid_sha256_hex(closure_sha256),
            "invalid closure_sha256",
        )?;
        check(
            signed.payload.len() <= MAX_RECEIPT_BYTES,
            "receipt too large",
        )?;
        check(is_valid_sha256_hex(&signed.mac), "invalid mac")?;
        check(
            signed.kid.as_deref().is_none_or(is_valid_identifier),
            "invalid kid",
        )?;
        let now = int(now_ms)?;
        let (lease, worker_id, closure_sha256) = (
            lease.clone(),
            worker_id.to_owned(),
            closure_sha256.to_owned(),
        );
        self.write(Durability::Full, move |conn, ctx| {
            let held = Held::fenced(conn, &lease, &worker_id)?;
            let is_dag: bool = held.capability == DAG_CAPABILITY
                && !held.canary
                && conn
                    .prepare_cached("SELECT EXISTS (SELECT 1 FROM dags WHERE job_id = ?1)")?
                    .query_row([held.job_id], |r| r.get(0))?;
            if !is_dag {
                return Err(StoreError::VerdictNotPermitted("job is not a dag"));
            }
            if held.state == InternalJobState::Completed {
                let status = replay_completion(conn, &held, &signed)?;
                let recorded: Option<String> = conn
                    .prepare_cached("SELECT kproof_sha256 FROM job_leases WHERE lease_id = ?1")?
                    .query_row([&held.lease.lease_id], |r| r.get(0))?;
                if recorded.as_deref() == Some(closure_sha256.as_str()) {
                    return Ok(status);
                }
                return Err(StoreError::AlreadySettled);
            }
            if held.state != InternalJobState::VerifyingCentral || held.released {
                return Err(StoreError::StaleLease("job is not awaiting a verdict"));
            }
            let receipt = check_receipt(&held, &signed)?;
            if receipt.capability != DAG_CAPABILITY || receipt.outcome != Outcome::Passed {
                return Err(StoreError::VerdictNotPermitted(
                    "complete_dag_passed requires a passed dag receipt",
                ));
            }
            if has_quorum(conn, &held.lease.lease_id)? {
                return Err(StoreError::VerdictNotPermitted("a quorum proves nothing"));
            }
            let result = DraftResult {
                outcome: Outcome::Passed,
                failure_class: None,
                detail: receipt.detail,
                worker_id: held.worker_id.clone(),
            };
            conn.prepare_cached(
                "UPDATE job_leases
                 SET released_at_ms = ?2, reported_outcome = 'passed', kproof_sha256 = ?3
                 WHERE lease_id = ?1",
            )?
            .execute(params![held.lease.lease_id, now, closure_sha256])?;
            settle(
                conn,
                ctx,
                &held,
                InternalJobState::Completed,
                &result,
                Some(&signed),
                now,
            )?;
            Ok(CompletionStatus::Completed)
        })
    }
}
