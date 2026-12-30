//! Candidate selection, resource backoff and atomic claims.

use super::queries::{active_lease_count, job_record, tier, JOB_COLUMNS};
use super::transitions::charge_start;
use super::validation::check_ttl;
use super::{ClaimFilter, Claimant, ClaimedJob, Held, JobCandidate, JobLease, WaitingJob};
use crate::convert::{after, check, int, small, uint};
use crate::dag_repo::{DAG_CAPABILITY, DAG_MODULE_CAPABILITY};
use crate::db::{Durability, Store};
use crate::error::{Result, StoreError};
use pmev_contract::edge_v2::LeaseRef;
use pmev_contract::pm_v1::{
    format_lease_id, is_valid_identifier, is_valid_worker_id, DRAFT_CAPABILITY,
};
use pmev_contract::tier::MemoryTier;
use rusqlite::{named_params, params, Connection, OptionalExtension};
use std::collections::BTreeMap;

const MAX_CAPABILITIES: usize = 16;
const MAX_ENVIRONMENTS: usize = 256;

impl Claimant {
    fn resource_profile(&self, policy: crate::db::ResourcePolicy) -> Vec<u8> {
        // resource_backoff.sql compares the fixed 32-byte runtime prefix
        // separately when an edge and a center run different worker versions.
        [policy.runtime.as_slice(), self.version.as_bytes()].concat()
    }
}

pub(crate) fn claimant(conn: &Connection, worker_id: &str) -> Result<Claimant> {
    let (member_id, memory_tier, trust, version): (String, i64, String, String) = conn
        .prepare_cached(
            "SELECT member_id, memory_tier, trust_state, COALESCE(client_version, '') FROM workers WHERE worker_id = ?1",
        )?
        .query_row([worker_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
        .optional()?
        .ok_or(StoreError::UnknownWorker)?;
    if trust == "quarantined" {
        return Err(StoreError::WorkerQuarantined);
    }
    Ok(Claimant {
        member_id,
        version,
        tier: tier(memory_tier)?,
    })
}

const RESOURCE_GATE: &str = include_str!("../resource_backoff.sql");

/// Query for the eligible jobs of one capability and tier, in dispatch
/// order. That is one ordered range of `idx_jobs_dispatch`, or a single job when
/// `named`. The planner prefers other indexes on its own, so the index is forced;
/// being partial, it also needs its WHERE terms repeated.
pub(super) fn candidate_sql(named: bool) -> String {
    let (index, scope) = if named {
        (
            "",
            "j.request_id = :request AND (j.canary_kind IS NULL OR EXISTS
                (SELECT 1 FROM canaries c WHERE c.job_id = j.job_id AND c.worker_id = :worker))",
        )
    } else {
        (
            "INDEXED BY idx_jobs_dispatch",
            "j.canary_kind IS NULL AND :request IS NULL",
        )
    };
    format!(
        "SELECT j.request_id, j.required_closure_id, j.minhash_a1, j.minhash_a2, j.minhash_a3,
                j.est_peak_ram_mb, j.priority, j.created_at_ms, j.job_id,
                j.authoritative_attempts, j.last_epoch, j.queue_at_ms
         FROM jobs j {index}
         WHERE {scope} AND j.state = 'queued' AND j.lane_id = :lane
           AND j.capability = :capability AND j.min_memory_tier = :tier
           AND j.est_peak_ram_mb <= :memory_cap
           AND (j.submitter_member_id IS NULL
                OR j.submitter_member_id <> :member COLLATE NOCASE)
           AND j.isolated = 0 AND j.hold_until_ms <= :now
           AND (:trusted OR NOT j.trusted_only AND NOT j.center_only
                AND j.authoritative_attempts < j.max_attempts)
           AND j.environment_id IN (SELECT value FROM json_each(:environments))
           AND {RESOURCE_GATE}
           AND NOT EXISTS (SELECT 1 FROM job_leases l WHERE l.job_id = j.job_id AND (
                (l.worker_id = :worker AND l.retry_at_ms > :now)
                OR (l.member_id = :member COLLATE NOCASE AND (
                    l.member_retry_at_ms > :now OR l.reported_outcome = 'failed' OR (l.member_excluded AND NOT :trusted)))))
         ORDER BY j.priority DESC, j.queue_at_ms, j.job_id LIMIT :limit"
    )
}

fn find_candidates(
    conn: &Connection,
    filter: &ClaimFilter,
    who: &Claimant,
    policy: crate::db::ResourcePolicy,
    now: i64,
    limit: u32,
) -> Result<Vec<JobCandidate>> {
    let profile = who.resource_profile(policy);
    let mut found = Vec::new();
    let environments = serde_json::to_string(&filter.environment_ids)
        .map_err(|_| StoreError::Invalid("invalid environment_ids"))?;
    let mut stmt = conn.prepare_cached(&candidate_sql(filter.request_id.is_some()))?;
    // The center builds a DAG; no worker can take one as a whole.
    for capability in filter.capabilities.iter().filter(|c| *c != DAG_CAPABILITY) {
        for min_memory_tier in MemoryTier::ALL.into_iter().filter(|t| *t <= who.tier) {
            let mut rows = stmt.query(named_params! {
                ":request": filter.request_id,
                ":profile": profile,
                ":worker_tier": who.tier.as_u8(),
                ":window": if matches!(capability.as_str(), DRAFT_CAPABILITY | DAG_MODULE_CAPABILITY) { 0 } else { policy.window_ms },
                ":lane": filter.lane_id,
                ":capability": capability,
                ":tier": min_memory_tier.as_u8(),
                ":memory_cap": filter.memory_cap_mb,
                ":member": who.member_id,
                ":worker": filter.worker_id,
                ":trusted": filter.trusted,
                ":environments": environments,
                ":now": now,
                ":limit": limit,
            })?;
            while let Some(r) = rows.next()? {
                let hash = |index| -> Result<u64> { Ok(r.get::<_, i64>(index)? as u64) };
                found.push(JobCandidate {
                    request_id: r.get(0)?,
                    required_closure_id: r.get(1)?,
                    minhash: [hash(2)?, hash(3)?, hash(4)?],
                    min_memory_tier,
                    est_peak_ram_mb: small(r.get(5)?),
                    priority: r.get(6)?,
                    created_at_ms: uint(r.get(7)?),
                    queue_at_ms: r.get(11)?,
                    job_id: r.get(8)?,
                    attempts: small(r.get(9)?),
                    last_epoch: r.get(10)?,
                });
            }
        }
    }
    found.sort_by_key(|c| (std::cmp::Reverse(c.priority), c.queue_at_ms, c.job_id));
    found.truncate(limit as usize);
    Ok(found)
}

fn check_filter(filter: &ClaimFilter) -> Result<()> {
    check(is_valid_identifier(&filter.lane_id), "invalid lane_id")?;
    check(is_valid_worker_id(&filter.worker_id), "invalid worker_id")?;
    check(
        (1..=MAX_CAPABILITIES).contains(&filter.capabilities.len())
            && filter.capabilities.iter().all(|c| is_valid_identifier(c)),
        "invalid capabilities",
    )?;
    check(
        filter.environment_ids.len() <= MAX_ENVIRONMENTS
            && filter
                .environment_ids
                .iter()
                .all(|e| is_valid_identifier(e)),
        "invalid environment_ids",
    )?;
    check(
        (1..=64).contains(&filter.ip_prefix_16.len()),
        "invalid ip_prefix_16",
    )?;
    check(filter.memory_cap_mb >= 1, "invalid memory_cap_mb")?;
    check_ttl(filter.start_ttl_ms)
}

impl Store {
    /// Jobs this worker could claim now, best first. A later `claim` with the chosen
    /// `request_id` checks everything again.
    pub fn candidates(
        &self,
        filter: &ClaimFilter,
        now_ms: u64,
        limit: u32,
    ) -> Result<Vec<JobCandidate>> {
        check_filter(filter)?;
        let now = int(now_ms)?;
        self.read(|conn| {
            let who = claimant(conn, &filter.worker_id)?;
            find_candidates(
                conn,
                filter,
                &who,
                self.inner.resources,
                now,
                limit.clamp(1, 1_024),
            )
        })
    }

    /// Lease the best eligible job. Atomically rules out the submitter, members who
    /// already reported a failure, workers that are backing off and, unless
    /// `trusted`, excluded members and jobs reserved for trusted nodes. Does
    /// not reap expired leases.
    pub fn claim(&self, filter: ClaimFilter, now_ms: u64) -> Result<Option<ClaimedJob>> {
        self.claim_with_slots(filter, u32::MAX, now_ms)
    }

    /// Claim for an edge poll under its negotiated total slot ceiling. The
    /// planning snapshot may predate another lease for this same worker.
    pub fn claim_with_slots(
        &self,
        filter: ClaimFilter,
        effective_slots: u32,
        now_ms: u64,
    ) -> Result<Option<ClaimedJob>> {
        // Idle polls stay off the writer.
        if self.candidates(&filter, now_ms, 1)?.is_empty() {
            return Ok(None);
        }
        let now = int(now_ms)?;
        let expires_at = after(now_ms, filter.start_ttl_ms)?;
        let policy = self.inner.resources;
        self.write(Durability::Normal, move |conn, ctx| {
            let who = claimant(conn, &filter.worker_id)?;
            if active_lease_count(conn, &filter.worker_id, now)? >= effective_slots {
                return Ok(None);
            }
            let Some(found) = find_candidates(conn, &filter, &who, policy, now, 1)?.pop() else {
                return Ok(None);
            };
            Held::fence_expired(conn, &filter.worker_id, now)?;
            let attempt = found.attempts + 1;
            let epoch = found
                .last_epoch
                .checked_add(1)
                .ok_or_else(|| StoreError::BadRecord("epoch overflow".into()))?;
            let lease_id = format_lease_id(ctx.take_lease_seq()?);
            conn.prepare_cached(
                "INSERT INTO job_leases (lease_id, job_id, worker_id, member_id, ip_prefix_16,
                    worker_tier, epoch, attempt_no, acquired_at_ms, expires_at_ms, memory_cap_mb,
                    trusted, claim_resource_profile)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            )?
            .execute(params![
                lease_id,
                found.job_id,
                filter.worker_id,
                who.member_id,
                filter.ip_prefix_16,
                who.tier.as_u8(),
                epoch,
                attempt,
                now,
                expires_at,
                filter.memory_cap_mb,
                filter.trusted,
                who.resource_profile(policy),
            ])?;
            conn.prepare_cached(
                "UPDATE jobs SET state = 'leased', last_epoch = ?2, updated_at_ms = ?3
                 WHERE job_id = ?1",
            )?
            .execute(params![found.job_id, epoch, now])?;
            let mut stmt = conn.prepare_cached(&format!(
                "SELECT {JOB_COLUMNS} FROM jobs j WHERE j.job_id = ?1"
            ))?;
            let mut rows = stmt.query([found.job_id])?;
            let job = rows
                .next()?
                .map(job_record)
                .transpose()?
                .ok_or(StoreError::UnknownJob)?;
            Ok(Some(ClaimedJob {
                lease: JobLease {
                    lease_id,
                    request_id: found.request_id,
                    worker_id: filter.worker_id,
                    epoch: uint(epoch),
                    attempt,
                    acquired_at_ms: uint(now),
                    expires_at_ms: uint(expires_at),
                },
                job,
            }))
        })
    }

    /// Atomically claim and immediately start a matching job in a single `Durability::Normal`
    /// transaction. Coalescing `claim` + `start` eliminates one full `WriterLoop` round-trip
    /// and duplicate `jobs`/`job_leases` B-tree updates per job while preserving exact
    /// `charge_start` attempt/deadline/give-up accounting.
    pub fn claim_and_start(
        &self,
        filter: ClaimFilter,
        lease_ttl_ms: u64,
        now_ms: u64,
    ) -> Result<Option<ClaimedJob>> {
        check_ttl(lease_ttl_ms)?;
        if self.candidates(&filter, now_ms, 1)?.is_empty() {
            return Ok(None);
        }
        let now = int(now_ms)?;
        let initial_expires = after(now_ms, filter.start_ttl_ms)?;
        let run_expires = after(now_ms, lease_ttl_ms)?;
        let policy = self.inner.resources;
        self.write(Durability::Normal, move |conn, ctx| {
            let who = claimant(conn, &filter.worker_id)?;
            let Some(found) = find_candidates(conn, &filter, &who, policy, now, 1)?.pop() else {
                return Ok(None);
            };
            Held::fence_expired(conn, &filter.worker_id, now)?;
            let attempt = found.attempts + 1;
            let epoch = found
                .last_epoch
                .checked_add(1)
                .ok_or_else(|| StoreError::BadRecord("epoch overflow".into()))?;
            let lease_id = format_lease_id(ctx.take_lease_seq()?);
            conn.prepare_cached(
                "INSERT INTO job_leases (lease_id, job_id, worker_id, member_id, ip_prefix_16,
                    worker_tier, epoch, attempt_no, acquired_at_ms, expires_at_ms, memory_cap_mb,
                    trusted, claim_resource_profile)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            )?
            .execute(params![
                lease_id,
                found.job_id,
                filter.worker_id,
                who.member_id,
                filter.ip_prefix_16,
                who.tier.as_u8(),
                epoch,
                attempt,
                now,
                initial_expires,
                filter.memory_cap_mb,
                filter.trusted,
                who.resource_profile(policy),
            ])?;
            conn.prepare_cached(
                "UPDATE jobs SET state = 'leased', last_epoch = ?2, updated_at_ms = ?3
                 WHERE job_id = ?1",
            )?
            .execute(params![found.job_id, epoch, now])?;

            let lease_ref = LeaseRef {
                lease_id: lease_id.clone(),
                request_id: found.request_id.clone(),
                epoch: uint(epoch),
                attempt,
            };
            let mut held = Held::fenced(conn, &lease_ref, &filter.worker_id)?;
            let capped_expires = run_expires.min(held.run_cap(now, ctx)?);
            charge_start(conn, ctx, &mut held, capped_expires, now)?;

            let mut stmt = conn.prepare_cached(&format!(
                "SELECT {JOB_COLUMNS} FROM jobs j WHERE j.job_id = ?1"
            ))?;
            let mut rows = stmt.query([found.job_id])?;
            let job = rows
                .next()?
                .map(job_record)
                .transpose()?
                .ok_or(StoreError::UnknownJob)?;
            Ok(Some(ClaimedJob {
                lease: JobLease {
                    lease_id,
                    request_id: found.request_id,
                    worker_id: filter.worker_id,
                    epoch: uint(epoch),
                    attempt,
                    acquired_at_ms: uint(now),
                    expires_at_ms: uint(held.expires_at_ms),
                },
                job,
            }))
        })
    }

    /// Keep a cooled queue prefix from taking all the scheduler's picks. This
    /// snapshot is advisory. Both claim paths check the same gate under the
    /// writer lock, even when an offer changes between planning and claiming.
    pub fn mark_resource_backoffs(
        &self,
        jobs: &mut [WaitingJob],
        offers: &[(&str, u32)],
        now_ms: u64,
    ) -> Result<()> {
        let policy = self.inner.resources;
        if policy.window_ms == 0 || jobs.is_empty() || offers.is_empty() {
            return Ok(());
        }
        let now = int(now_ms)?;
        self.read(|conn| {
            // Use the same two-confirmation predicate as claim. The preview must
            // never hide a worker after only one historical report.
            let affected: Vec<usize> = jobs
                .iter()
                .enumerate()
                .filter(|(_, job)| {
                    job.first_started_at_ms.is_none()
                        && !matches!(
                            job.capability.as_str(),
                            DRAFT_CAPABILITY | DAG_MODULE_CAPABILITY
                        )
                })
                .map(|(index, _)| index)
                .collect();
            if affected.is_empty() {
                return Ok(());
            }
            let mut groups = BTreeMap::new();
            for &(worker, cap) in offers {
                let who = match claimant(conn, worker) {
                    Ok(who) => who,
                    Err(StoreError::UnknownWorker | StoreError::WorkerQuarantined) => continue,
                    Err(e) => return Err(e),
                };
                groups
                    .entry((who.resource_profile(policy), who.tier.as_u8(), cap))
                    .or_insert_with(Vec::new)
                    .push(worker);
            }
            let mut eligible = conn.prepare_cached(&format!(
                "SELECT {} FROM jobs j WHERE j.job_id = :job",
                RESOURCE_GATE
            ))?;
            for index in affected {
                let job = &mut jobs[index];
                for ((profile, tier, cap), workers) in &groups {
                    let mut allowed = |worker: Option<&str>| {
                        eligible.query_row(
                            named_params! {
                                ":job": job.cursor.job_id, ":now": now, ":window": policy.window_ms,
                                ":profile": profile, ":worker_tier": tier, ":memory_cap": cap,
                                ":worker": worker,
                            },
                            |row| row.get::<_, bool>(0),
                        )
                    };
                    // NULL includes every edge worker. If even that history
                    // is insufficient, the whole group can run. An empty ID
                    // matches none, leaving only the profile-wide evidence.
                    if workers.len() > 1 && allowed(None)? {
                        continue;
                    }
                    let all = workers.len() > 1 && !allowed(Some(""))?;
                    for &worker in workers {
                        if all || !allowed(Some(worker))? {
                            job.backing_off.push(worker.to_owned());
                        }
                    }
                }
            }
            Ok(())
        })
    }
}
