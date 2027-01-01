//! Acquire a lease, optionally charging its start in the same transaction.

use super::candidates::find_candidates;
use super::claimant;
use crate::convert::{after, int, uint};
use crate::db::{Durability, Store};
use crate::error::{Result, StoreError};
use crate::job_repo::queries::{active_lease_count, job_record, JOB_COLUMNS};
use crate::job_repo::transitions::charge_start;
use crate::job_repo::validation::check_ttl;
use crate::job_repo::{ClaimFilter, ClaimedJob, Held, JobLease};
use pmev_contract::edge_v2::LeaseRef;
use pmev_contract::pm_v1::format_lease_id;
use rusqlite::params;

impl Store {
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
        let policy = self.resource_policy();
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
        let policy = self.resource_policy();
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
}
