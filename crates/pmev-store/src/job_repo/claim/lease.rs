//! Acquire a lease, optionally charging its start in the same transaction.

use super::candidates::{check_filter, find_candidates, Probe};
use super::claimant;
use crate::canary_repo::DraftProgress;
use crate::convert::{after, int, uint};
use crate::db::{Durability, Store};
use crate::error::{Result, StoreError};
use crate::formal_repo::Reviewer;
use crate::job_repo::queries::{active_lease_count, job_record, JOB_COLUMNS};
use crate::job_repo::transitions::charge_start;
use crate::job_repo::validation::check_ttl;
use crate::job_repo::{ClaimFilter, ClaimedJob, Held, JobLease};
use crate::{formal_repo, FormalBinding, FormalPermit, FormalPurpose};
use pmev_contract::edge_v2::LeaseRef;
use pmev_contract::pm_v1::{format_lease_id, DRAFT_CAPABILITY};
use rusqlite::params;

enum Mode {
    Ordinary,
    IdleFormal(Option<pmev_contract::edge_v2::MemoryClass>, String),
    DraftProbe(DraftProgress),
    Restricted(FormalBinding, Option<String>),
    Reviewer(Reviewer),
}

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
        self.claim_filtered(filter, effective_slots, now_ms, Mode::Ordinary)
    }

    /// A named, confirmed formal question may occupy an idle node only.
    /// Recheck the actual sample, exposure, probation, reservations and
    /// zero other live leases under the same writer as the assignment.
    pub fn claim_idle_formal(
        &self,
        filter: ClaimFilter,
        class: Option<pmev_contract::edge_v2::MemoryClass>,
        canary_id: &str,
        now_ms: u64,
    ) -> Result<Option<ClaimedJob>> {
        super::idle::validate(&filter, true)?;
        self.claim_filtered(filter, 1, now_ms, Mode::IdleFormal(class, canary_id.into()))
    }

    /// The host recognizes one configured center worker for a pilot rerun.
    /// Ordinary trusted claims must not reserve it for another device sharing
    /// the same member. Configuration is supplied by the server, never a poll.
    pub fn claim_reviewer(
        &self,
        filter: ClaimFilter,
        effective_slots: u32,
        reviewer_worker_id: &str,
        now_ms: u64,
    ) -> Result<Option<ClaimedJob>> {
        check_filter(&filter)?;
        if !filter.trusted || filter.worker_id != reviewer_worker_id || filter.request_id.is_none()
        {
            return Ok(None);
        }
        self.claim_filtered(
            filter,
            effective_slots,
            now_ms,
            Mode::Reviewer(Reviewer::Rerun),
        )
    }

    /// In addition to explicit reruns, recover an unreserved, stalled pilot
    /// order. Stopping new admissions can waive only the waiting period.
    pub fn recover_pilot(
        &self,
        filter: ClaimFilter,
        effective_slots: u32,
        reviewer_worker_id: &str,
        stopped: bool,
        now_ms: u64,
    ) -> Result<Option<ClaimedJob>> {
        check_filter(&filter)?;
        if !filter.trusted || filter.worker_id != reviewer_worker_id || filter.request_id.is_none()
        {
            return Ok(None);
        }
        self.claim_filtered(
            filter,
            effective_slots,
            now_ms,
            Mode::Reviewer(Reviewer::Recover { stopped }),
        )
    }

    /// Reserve and lease a named draft probe in one transaction. Recheck
    /// the judge's progress snapshot and the worker's idle slot under the
    /// writer lock before consuming stock, including on a retry.
    pub fn claim_draft_probe(
        &self,
        filter: ClaimFilter,
        expected: &DraftProgress,
        now_ms: u64,
    ) -> Result<Option<ClaimedJob>> {
        check_filter(&filter)?;
        if filter.trusted
            || filter.request_id.is_none()
            || filter.capabilities.as_slice() != [DRAFT_CAPABILITY]
        {
            return Err(StoreError::Invalid("invalid draft probe filter"));
        }
        self.claim_filtered(filter, 1, now_ms, Mode::DraftProbe(expected.clone()))
    }

    /// Restricted L1 execution is opt-in for a specific order or examination.
    pub fn claim_formal(
        &self,
        filter: ClaimFilter,
        effective_slots: u32,
        permit: &FormalPermit,
        purpose: FormalPurpose,
        now_ms: u64,
    ) -> Result<Option<ClaimedJob>> {
        self.restricted_claim(filter, effective_slots, permit, purpose, None, now_ms)
    }

    /// An audit may use only the slot of this particular business pick.
    /// Re-check both orders under the writer before consuming its reservation.
    pub fn claim_audit(
        &self,
        filter: ClaimFilter,
        effective_slots: u32,
        permit: &FormalPermit,
        origin_request_id: &str,
        now_ms: u64,
    ) -> Result<Option<ClaimedJob>> {
        self.restricted_claim(
            filter,
            effective_slots,
            permit,
            FormalPurpose::Audit,
            Some(origin_request_id.to_owned()),
            now_ms,
        )
    }

    fn restricted_claim(
        &self,
        filter: ClaimFilter,
        effective_slots: u32,
        permit: &FormalPermit,
        purpose: FormalPurpose,
        replaced: Option<String>,
        now_ms: u64,
    ) -> Result<Option<ClaimedJob>> {
        check_filter(&filter)?;
        if filter.trusted
            || filter.worker_id != permit.worker_id
            || (purpose == FormalPurpose::Audit && replaced.is_none())
            || filter.request_id.is_none()
            || filter.lane_id != "L1"
            || filter.capabilities.as_slice() != ["lean4:l1"]
        {
            return Err(StoreError::Invalid("invalid restricted claim filter"));
        }
        let binding = FormalBinding {
            permit: permit.clone(),
            purpose,
        };
        self.claim_filtered(
            filter,
            effective_slots,
            now_ms,
            Mode::Restricted(binding, replaced),
        )
    }

    fn claim_filtered(
        &self,
        filter: ClaimFilter,
        effective_slots: u32,
        now_ms: u64,
        mode: Mode,
    ) -> Result<Option<ClaimedJob>> {
        let now = int(now_ms)?;
        let expires_at = after(now_ms, filter.start_ttl_ms)?;
        let policy = self.resource_policy();
        let durability = if !matches!(mode, Mode::Ordinary) {
            Durability::Full
        } else {
            Durability::Normal
        };
        self.write(durability, move |conn, ctx| {
            let who = claimant(conn, &filter.worker_id)?;
            if active_lease_count(conn, &filter.worker_id, now)? >= effective_slots {
                return Ok(None);
            }
            let (sample, formal, reviewer, replaced) = match &mode {
                Mode::Ordinary => (None, None, Reviewer::None, None),
                Mode::IdleFormal(class, _) => {
                    (Some(Probe::Idle(*class)), None, Reviewer::None, None)
                }
                Mode::Reviewer(reviewer) => (None, None, *reviewer, None),
                Mode::DraftProbe(p) => (Some(Probe::Draft(p)), None, Reviewer::None, None),
                Mode::Restricted(f, origin) => {
                    let replaced = if let Some(request) = origin {
                        let mut business = filter.clone();
                        business.request_id = Some(request.clone());
                        let Some(original) =
                            find_candidates(conn, &business, &who, policy, now, 1, None)?.pop()
                        else {
                            return Ok(None);
                        };
                        Some(original.job_id)
                    } else {
                        None
                    };
                    (
                        (f.purpose == FormalPurpose::Probe).then_some(Probe::Formal),
                        Some(f),
                        Reviewer::None,
                        replaced,
                    )
                }
            };
            let reserve = sample.is_some();
            let Some(found) = find_candidates(conn, &filter, &who, policy, now, 1, sample)?.pop()
            else {
                return Ok(None);
            };
            if let Mode::IdleFormal(_, id) = &mode {
                if !conn
                    .prepare_cached(
                        "SELECT EXISTS (SELECT 1 FROM canaries WHERE job_id=?1 AND canary_id=?2)",
                    )?
                    .query_row(params![found.job_id, id], |r| r.get::<_, bool>(0))?
                {
                    return Ok(None);
                }
            }
            if !formal_repo::can_claim(
                conn,
                &filter,
                &who.member_id,
                found.job_id,
                effective_slots,
                (formal, reviewer, replaced),
                now,
            )? {
                return Ok(None);
            }
            if matches!(mode, Mode::IdleFormal(..)) {
                conn.prepare_cached("UPDATE workers SET canary_due=1 WHERE worker_id=?1")?
                    .execute([&filter.worker_id])?;
            }
            if reserve {
                // probe_sql required this worker or an unassigned sample.
                // A previous owner cannot be changed, even to the same id.
                conn.prepare_cached(
                    "UPDATE canaries SET worker_id = ?2, assigned_at_ms = ?3
                     WHERE job_id = ?1 AND worker_id IS NULL",
                )?
                .execute(params![found.job_id, filter.worker_id, now])?;
            }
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
            if let Some(formal) = formal {
                formal_repo::bind(conn, &lease_id, formal, &who.version)?;
            }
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
            let Some(found) = find_candidates(conn, &filter, &who, policy, now, 1, None)?.pop()
            else {
                return Ok(None);
            };
            if !formal_repo::can_claim(
                conn,
                &filter,
                &who.member_id,
                found.job_id,
                u32::MAX,
                (None, Reviewer::None, None),
                now,
            )? {
                return Ok(None);
            }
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
