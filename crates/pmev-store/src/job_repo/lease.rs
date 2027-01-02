//! Payload access, lease start, renewal, return and revocation.

use super::transitions::{charge_start, requeue, Charge, RequeueOrder};
use super::validation::check_ttl;
use super::{
    check_lease, release_lease, Bar, Held, JobLease, LeaseState, Reported, MAX_TTL_MS, NEVER,
};
use crate::canary_repo::end_canary;
use crate::convert::{after, check, int, uint};
use crate::db::{Durability, Store, WriterCtx};
use crate::error::{Result, StoreError};
use pmev_contract::edge_v2::LeaseRef;
use pmev_contract::pm_v1::{format_lease_id, ExecutionLease, LeanPayload, DRAFT_CAPABILITY};
use rusqlite::{params, Connection, OptionalExtension};

impl JobLease {
    /// With the real request ID, as all store calls expect it. Workers know the job
    /// only by its handle; the edge translates.
    pub fn lease_ref(&self) -> LeaseRef {
        LeaseRef {
            lease_id: self.lease_id.clone(),
            request_id: self.request_id.clone(),
            epoch: self.epoch,
            attempt: self.attempt,
        }
    }

    /// For building receipts. The times are milliseconds.
    pub fn execution_lease(&self) -> ExecutionLease {
        ExecutionLease {
            lease_id: self.lease_id.clone(),
            request_id: self.request_id.clone(),
            worker_id: self.worker_id.clone(),
            epoch: self.epoch,
            attempt: self.attempt,
            acquired_at: self.acquired_at_ms,
            expires_at: self.expires_at_ms,
        }
    }
}

impl Store {
    /// Before recovery, release any pilot rerun held by an old reviewer
    /// and return any pre-upgrade premature center claim to the ordinary queue.
    /// A submitted lease with an uncertain host decision is never replaced.
    pub fn reconcile_reviewer(&self, worker_id: &str, now_ms: u64) -> Result<u32> {
        check(
            pmev_contract::pm_v1::is_valid_worker_id(worker_id),
            "invalid formal reviewer",
        )?;
        let now = int(now_ms)?;
        let worker = worker_id.to_owned();
        self.write(Durability::Full, move |conn, _| {
            let ids = conn
                .prepare_cached(
                    "SELECT l.lease_id FROM job_leases l JOIN jobs j USING(job_id)
                     WHERE l.released_at_ms IS NULL AND l.trusted
                       AND (l.worker_id<>?1 OR NOT j.center_only)",
                )?
                .query_map([worker], |r| r.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let mut released = 0;
            for id in ids {
                let held = Held::load(conn, &id)?.ok_or(StoreError::UnknownJob)?;
                if !crate::formal_repo::is_pilot(conn, held.job_id)?
                    || crate::formal_repo::frozen(conn, &held)?
                {
                    continue;
                }
                // Changing reviewers is not a worker fault. The configured
                // reviewer and lease epoch fence the old assignment; a
                // permanent retry bar would also prevent switching back.
                release_lease(
                    conn,
                    &held,
                    LeaseState::Revoked,
                    Bar::Nobody,
                    &Reported::default(),
                    now,
                )?;
                // Preserve the prior fallback decision. Restart alone never
                // authorizes the center to claim a normal order.
                requeue(conn, &held, Charge::GiveBack, RequeueOrder::Preserve, now)?;
                released += 1;
            }
            Ok(released)
        })
    }

    pub(crate) fn parse_payload(&self, sha256: &str) -> Result<LeanPayload> {
        serde_json::from_slice(&self.inner.payloads.load(sha256)?)
            .map_err(|_| StoreError::Corrupt("stored payload is invalid".into()))
    }

    /// Read a payload without a lease. For the center only; never expose it to
    /// workers, which use [`Store::leased_payload`].
    pub fn load_payload(&self, lane_id: &str, request_id: &str) -> Result<LeanPayload> {
        let sha256: Option<String> = self.read(|conn| {
            Ok(conn
                .prepare_cached(
                    "SELECT payload_sha256 FROM jobs WHERE lane_id = ?1 AND request_id = ?2",
                )?
                .query_row([lane_id, request_id], |r| r.get(0))
                .optional()?)
        })?;
        self.parse_payload(&sha256.ok_or(StoreError::UnknownJob)?)
    }

    /// Return the deadline while an upload may still belong to the worker.
    /// Release and slot reassignment are final. A UTC observation alone is not.
    pub fn pending_upload_expiry(&self, lease_id: &str) -> Result<Option<u64>> {
        self.read(|conn| {
            Ok(Held::load(conn, lease_id)?
                .filter(|h| {
                    !h.released && !h.expired_at_claim && h.lease_state == LeaseState::Started
                })
                .map(|h| uint(h.expires_at_ms)))
        })
    }

    /// Payload for the holder of a running lease, without the submitter.
    pub fn leased_payload(
        &self,
        lease: &LeaseRef,
        worker_id: &str,
        now_ms: u64,
    ) -> Result<LeanPayload> {
        check_lease(lease, worker_id)?;
        let now = int(now_ms)?;
        let sha256 = self.read(|conn| {
            let held = Held::fenced(conn, lease, worker_id)?;
            held.running(now)?;
            crate::formal_repo::check_current(conn, &held, now)?;
            Ok(held.payload_sha256)
        })?;
        let mut payload = self.parse_payload(&sha256)?;
        payload.submitter_member_id = None;
        Ok(payload)
    }

    /// Payload for the holder of a started, still-running lease, without the submitter.
    /// Rejects unstarted (`LeaseState::Claimed`) leases with [`StoreError::NotStarted`]
    /// in the same read transaction as the fencing and expiry checks.
    pub fn started_payload(
        &self,
        lease: &LeaseRef,
        worker_id: &str,
        now_ms: u64,
    ) -> Result<LeanPayload> {
        check_lease(lease, worker_id)?;
        let now = int(now_ms)?;
        let sha256 = self.read(|conn| {
            let held = Held::fenced(conn, lease, worker_id)?;
            held.running(now)?;
            crate::formal_repo::check_current(conn, &held, now)?;
            if held.lease_state != LeaseState::Started {
                return Err(StoreError::NotStarted);
            }
            Ok(held.payload_sha256)
        })?;
        let mut payload = self.parse_payload(&sha256)?;
        payload.submitter_member_id = None;
        Ok(payload)
    }

    /// Begin execution. This is what consumes the attempt. Repeating the call
    /// changes nothing. Returns the time the lease expires.
    pub fn start(
        &self,
        lease: &LeaseRef,
        worker_id: &str,
        lease_ttl_ms: u64,
        now_ms: u64,
    ) -> Result<u64> {
        check_lease(lease, worker_id)?;
        check_ttl(lease_ttl_ms)?;
        let (now, expires_at) = (int(now_ms)?, after(now_ms, lease_ttl_ms)?);
        let (lease, worker_id) = (lease.clone(), worker_id.to_owned());
        self.write(Durability::Normal, move |conn, ctx| {
            let mut held = Held::fenced(conn, &lease, &worker_id)?;
            held.running(now)?;
            crate::formal_repo::check_current(conn, &held, now)?;
            if held.lease_state == LeaseState::Claimed {
                let expires_at = expires_at.min(held.run_cap(now, ctx)?);
                charge_start(conn, ctx, &mut held, expires_at, now)?;
            }
            Ok(uint(held.expires_at_ms))
        })
    }

    /// Let a started lease be renewed for longer, because its worker began to upload a
    /// large certificate, see decision D36. Compute `extension_ms` from the checked size.
    /// Works once per lease: the first value stands and later calls change nothing.
    /// Returns the latest time the lease can be renewed to. This does not renew it.
    pub fn extend_for_upload(
        &self,
        lease: &LeaseRef,
        worker_id: &str,
        extension_ms: u64,
        now_ms: u64,
    ) -> Result<u64> {
        check_lease(lease, worker_id)?;
        check(extension_ms <= MAX_TTL_MS, "invalid extension_ms")?;
        let (now, extension) = (int(now_ms)?, int(extension_ms)?);
        let (lease, worker_id) = (lease.clone(), worker_id.to_owned());
        self.write(Durability::Normal, move |conn, ctx| {
            let mut held = Held::fenced(conn, &lease, &worker_id)?;
            held.running(now)?;
            crate::formal_repo::check_current(conn, &held, now)?;
            let started_at = held.started_at_ms.ok_or(StoreError::NotStarted)?;
            if held.upload_extension_ms.is_none() {
                conn.prepare_cached(
                    "UPDATE job_leases SET upload_extension_ms = ?2 WHERE lease_id = ?1",
                )?
                .execute(params![held.lease.lease_id, extension])?;
                held.upload_extension_ms = Some(extension);
            }
            Ok(uint(held.run_cap(started_at, ctx)?))
        })
    }

    /// Extend a lease to `now + ttl`, but not beyond `max_unstarted_ms` after the
    /// claim or, once started, the job's timeout plus `run_grace_ms` after the start
    /// (both in [`StoreOptions`](crate::StoreOptions)). Returns the time it expires.
    pub fn renew(
        &self,
        lease: &LeaseRef,
        worker_id: &str,
        lease_ttl_ms: u64,
        now_ms: u64,
    ) -> Result<u64> {
        check_lease(lease, worker_id)?;
        check_ttl(lease_ttl_ms)?;
        let (now, wanted) = (int(now_ms)?, after(now_ms, lease_ttl_ms)?);
        let (lease, worker_id) = (lease.clone(), worker_id.to_owned());
        self.write(Durability::Normal, move |conn, ctx| {
            let held = Held::fenced(conn, &lease, &worker_id)?;
            held.running(now)?;
            crate::formal_repo::check_current(conn, &held, now)?;
            let expires_at = if held.lease_state == LeaseState::Claimed {
                let cap = after(uint(held.acquired_at_ms), ctx.max_unstarted_ms)?;
                wanted.min(cap.max(held.expires_at_ms))
            } else {
                wanted.min(held.run_cap(held.started_at_ms.unwrap_or(held.acquired_at_ms), ctx)?)
            };
            if expires_at != held.expires_at_ms {
                conn.prepare_cached(
                    "UPDATE job_leases SET expires_at_ms = ?2 WHERE lease_id = ?1",
                )?
                .execute(params![held.lease.lease_id, expires_at])?;
            }
            Ok(uint(expires_at))
        })
    }

    /// The node gives a lease back before `start`. Costs no attempt. The worker may not
    /// claim this job again before `retry_after_ms` has passed; `None` means never.
    /// Counts like a lease that expired unstarted: from the second one for this job on,
    /// the whole member waits and it adds to `member_faults`, see decision D35.
    /// Repeating the call succeeds.
    pub fn decline(
        &self,
        lease: &LeaseRef,
        worker_id: &str,
        retry_after_ms: Option<u64>,
        now_ms: u64,
    ) -> Result<()> {
        self.hand_back(lease, worker_id, retry_after_ms, false, now_ms)
    }

    /// The center takes an unstarted lease back for reasons of its own, for example
    /// because it could not be delivered. Like `decline`, but never held against the
    /// member. See `postpone` for trouble with the job itself.
    pub fn give_back(
        &self,
        lease: &LeaseRef,
        worker_id: &str,
        retry_after_ms: u64,
        now_ms: u64,
    ) -> Result<()> {
        self.hand_back(lease, worker_id, Some(retry_after_ms), true, now_ms)
    }

    fn hand_back(
        &self,
        lease: &LeaseRef,
        worker_id: &str,
        retry_after_ms: Option<u64>,
        by_center: bool,
        now_ms: u64,
    ) -> Result<()> {
        check_lease(lease, worker_id)?;
        let now = int(now_ms)?;
        let retry_at = match retry_after_ms {
            Some(delay) => after(now_ms, delay)?,
            None => NEVER,
        };
        let (lease, worker_id) = (lease.clone(), worker_id.to_owned());
        self.write(Durability::Normal, move |conn, ctx| {
            let held = Held::fenced(conn, &lease, &worker_id)?;
            if held.lease_state == LeaseState::Declined {
                return Ok(());
            }
            held.running(now)?;
            if held.lease_state != LeaseState::Claimed {
                return Err(StoreError::AlreadyStarted);
            }
            let bar = if by_center {
                held.mark_given_back(conn)?;
                // A zero-delay return must not strand an undelivered exam
                // behind the release timestamp if the center clock moves back.
                if retry_after_ms == Some(0) && held.canary && admission_probe(conn, &held)? {
                    Bar::Nobody
                } else {
                    Bar::Worker(retry_at)
                }
            } else if held.mark_hoarded(conn, false)? {
                Bar::Both {
                    worker: retry_at,
                    member: after(now_ms, ctx.member_backoff_ms)?,
                }
            } else {
                Bar::Worker(retry_at)
            };
            let none = Reported::default();
            release_lease(conn, &held, LeaseState::Declined, bar, &none, now)?;
            if held.canary && retry_at == NEVER {
                // No other worker may take it.
                return end_canary(conn, held.job_id, now);
            }
            requeue(conn, &held, Charge::Keep, RequeueOrder::Preserve, now).map(drop)
        })
    }
}

// An audit or an ordinary job on the same lane keeps its retry rules.
fn admission_probe(conn: &Connection, held: &Held) -> Result<bool> {
    let kind = match (held.is_draft(), held.capability.as_str()) {
        (true, DRAFT_CAPABILITY) => "draft_probe",
        (false, "lean4:l1") => "formal_probe",
        _ => return Ok(false),
    };
    Ok(conn
        .prepare_cached("SELECT canary_kind = ?2 FROM jobs WHERE job_id = ?1")?
        .query_row(params![held.job_id, kind], |row| row.get(0))?)
}

/// Give the center a lease of its own on a queued job, to sign a verdict no worker
/// reported. It runs nothing, so it uses an attempt only if there was none yet.
pub(crate) fn center_lease(
    conn: &Connection,
    ctx: &mut WriterCtx,
    job_id: i64,
    worker_id: &str,
    member_id: &str,
    now: i64,
) -> Result<Held> {
    let lease_id = format_lease_id(ctx.take_lease_seq()?);
    conn.prepare_cached(
        "UPDATE jobs SET state = 'verifying_central', last_epoch = last_epoch + 1,
                authoritative_attempts = MAX(authoritative_attempts, 1), updated_at_ms = ?2,
                first_started_at_ms = COALESCE(first_started_at_ms, ?2)
         WHERE job_id = ?1 AND state = 'queued'",
    )?
    .execute(params![job_id, now])?;
    conn.prepare_cached(
        "INSERT INTO job_leases (lease_id, job_id, worker_id, member_id, ip_prefix_16, worker_tier,
            memory_cap_mb, epoch, attempt_no, lease_state, acquired_at_ms, started_at_ms,
            expires_at_ms)
         SELECT ?2, job_id, ?3, ?4, 'center', min_memory_tier,
                MAX(est_peak_ram_mb, 1), last_epoch,
                authoritative_attempts, 'submitted', ?5, ?5, ?6
         FROM jobs WHERE job_id = ?1 AND state = 'verifying_central'",
    )?
    .execute(params![job_id, lease_id, worker_id, member_id, now, NEVER])?;
    Held::load(conn, &lease_id)?.ok_or(StoreError::UnknownJob)
}

/// Put a job the center holds back into the queue, at no cost.
pub(crate) fn take_back(conn: &Connection, job_id: i64, now: i64) -> Result<()> {
    let lease_id: Option<String> = conn
        .prepare_cached(
            "SELECT lease_id FROM job_leases WHERE job_id = ?1 AND released_at_ms IS NULL",
        )?
        .query_row([job_id], |r| r.get(0))
        .optional()?;
    let Some(lease_id) = lease_id else {
        return Ok(());
    };
    let held = Held::load(conn, &lease_id)?.ok_or(StoreError::UnknownJob)?;
    let none = Reported::default();
    release_lease(
        conn,
        &held,
        LeaseState::Revoked,
        Bar::Worker(NEVER),
        &none,
        now,
    )?;
    requeue(conn, &held, Charge::GiveBack, RequeueOrder::Preserve, now).map(drop)
}

/// An order still waiting for host arbitration may already have won there.
/// Only a durable denial allows us to replace such a lease.
pub(crate) fn revoke_formal_lease(conn: &Connection, held: &Held, now: i64) -> Result<()> {
    if held.released || crate::formal_repo::frozen(conn, held)? {
        return Ok(());
    }
    release_lease(
        conn,
        held,
        LeaseState::Revoked,
        Bar::Member(NEVER),
        &Reported::default(),
        now,
    )?;
    if held.canary {
        return end_canary(conn, held.job_id, now);
    }
    conn.execute(
        "UPDATE jobs SET center_only=1 WHERE job_id=?1",
        [held.job_id],
    )?;
    requeue(conn, held, Charge::GiveBack, RequeueOrder::Preserve, now).map(drop)
}

/// Take all running leases away from a worker. The jobs lose no attempt, so a
/// quarantine can never exhaust them.
pub(crate) fn revoke_worker_leases(conn: &Connection, worker_id: &str, now: i64) -> Result<u32> {
    crate::formal_repo::withdraw_worker(conn, worker_id)?;
    let ids: Vec<String> = conn
        .prepare_cached(
            "SELECT lease_id FROM job_leases WHERE worker_id = ?1 AND released_at_ms IS NULL",
        )?
        .query_map([worker_id], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    let mut revoked = 0;
    for lease_id in ids {
        let Some(held) = Held::load(conn, &lease_id)? else {
            continue;
        };
        if crate::formal_repo::frozen(conn, &held)? {
            continue;
        }
        if crate::formal_repo::binding(conn, &lease_id)?.is_some() {
            revoke_formal_lease(conn, &held, now)?;
            revoked += 1;
            continue;
        }
        release_lease(
            conn,
            &held,
            LeaseState::Revoked,
            Bar::Worker(NEVER),
            &Reported::default(),
            now,
        )?;
        if held.canary {
            end_canary(conn, held.job_id, now)?;
        } else {
            requeue(conn, &held, Charge::GiveBack, RequeueOrder::Preserve, now)?;
        }
        revoked += 1;
    }
    Ok(revoked)
}
