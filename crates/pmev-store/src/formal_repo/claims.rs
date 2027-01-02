use super::*;
use crate::convert::{enum_text, uint};
use crate::ClaimFilter;
use pmev_contract::edge_v2::LeaseRef;

fn permitted(
    conn: &Connection,
    p: &FormalPermit,
    now: i64,
    snapshot: Option<&crate::DraftProgress>,
) -> Result<bool> {
    if p.expires_at_ms <= uint(now)
        || !current_permit(conn, &p.worker_id, now)?.is_some_and(|old| old.same_grant(p))
    {
        return Ok(false);
    }
    crate::canary_repo::draft_allows_formal(conn, &p.worker_id, &p.scope, uint(now), snapshot)
}

// Submitted holds count here even though they no longer consume a CPU slot.
fn available(
    conn: &Connection,
    p: &FormalPermit,
    now: i64,
    snapshot: Option<&crate::DraftProgress>,
) -> Result<bool> {
    Ok(permitted(conn, p, now, snapshot)? && conn.prepare_cached(
        "SELECT EXISTS(SELECT 1 FROM workers WHERE worker_id=?1 AND length(client_version)>0)
         AND NOT EXISTS(SELECT 1 FROM job_leases l JOIN formal_leases f USING(lease_id)
          WHERE l.member_id=?2 COLLATE NOCASE AND l.released_at_ms IS NULL)")?
        .query_row(params![p.worker_id, p.member_id], |r| r.get(0))?)
}

pub(crate) fn eligible(conn: &Connection, p: &FormalPermit, now: i64) -> Result<bool> {
    Ok(available(conn, p, now, None)? && progress::read(conn, p)?.negative > 0)
}

impl crate::HostCapacityWorker {
    /// Use only inside the transaction that loaded this worker. Live
    /// claims and deliveries always load fresh evidence.
    pub(crate) fn eligible_offer(
        &self,
        conn: &Connection,
        p: &FormalPermit,
        now: i64,
    ) -> Result<bool> {
        Ok(self.worker_id == p.worker_id
            && self.member_id.eq_ignore_ascii_case(&p.member_id)
            && available(conn, p, now, Some(&self.draft_progress))?
            && progress::read(conn, p)?.negative > 0)
    }
}

fn allowed_job(conn: &Connection, job: i64, f: &FormalBinding, now: i64) -> Result<bool> {
    let p = &f.permit;
    if !available(conn, p, now, None)? {
        return Ok(false);
    }
    let fits: bool = conn.prepare_cached(
        "SELECT EXISTS(SELECT 1 FROM jobs j JOIN workers w ON w.worker_id=?2
         WHERE j.job_id=?1 AND j.environment_id=?3 AND j.lane_id='L1'
          AND j.capability='lean4:l1' AND j.verification_mode='kproof_central'
          AND j.min_memory_tier=1 AND NOT j.trusted_only AND NOT j.center_only
          AND NOT j.allow_sorry AND j.bench_id<>'lean4-glue'
          AND j.est_peak_ram_mb<=w.sandbox_cap_ram_mb
          AND (j.canary_kind IS 'formal_probe' OR
            (length(trim(j.submitter_member_id))>0 AND j.submitter_member_id<>w.member_id COLLATE NOCASE)))")?
        .query_row(params![job, p.worker_id, p.environment_id], |r| r.get(0))?;
    if !fits {
        return Ok(false);
    }
    let q = progress::read(conn, p)?;
    match f.purpose {
        FormalPurpose::Work => Ok(q.negative > 0 && is_pilot(conn, job)?),
        FormalPurpose::Probe => Ok(q.negative == 0
            && conn
                .prepare_cached(
                    "SELECT EXISTS (SELECT 1 FROM jobs j JOIN canaries c USING(job_id)
                WHERE j.job_id=?1 AND j.max_attempts=1 AND j.canary_kind='formal_probe'
                AND j.project_id='local-admission' AND j.submitter_member_id IS NULL
                AND j.required_closure_id='none' AND j.est_peak_ram_mb=?4
                AND CASE WHEN json_valid(c.record) THEN
                 json_extract(c.record,'$.scope')=?2 AND json_type(c.record,'$.rejection')=?3 END)",
                )?
                .query_row(
                    params![
                        job,
                        p.scope,
                        if q.positive == 0 { "null" } else { "object" },
                        pmev_contract::tier::HOME_SMALL_LEAF_ESTIMATE_MB
                    ],
                    |r| r.get(0),
                )?),
        FormalPurpose::Audit => {
            if q.negative == 0 || !q.audit_due {
                return Ok(false);
            }
            let origin: Option<i64> = conn.prepare_cached(
                "SELECT o.job_id FROM jobs j JOIN canaries c USING(job_id) JOIN jobs o
                 ON o.lane_id=j.lane_id AND o.job_id<j.job_id
                 AND o.request_id=CASE WHEN json_valid(c.record) THEN json_extract(c.record,'$.origin_request_id') END
                 WHERE j.job_id=?1 AND j.canary_kind NOT IN ('formal_probe','draft_probe')
                   AND o.state='completed' AND o.trusted AND o.outcome='passed'
                   AND o.environment_id=j.environment_id AND o.project_id=j.project_id
                   AND o.work_id=j.work_id AND o.submitter_member_id=j.submitter_member_id
                   AND NOT EXISTS(SELECT 1 FROM jobs seen
                     WHERE seen.project_id=j.project_id AND seen.work_id=j.work_id
                       AND seen.job_id<>j.job_id AND
                        (seen.submitter_member_id=?2 COLLATE NOCASE
                         OR EXISTS(SELECT 1 FROM job_leases l WHERE l.job_id=seen.job_id
                            AND l.member_id=?2 COLLATE NOCASE)
                         OR EXISTS(SELECT 1 FROM canaries prior JOIN workers w USING(worker_id)
                            WHERE prior.job_id=seen.job_id AND w.member_id=?2 COLLATE NOCASE)))")?
                .query_row(params![job, p.member_id], |r| r.get(0)).optional()?;
            if let Some(id) = origin {
                if is_pilot(conn, id)? {
                    return Ok(true);
                }
            }
            // The candidate query held the writer and selected a queued
            // sample. Lost independence or a pruned source is permanent.
            let queued: bool = conn
                .query_row(
                    "SELECT state='queued' AND canary_kind NOT IN ('formal_probe','draft_probe')
                AND NOT EXISTS(SELECT 1 FROM job_leases WHERE job_id=?1 AND released_at_ms IS NULL)
                FROM jobs WHERE job_id=?1",
                    [job],
                    |r| r.get::<_, Option<bool>>(0),
                )?
                .unwrap_or(false);
            if queued {
                crate::canary_repo::end_canary(conn, job, now)?;
            }
            Ok(false)
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Reviewer {
    None,
    Rerun,
    Recover { stopped: bool },
}

fn reviewer_allowed(conn: &Connection, job: i64, reviewer: Reviewer, now: i64) -> Result<bool> {
    if reviewer == Reviewer::None {
        return Ok(false);
    }
    let (rerun, created): (bool, i64) = conn
        .prepare_cached("SELECT center_only,created_at_ms FROM jobs WHERE job_id=?1")?
        .query_row([job], |r| Ok((r.get(0)?, r.get(1)?)))?;
    if rerun {
        return Ok(true);
    }
    let Reviewer::Recover { stopped } = reviewer else {
        return Ok(false);
    };
    let cutoff = now - int(crate::PILOT_FALLBACK_MS)?;
    if !stopped && created > cutoff {
        return Ok(false);
    }
    // A substituted audit consumed its own physical slot. Its original
    // order remains ordinary through the audit and its next poll window.
    let blocked: bool = conn
        .prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM meta m JOIN jobs a ON a.job_id=m.value
          WHERE m.key='formal_audit:'||?1 AND
           (EXISTS(SELECT 1 FROM job_leases WHERE job_id=a.job_id AND released_at_ms IS NULL)
             OR (NOT ?2 AND a.updated_at_ms>?3)))",
        )?
        .query_row(params![job, stopped, cutoff], |r| r.get(0))?;
    Ok(!blocked)
}

pub(crate) fn can_claim(
    conn: &Connection,
    filter: &ClaimFilter,
    member: &str,
    job: i64,
    slots: u32,
    (binding, reviewer, replaced): (Option<&FormalBinding>, Reviewer, Option<i64>),
    now: i64,
) -> Result<bool> {
    let mut reservation = job;
    if let Some(f) = binding {
        if !member.eq_ignore_ascii_case(&f.permit.member_id) || !allowed_job(conn, job, f, now)? {
            return Ok(false);
        }
        if let Some(id) = replaced {
            let work = FormalBinding {
                permit: f.permit.clone(),
                purpose: FormalPurpose::Work,
            };
            if !allowed_job(conn, id, &work, now)? {
                return Ok(false);
            }
            reservation = id;
        }
    } else if (is_pilot(conn, job)?
        && (!filter.trusted || !reviewer_allowed(conn, job, reviewer, now)?))
        || (filter.request_id.is_some()
            && conn
                .prepare_cached("SELECT canary_kind IS 'formal_probe' FROM jobs WHERE job_id=?1")?
                .query_row([job], |r| r.get::<_, bool>(0))?)
    {
        return Ok(false);
    }
    if !crate::admission::can_claim(
        conn,
        &filter.worker_id,
        member,
        reservation,
        slots,
        binding.is_some(),
        now,
    )? {
        return Ok(false);
    }
    // This is deliberately after the last reservation and slot check.
    // A failed recovery claim cannot authorize the next one.
    if let Some(id) = replaced {
        conn.execute(
            "INSERT OR REPLACE INTO meta(key,value) VALUES('formal_audit:'||?1,?2)",
            params![id, job],
        )?;
    } else if reviewer != Reviewer::None
        || binding.is_some_and(|f| f.purpose == FormalPurpose::Work)
    {
        if reviewer != Reviewer::None && is_pilot(conn, job)? {
            conn.execute("UPDATE jobs SET center_only=1 WHERE job_id=?1", [job])?;
        }
        conn.execute("DELETE FROM meta WHERE key='formal_audit:'||?1", [job])?;
    }
    Ok(true)
}

pub(crate) fn bind(
    conn: &Connection,
    lease_id: &str,
    f: &FormalBinding,
    version: &str,
) -> Result<()> {
    progress::initialize(conn, &f.permit)?;
    conn.execute(
        "INSERT INTO formal_leases(lease_id,permit_id,purpose,client_version) VALUES (?1,?2,?3,?4)",
        params![
            lease_id,
            f.permit.permit_id,
            enum_text(&f.purpose)?,
            version
        ],
    )?;
    Ok(())
}

fn same_version(conn: &Connection, lease_id: &str) -> Result<bool> {
    Ok(conn
        .prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM formal_leases f JOIN job_leases l USING(lease_id)
        JOIN workers w USING(worker_id) WHERE f.lease_id=?1 AND f.client_version=w.client_version)",
        )?
        .query_row([lease_id], |r| r.get(0))?)
}

// Only restricted leases have a binding. A member block fences these leases
// without withdrawing the host permit or re-testing the worker's draft score.
pub(super) fn ensure_member_unblocked(conn: &Connection, binding: &FormalBinding) -> Result<()> {
    if crate::DraftProgress::member_blocked(conn, &binding.permit.member_id)? {
        return Err(StoreError::StaleLease("restricted formal lease blocked"));
    }
    Ok(())
}

pub(crate) fn check_current(conn: &Connection, held: &Held, now: i64) -> Result<()> {
    let Some(f) = binding(conn, &held.lease.lease_id)? else {
        if !held.trusted && is_pilot(conn, held.job_id)? {
            return Err(StoreError::StaleLease("missing formal binding"));
        }
        return Ok(());
    };
    if !same_version(conn, &held.lease.lease_id)?
        || !current_permit(conn, &held.worker_id, now)?.is_some_and(|old| old.same_grant(&f.permit))
    {
        return Err(StoreError::StaleLease("formal permit changed"));
    }
    ensure_member_unblocked(conn, &f)
}

impl Store {
    pub fn formal_eligible(&self, p: &FormalPermit, now_ms: u64) -> Result<bool> {
        self.read(|conn| super::eligible(conn, p, int(now_ms)?))
    }

    pub fn formal_live(&self, lease: &LeaseRef, p: &FormalPermit, now_ms: u64) -> Result<bool> {
        self.read(|conn| {
            let now = int(now_ms)?;
            let Some(held) = Held::load(conn, &lease.lease_id)? else {
                return Ok(false);
            };
            Ok(held.lease == *lease
                && held.worker_id == p.worker_id
                && held.running(now).is_ok()
                && binding(conn, &lease.lease_id)?.is_some_and(|f| f.permit.same_grant(p))
                && same_version(conn, &lease.lease_id)?
                && permitted(conn, p, now, None)?)
        })
    }
}
