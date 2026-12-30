//! Expired leases and waiting jobs past their deadlines.

use super::transitions::{conclude, requeue, Charge, RequeueOrder};
use super::{center_lease, release_lease, settle, Bar, Held, LeaseState, ReapSummary, Reported};
use crate::convert::{after, int, uint};
use crate::db::{Durability, Store, WriterCtx};
use crate::error::Result;
use pmev_contract::pm_v1::{
    DraftResult, FailureClass, InternalJobState, Outcome, DRAFT_CAPABILITY,
};
use rusqlite::{params, Connection};
use std::collections::HashSet;

impl Store {
    /// Return expired leases to the queue and end waiting jobs whose run budget is used
    /// up, at most `limit` of each per call. Each job appears in just one list.
    /// Jobs that never started wait for as long as it takes, see decision D29.
    /// An expired claim costs no attempt. A started execution follows the member
    /// fault rules in D33. Submitted results stay with the center.
    pub fn reap_expired(&self, now_ms: u64, limit: u32) -> Result<ReapSummary> {
        let now = int(now_ms)?;
        let overdue = move |conn: &Connection| overdue(conn, now, limit);
        let find = move |conn: &Connection| -> Result<Vec<String>> {
            let mut stmt = conn.prepare_cached(
                "SELECT lease_id FROM job_leases
                 WHERE released_at_ms IS NULL AND expires_at_ms <= ?1
                   AND lease_state IN ('claimed', 'started')
                 ORDER BY expires_at_ms LIMIT ?2",
            )?;
            let ids = stmt.query_map(params![now, limit], |r| r.get(0))?;
            Ok(ids.collect::<rusqlite::Result<_>>()?)
        };
        if self.read(|conn| Ok(find(conn)?.is_empty() && overdue(conn)?.is_empty()))? {
            return Ok(ReapSummary::default());
        }
        self.write_with_lease_budget(Durability::Full, limit, move |conn, ctx| {
            let mut summary = ReapSummary::default();
            for lease_id in find(conn)? {
                let Some(held) = Held::load(conn, &lease_id)? else {
                    continue;
                };
                let (key, canary) = (held.key(), held.canary);
                let list = match expire(conn, ctx, held, now)? {
                    Expired::Requeued => &mut summary.requeued,
                    Expired::Exhausted => &mut summary.exhausted,
                };
                if !canary {
                    list.push(key);
                }
            }
            for end in overdue(conn)? {
                // The verdict needs a lease to sign for.
                let held =
                    center_lease(conn, ctx, end.job_id, &end.worker_id, &end.member_id, now)?;
                time_out(conn, ctx, &held, end.class, "deadline_exceeded", now)?;
                if !held.canary {
                    summary.timed_out.push(held.key());
                }
            }
            // A lease may expire after its job has already run out of time.
            // Only advertise work that the next worker can actually claim.
            if !summary.requeued.is_empty() && !summary.timed_out.is_empty() {
                let ended: HashSet<_> = summary.timed_out.iter().collect();
                summary.requeued.retain(|key| !ended.contains(key));
            }
            Ok(summary)
        })
    }
}

/// Checks via existing partial index `idx_leases_hoarded` (`member_id COLLATE NOCASE,
/// released_at_ms WHERE hoarded`, ~4-6 us, 0 SCAN) whether `member_id` already triggered a hoarded
/// unstarted expiry within the active 1-hour window.
fn has_recent_hoarded_lease(conn: &Connection, member_id: &str, since_ms: i64) -> Result<bool> {
    Ok(conn
        .prepare_cached(
            "SELECT EXISTS (
                 SELECT 1 FROM job_leases
                 WHERE hoarded
                   AND member_id = ?1 COLLATE NOCASE
                   AND released_at_ms >= ?2
             )",
        )?
        .query_row(params![member_id, since_ms], |r| r.get(0))?)
}

enum Expired {
    Requeued,
    Exhausted,
}

/// The worker of an unsubmitted lease did not come back in time.
fn expire(conn: &Connection, ctx: &mut WriterCtx, held: Held, now: i64) -> Result<Expired> {
    if ctx.uptime && !held.canary {
        crate::uptime::record(
            conn,
            &held.worker_id,
            held.expires_at_ms,
            crate::uptime::Observation::Fault(FailureClass::Timeout),
        )?;
    }
    let started = held.lease_state == LeaseState::Started;
    let detail = if started {
        "lease_expired"
    } else {
        "lease_expired_before_start"
    };
    if !started {
        conn.prepare_cached(
            "UPDATE workers SET unstarted_leases = unstarted_leases + 1 WHERE worker_id = ?1",
        )?
        .execute([&held.worker_id])?;
    }
    let charge = if started {
        held.blame(conn)?
    } else {
        Charge::Keep
    };
    let reported = Reported {
        outcome: Some(Outcome::InfraFault),
        failure_class: Some(FailureClass::Timeout),
        detail: Some(detail),
    };
    // Wave 12 RT-2: detect cross-`job_id` gray-hat `/claim`-without-`/start` hoarding
    // without any unindexed table scan or new DDL migration:
    //  1) O(1) 1-hour sliding window in `WriterCtx::record_unstarted_expiry` trips at >= 3;
    //  2) Restart-persistent partial-index probe (`idx_leases_hoarded`, ~4-6 us, 0 SCAN)
    //     ensures a coordinator restart cannot wipe an active hoarder's 1h probation.
    let cross_job_hoarded = if !started && !held.trusted {
        ctx.record_unstarted_expiry(&held.member_id, now)
            || has_recent_hoarded_lease(
                conn,
                &held.member_id,
                now.saturating_sub(crate::db::UNSTARTED_HOARD_WINDOW_MS),
            )?
    } else {
        false
    };
    let bar = if started || held.mark_hoarded(conn, cross_job_hoarded)? {
        Bar::after_fault(&held, ctx, now)?
    } else {
        Bar::Worker(after(uint(now), ctx.retry_backoff_ms)?)
    };
    release_lease(conn, &held, LeaseState::Expired, bar, &reported, now)?;
    if started && held.attempts >= held.max_attempts && held.is_final(now) {
        let verdict = DraftResult {
            outcome: Outcome::InfraFault,
            failure_class: Some(FailureClass::Timeout),
            detail: Some(detail.into()),
            worker_id: held.worker_id.clone(),
        };
        settle(
            conn,
            ctx,
            &held,
            InternalJobState::Exhausted,
            &verdict,
            None,
            now,
        )?;
        return Ok(Expired::Exhausted);
    }
    let order = if started {
        RequeueOrder::BackOfBand
    } else {
        RequeueOrder::Preserve
    };
    requeue(conn, &held, charge, order, now)?;
    Ok(Expired::Requeued)
}

struct Overdue {
    job_id: i64,
    /// Of the last lease.
    worker_id: String,
    member_id: String,
    class: FailureClass,
}

/// Waiting jobs that ran before and are to end now:
/// - all of them at the limit for the whole job, for want of a usable environment;
/// - with the run budget used up, drafts, and formal jobs for which two members lacked
///   memory at the tier now required while no machine of the center is there to decide.
fn overdue(conn: &Connection, now: i64, limit: u32) -> Result<Vec<Overdue>> {
    const LAST_LEASE: &str = "SELECT j.job_id, l.worker_id, l.member_id, j.capability
        FROM jobs j JOIN job_leases l ON l.job_id = j.job_id AND l.epoch = j.last_epoch
        WHERE j.state = 'queued' AND NOT j.isolated";
    let mut found = Vec::new();
    let mut collect = |rest: &str, class: fn(String) -> FailureClass| -> Result<()> {
        // Both deadline queries share one limit and one lease-number reservation.
        let remaining = limit.saturating_sub(found.len() as u32);
        if remaining == 0 {
            return Ok(());
        }
        let mut stmt = conn.prepare_cached(&format!("{LAST_LEASE} {rest} LIMIT ?2"))?;
        let mut rows = stmt.query(params![now, remaining])?;
        while let Some(r) = rows.next()? {
            found.push(Overdue {
                job_id: r.get(0)?,
                worker_id: r.get(1)?,
                member_id: r.get(2)?,
                class: class(r.get(3)?),
            });
        }
        Ok(())
    };
    collect("AND j.give_up_at_ms <= ?1 ORDER BY j.give_up_at_ms", |_| {
        FailureClass::Environment
    })?;
    collect(
        "AND j.deadline_ms <= ?1 AND j.give_up_at_ms > ?1
         AND (j.capability = 'lean4:l1-draft' OR NOT j.trusted_only AND NOT j.center_only AND 2 <= (
            SELECT COUNT(DISTINCT o.member_id COLLATE NOCASE) FROM job_leases o
            WHERE o.job_id = j.job_id AND o.member_excluded
              AND o.worker_tier >= j.preferred_tier))
         ORDER BY j.deadline_ms",
        |capability| {
            if capability == DRAFT_CAPABILITY {
                FailureClass::Timeout
            } else {
                FailureClass::ResourceLimit
            }
        },
    )?;
    Ok(found)
}

/// End a job whose time is used up. The lease becomes, or stays, the one the
/// receipt is signed for. It waits for the signature without a time limit.
fn time_out(
    conn: &Connection,
    ctx: &mut WriterCtx,
    held: &Held,
    class: FailureClass,
    detail: &str,
    now: i64,
) -> Result<()> {
    let reported = Reported {
        outcome: Some(Outcome::InfraFault),
        failure_class: Some(class),
        detail: Some(detail),
    };
    conclude(conn, ctx, held, &reported, now).map(drop)
}
