//! Child job bindings, submission recovery and retirement.

use super::{find_dag, unsettled, DAG_MODULE_CAPABILITY};
use crate::{
    convert::{check, int, parse_enum, uint},
    db::{Durability, Store},
    error::{Result, StoreError},
};
use pmev_contract::pm_v1::InternalJobState;
use rusqlite::{params, Connection, OptionalExtension};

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

impl Store {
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
}
