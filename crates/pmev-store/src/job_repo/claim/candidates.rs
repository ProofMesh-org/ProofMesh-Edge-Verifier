//! Validate claim filters and rank eligible jobs across capabilities and tiers.

use super::{candidate_sql, claimant, probe_sql};
use crate::canary_repo::{probe_claim_allowed, DraftProgress};
use crate::convert::{check, int, small, uint};
use crate::dag_repo::{DAG_CAPABILITY, DAG_MODULE_CAPABILITY};
use crate::db::Store;
use crate::error::{Result, StoreError};
use crate::job_repo::validation::check_ttl;
use crate::job_repo::{ClaimFilter, Claimant, JobCandidate};
use pmev_contract::pm_v1::{is_valid_identifier, is_valid_worker_id, DRAFT_CAPABILITY};
use pmev_contract::tier::MemoryTier;
use rusqlite::{named_params, Connection};

const MAX_CAPABILITIES: usize = 16;
const MAX_ENVIRONMENTS: usize = 256;

pub(super) enum Probe<'a> {
    Draft(&'a DraftProgress),
    Formal,
    Idle(Option<pmev_contract::edge_v2::MemoryClass>),
}

pub(super) fn find_candidates(
    conn: &Connection,
    filter: &ClaimFilter,
    who: &Claimant,
    policy: crate::db::ResourcePolicy,
    now: i64,
    limit: u32,
    probe: Option<Probe<'_>>,
) -> Result<Vec<JobCandidate>> {
    let profile = who.resource_profile(policy);
    let mut found = Vec::new();
    let environments = serde_json::to_string(&filter.environment_ids)
        .map_err(|_| StoreError::Invalid("invalid environment_ids"))?;
    let sql = match probe {
        Some(Probe::Idle(class)) => super::idle::sql(class),
        Some(Probe::Draft(_)) => probe_sql(false),
        Some(Probe::Formal) => probe_sql(true),
        None => candidate_sql(filter.request_id.is_some()),
    };
    let mut stmt = conn.prepare_cached(&sql)?;
    // Recheck in both the planning snapshot and the lease transaction. An
    // explicit probe always goes through the full progress check below.
    let draft_blocked = probe.is_none()
        && filter.capabilities.iter().any(|c| c == DRAFT_CAPABILITY)
        && DraftProgress::member_blocked(conn, &who.member_id)?;
    // The center builds a DAG; no worker can take one as a whole.
    for capability in filter.capabilities.iter().filter(|c| *c != DAG_CAPABILITY) {
        if draft_blocked && capability == DRAFT_CAPABILITY {
            continue;
        }
        for min_memory_tier in MemoryTier::ALL.into_iter().filter(|t| *t <= who.tier) {
            let mut rows = stmt.query(named_params! {
                ":request": filter.request_id,
                ":profile": profile,
                ":aged_through": policy.aged_through,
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
                if r.get::<_, bool>(12)?
                    && (filter.trusted
                        || !probe_claim_allowed(
                            conn,
                            r.get(8)?,
                            &filter.worker_id,
                            match probe {
                                Some(Probe::Draft(p)) => Some(p),
                                _ => None,
                            },
                            now,
                        )?)
                {
                    continue;
                }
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

pub(super) fn check_filter(filter: &ClaimFilter) -> Result<()> {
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
                self.resource_policy(),
                now,
                limit.clamp(1, 1_024),
                None,
            )
        })
    }
}
