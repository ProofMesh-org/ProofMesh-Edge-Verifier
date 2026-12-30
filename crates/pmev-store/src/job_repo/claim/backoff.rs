//! Preview resource backoff for the scheduler's waiting jobs.

use super::{claimant, RESOURCE_GATE};
use crate::convert::int;
use crate::dag_repo::DAG_MODULE_CAPABILITY;
use crate::db::Store;
use crate::error::{Result, StoreError};
use crate::job_repo::WaitingJob;
use pmev_contract::pm_v1::DRAFT_CAPABILITY;
use rusqlite::named_params;
use std::collections::BTreeMap;

impl Store {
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
