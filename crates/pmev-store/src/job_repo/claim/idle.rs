//! Formal probation on an otherwise idle device. Discovery and acquisition
//! share the same claim predicates. Only the writer can assign a question.
use super::candidates::{check_filter, find_candidates, Probe};
use super::{claimant, scoped_sql};
use crate::canary_repo::{memory_predicate, stored, FORMAL_SOURCE_PRESENT, MEMBER_SAW_WORK};
use crate::convert::int;
use crate::{ClaimFilter, Store, StoreError, StoredCanary};
use pmev_contract::edge_v2::MemoryClass;

pub(in crate::job_repo) fn sql(class: Option<MemoryClass>) -> String {
    let fits = memory_predicate(class);
    // Start from the small free stock or this worker's existing question.
    // Walking the lane index instead visits every historical business job.
    // Materialize pending work once, not once per sample. Existing queued
    // reservations in different lanes can drain one at a time.
    let query = scoped_sql(
        "NOT INDEXED JOIN canaries USING (job_id) JOIN workers w ON w.worker_id = :worker",
        &format!(
            "j.job_id IN (
                 SELECT job_id FROM pending WHERE state='queued'
                 UNION ALL
                 SELECT job_id FROM canaries WHERE worker_id IS NULL
                    AND NOT EXISTS (SELECT 1 FROM pending))
             AND NOT EXISTS (SELECT 1 FROM pending WHERE state <> 'queued')
             AND (:request IS NULL OR j.request_id = :request)
             AND w.trust_state = 'probation'
             AND j.canary_kind NOT IN ('formal_probe','draft_probe')
             AND j.capability IN ('lean4:l1','lean4:l1-glue')
             AND j.est_peak_ram_mb <= w.sandbox_cap_ram_mb AND {fits}
             AND (canaries.worker_id = :worker OR
                  (canaries.worker_id IS NULL AND {FORMAL_SOURCE_PRESENT}
                     AND NOT {MEMBER_SAW_WORK}))"
        ),
    );
    format!(
        "WITH pending AS MATERIALIZED (
             SELECT c.job_id, prior.state FROM canaries c INDEXED BY idx_canaries_worker
             CROSS JOIN jobs prior USING(job_id)
             WHERE c.worker_id=:worker AND prior.state NOT IN ('completed','exhausted')
               AND (prior.state <> 'queued' OR prior.canary_kind NOT IN ('draft_probe','formal_probe')))
        {query}"
    )
}

pub(super) fn validate(filter: &ClaimFilter, named: bool) -> Result<(), StoreError> {
    check_filter(filter)?;
    if filter.trusted
        || filter.request_id.is_some() != named
        || filter.capabilities.len() != 1
        || !matches!(
            filter.capabilities[0].as_str(),
            "lean4:l1" | "lean4:l1-glue"
        )
    {
        return Err(StoreError::Invalid("invalid idle formal filter"));
    }
    Ok(())
}

impl Store {
    /// Only the center calls this with a validated formal offer. A pending
    /// formal audit prevents a fresh assignment even on another lane.
    /// A pending judgement on any assessment blocks further idle leases.
    /// Filter before sampling, then load just one potentially large record.
    pub fn idle_formal_candidate(
        &self,
        filter: &ClaimFilter,
        class: Option<MemoryClass>,
        now_ms: u64,
        random: u64,
    ) -> Result<Option<StoredCanary>, StoreError> {
        validate(filter, false)?;
        let now = int(now_ms)?;
        self.read(|conn| {
            let who = claimant(conn, &filter.worker_id)?;
            let jobs = find_candidates(
                conn,
                filter,
                &who,
                self.inner.resources,
                now,
                64,
                Some(Probe::Idle(class)),
            )?;
            let mut stmt = conn.prepare_cached(
                "SELECT c.canary_id, c.record, j.request_id, j.state, c.worker_id
                 FROM canaries c JOIN jobs j USING (job_id) WHERE c.job_id=?1",
            )?;
            if jobs.is_empty() {
                return Ok(None);
            }
            let i = (random % jobs.len() as u64) as usize;
            let mut rows = stmt.query([jobs[i].job_id])?;
            rows.next()?.map(stored).transpose()
        })
    }
}
