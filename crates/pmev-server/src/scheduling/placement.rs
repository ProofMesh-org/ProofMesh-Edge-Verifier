//! Match waiting jobs to worker offers and account for committed dispatches.

use super::{
    MemoryClass, MemoryTier, Pick, Scheduler, Seeker, State, LOG_TARGET, MAX_SLOTS, REFUSAL_MS,
};
use pmev_contract::pm_v1::DRAFT_CAPABILITY;
use pmev_contract::tier::HOME_LEAF_ESTIMATE_MB;
use pmev_scheduler::chbl_router::{JobDemand, Offer};
use pmev_store::{StoreError, WaitingCursor, WaitingJob};
use std::collections::{HashMap, HashSet};

/// Durable reservations are distinct from the scheduler's in-memory
/// backfill deadlines. Apply both before planning, then recheck on write.
pub(super) struct Eligibility<'a> {
    public: HashSet<i64>,
    reviewable: HashSet<i64>,
    reserved: HashMap<i64, String>,
    slots: HashMap<String, u32>,
    offers: HashMap<&'a str, &'a Seeker<'a>>,
    now: u64,
}

impl<'a> Eligibility<'a> {
    fn read(
        scheduler: &Scheduler,
        seekers: &'a [Seeker<'a>],
        found: &[(&str, WaitingJob)],
        now: u64,
    ) -> Result<Self, StoreError> {
        let ids = found
            .iter()
            .filter(|(lane, job)| *lane == "L1" && job.capability == "lean4:l1")
            .map(|(_, job)| job.cursor.job_id)
            .collect::<Vec<_>>();
        let public = scheduler.store.public_l1_jobs(&ids)?;
        let reviewer = seekers.iter().find_map(|s| s.demand.reviewer_id());
        let reviewable = found
            .iter()
            .filter(|(_, job)| {
                public.contains(&job.cursor.job_id)
                    && scheduler.reviewer_ready(reviewer, job.est_peak_ram_mb)
            })
            .map(|(_, job)| job.cursor.job_id)
            .collect();
        let reserved = scheduler.store.reservations(now)?;
        let mut slots = HashMap::new();
        for worker in reserved.values() {
            *slots.entry(worker.clone()).or_default() += 1;
        }
        let offers = seekers
            .iter()
            .map(|s| (s.demand.worker_id.as_str(), s))
            .collect();
        Ok(Self {
            public,
            reviewable,
            reserved,
            slots,
            offers,
            now,
        })
    }

    pub(super) fn reserved(&self, job: &WaitingJob) -> bool {
        self.reserved.contains_key(&job.cursor.job_id)
    }

    pub(super) fn allows(&self, worker: &str, lane: &str, job: &WaitingJob) -> bool {
        let Some(seeker) = self.offers.get(worker) else {
            return false;
        };
        if job.large_source
            && !seeker
                .demand
                .filters
                .iter()
                .any(|f| f.lane_id == lane && f.supports_large_source())
        {
            return false;
        }
        let id = job.cursor.job_id;
        if let Some(owner) = self.reserved.get(&id) {
            if owner != worker {
                return false;
            }
        } else if self
            .slots
            .get(worker)
            .is_some_and(|&reserved| reserved >= seeker.slots.saturating_sub(seeker.active_leases))
        {
            return false;
        }
        if job.capability == DRAFT_CAPABILITY {
            return true;
        }
        let public = self.public.contains(&id);
        let Some(permit) = &seeker.demand.restricted else {
            // Displacing a job for an audit does not immediately send
            // it to the reviewer. The writer also checks audit status
            // and durable reservations before a fallback can commit.
            return !public
                || (self.reviewable.contains(&id)
                    && seeker.demand.trusted
                    && seeker.demand.pilot_reviewer.as_ref().is_some_and(|r| {
                        r.worker_id == worker
                            && (job.trusted_only
                                || r.stopped
                                || self.now.saturating_sub(job.created_at_ms)
                                    >= pmev_store::PILOT_FALLBACK_MS)
                    }));
        };
        public
            && self.reviewable.contains(&id)
            && lane == "L1"
            && job.capability == "lean4:l1"
            && job.min_tier == MemoryTier::T1_16G
            && !job.trusted_only
            && !seeker.demand.trusted
            && permit.worker_id == worker
            && permit.expires_at_ms > self.now
            && job.environment_id == permit.environment_id
            && job
                .submitter_member_id
                .as_ref()
                .is_some_and(|id| !id.is_empty() && !id.eq_ignore_ascii_case(&permit.member_id))
    }
}

/// Waiting jobs read per lane and step of a plan.
const PAGE: u32 = 256;
/// Steps of one plan. The first reads the head of the queue, the others go on where the
/// previous plan stopped, so every job is looked at after a bounded number of plans.
const STEPS: usize = 4;

/// Filter the offer class separately from the check against the actual sandbox cap.
fn memory_class(job: &WaitingJob) -> MemoryClass {
    if matches!(job.capability.as_str(), "lean4:l1" | DRAFT_CAPABILITY)
        && job.min_tier == MemoryTier::T1_16G
        && job.est_peak_ram_mb <= HOME_LEAF_ESTIMATE_MB
        && job.oom_escalations == 0
    {
        MemoryClass::Split
    } else {
        MemoryClass::Whole
    }
}

impl State {
    /// Whether a machine of the center took part lately that could run such a job.
    pub(super) fn central_can_run(&self, environment: &str, tier: MemoryTier) -> bool {
        self.central.iter().any(|(worker, filters)| {
            filters
                .iter()
                .any(|f| f.environment_ids.iter().any(|e| e == environment))
                && self
                    .router
                    .spec(worker)
                    .is_some_and(|s| s.trusted && s.tier >= tier)
        })
    }

    fn demand(
        &self,
        scheduler: &Scheduler,
        lane_id: &str,
        job: &WaitingJob,
        now_ms: u64,
    ) -> JobDemand {
        let closure = scheduler
            .closures
            .get(&job.environment_id)
            .unwrap_or(&scheduler.no_closure);
        let mut barred_workers = job.backing_off.clone();
        let key = (lane_id.to_owned(), job.request_id.clone());
        let hold_until_ms = self.held_back.get(&key).copied().unwrap_or(0);
        if let Some(refused) = self.refused.get(&key) {
            barred_workers.extend(refused.iter().map(|(worker, _)| worker.clone()));
        }
        let mut demand = JobDemand {
            submitter: job.submitter_member_id.clone(),
            trusted_only: job.trusted_only,
            excluded_members: job.excluded_members.clone(),
            spent_members: job.spent_members.clone(),
            barred_workers,
            peak_ram_mb: job.est_peak_ram_mb,
            // Match before issuing a lease: the dispatch, store and execution spec
            // all use exactly the same cap, including on a whole-budget retry.
            memory_class: memory_class(job),
            // Glue (100), drafts (50) and `center_only` refutations (50) bypass CHBL
            // cache-affinity patience; trusted timeout confirmations (30), fresh formal
            // jobs (20), retries (5) and background repeats (0) keep cache affinity.
            urgent: job.priority >= pmev_store::PRIORITY_FAST,
            queued_at_ms: job.created_at_ms,
            preferred_tier: job.preferred_tier,
            hold_until_ms,
            ..JobDemand::new(closure.clone(), job.min_tier)
        };
        // An edge report can prefer one center lease, never bind later
        // votes or promotions. Recheck the actual offer and member fences
        // on every plan. A stale center poll can delay work by at most HOLD_MS.
        if !demand.trusted_only
            && job.capability != DRAFT_CAPABILITY
            && job.capability != pmev_scheduler::dag_l2::MODULE_CAPABILITY
            && self
                .center_checks
                .get(&key)
                .is_some_and(|&(epoch, until)| epoch == job.last_epoch && now_ms < until)
        {
            demand.trusted_only = self.central.iter().any(|(worker, filters)| {
                filters.iter().any(|f| {
                    f.lane_id == lane_id
                        && f.capabilities.contains(&job.capability)
                        && f.environment_ids.contains(&job.environment_id)
                }) && self.router.last_center_offer_allows(worker, &demand)
            });
        }
        demand
    }
}

impl Scheduler {
    pub(crate) fn reviewer_ready(&self, reviewer: Option<&str>, required_mb: u32) -> bool {
        reviewer.is_some_and(|worker| {
            self.metrics
                .capacity_reports()
                .reviewer_ready(worker, (self.clock)(), required_mb)
        })
    }

    /// Only a committed named claim consumes share, never a speculative pick.
    pub(crate) fn dispatched(&self, pick: &Pick, job: &pmev_store::JobRecord) {
        if pick.backfill_until_ms.is_some() {
            self.metrics.scheduler_backfill_dispatches.add(1);
        }
        if job.schedule.canary_kind.is_none() {
            self.state()
                .policy
                .record(job.submitter_member_id.as_deref(), (self.clock)());
            if pick.exact_fit {
                self.metrics.scheduler_best_fit_hits.add(1);
            }
        }
    }

    /// Choose jobs for the nodes that wait for one, at most one each. The caller claims
    /// them by name; it may also leave a pick unused.
    pub(crate) fn plan(&self, seekers: &[Seeker<'_>]) -> Result<Vec<Pick>, StoreError> {
        let now_ms = (self.clock)();
        let mut lanes: Vec<&str> = Vec::new();
        let mut classes: Vec<(&str, &str)> = Vec::new();
        let mut environments: Vec<&str> = Vec::new();
        for filter in seekers.iter().flat_map(|s| &s.demand.filters) {
            if !lanes.contains(&filter.lane_id.as_str()) {
                lanes.push(&filter.lane_id);
            }
            for capability in filter.job_capabilities() {
                let class = (filter.lane_id.as_str(), capability.as_str());
                if !classes.contains(&class) {
                    classes.push(class);
                }
            }
            for environment in &filter.environment_ids {
                if !environments.contains(&environment.as_str()) {
                    environments.push(environment);
                }
            }
        }
        // Both lists come from the configuration and are short. What does not fit the masks
        // is left out, never given to a node that cannot run it.
        if classes.len() > 64 || environments.len() > 64 {
            tracing::warn!(target: LOG_TARGET, "too many capabilities or environments; some jobs are not placed");
        }
        let bit = |index: Option<usize>| index.filter(|i| *i < 64).map_or(0, |i| 1u64 << i);
        let class_bit = |lane: &str, capability: &str| {
            bit(classes.iter().position(|c| *c == (lane, capability)))
        };
        let environment_bit = |id: &str| bit(environments.iter().position(|e| *e == id));

        // A poll can outlive a sibling's judgement. Remove stale draft
        // offers before making reservations, retaining unrelated skills.
        let candidates: Vec<_> = seekers
            .iter()
            .filter(|s| {
                s.demand.restricted.is_some()
                    || s.demand
                        .filters
                        .iter()
                        .any(|f| f.capabilities.iter().any(|c| c == DRAFT_CAPABILITY))
            })
            .map(|s| s.demand.worker_id.as_str())
            .collect();
        let blocked = self.store.draft_blocked_workers(&candidates)?;
        let mut unknown = Vec::new();
        {
            let state = self.state();
            for seeker in seekers {
                let id = &seeker.demand.worker_id;
                let spec = state.router.spec(id);
                if spec.is_none_or(|s| s.trusted != seeker.demand.trusted) {
                    unknown.push((id, seeker.demand.trusted));
                }
            }
        }
        // After a restart nodes ask for work before their next heartbeat.
        let mut records = Vec::with_capacity(unknown.len());
        for (id, trusted) in unknown {
            if let Some(record) = self.store.worker(id)? {
                records.push((record, trusted));
            }
        }
        let silent = {
            let mut state = self.state();
            let silent = state.upkeep(now_ms);
            for (record, trusted) in &records {
                state.admit(record, *trusted, now_ms);
            }
            state.router.clear_waiting();
            for seeker in seekers {
                let id = &seeker.demand.worker_id;
                let mut offer = Offer {
                    classes: 0,
                    memory_cap_mb: seeker.demand.memory_cap_mb,
                    memory_class: seeker.demand.memory_class,
                    environments: 0,
                };
                for filter in &seeker.demand.filters {
                    for id in &filter.environment_ids {
                        offer.environments |= environment_bit(id);
                    }
                    for capability in filter.job_capabilities() {
                        if (capability == DRAFT_CAPABILITY || seeker.demand.restricted.is_some())
                            && blocked.contains(id)
                        {
                            continue;
                        }
                        offer.classes |= class_bit(&filter.lane_id, capability);
                    }
                }
                if seeker.demand.trusted {
                    state
                        .central
                        .insert(id.clone(), seeker.demand.filters.clone());
                }
                state.router.touch(id, now_ms);
                state.router.set_slots(id, seeker.slots.clamp(1, MAX_SLOTS));
                state.router.set_in_flight(id, seeker.active_leases);
                // A Whole probe is useful even when the queue is empty or
                // the node cannot take any of its jobs.
                if state.router.set_offer(id, offer) {
                    state.policy.observe(seeker.demand, now_ms);
                }
            }
            silent
        };
        for worker in silent {
            self.note_sweep_failure(&worker, now_ms);
        }

        let offers: Vec<_> = seekers
            .iter()
            .map(|s| (s.demand.worker_id.as_str(), s.demand.memory_cap_mb))
            .collect();
        let mut found = Vec::new();
        let mut heads = self.state().policy.heads(seekers);
        let mut seen = HashSet::new();
        let mut ends: HashMap<&str, WaitingCursor> = HashMap::new();
        for step in 0..STEPS {
            for &lane in &lanes {
                let after = match step {
                    0 => None,
                    1 => match self
                        .state()
                        .resume
                        .get(lane)
                        .copied()
                        .or(ends.get(lane).copied())
                    {
                        Some(cursor) => Some(cursor),
                        None => continue,
                    },
                    _ => match ends.get(lane) {
                        Some(cursor) => Some(*cursor),
                        None => continue,
                    },
                };
                let mut page = self.store.waiting_jobs(lane, after, PAGE, now_ms)?;
                let more = page.len() == PAGE as usize;
                let end = page.last().filter(|_| more).map(|job| job.cursor);
                match end {
                    Some(cursor) => drop(ends.insert(lane, cursor)),
                    None => drop(ends.remove(lane)),
                }
                if step > 0 {
                    // At the end of the queue, start over behind the first page.
                    let mut state = self.state();
                    match end {
                        Some(cursor) => drop(state.resume.insert(lane.to_owned(), cursor)),
                        None => drop(state.resume.remove(lane)),
                    }
                }
                if let Some(mut reserved) = heads.remove(lane) {
                    reserved.retain(|r| !page.iter().any(|job| job.cursor == *r));
                    if !reserved.is_empty() {
                        page.extend(self.store.waiting_reserved(lane, &reserved, now_ms)?);
                    }
                }
                page.retain(|job| seen.insert((lane, job.request_id.clone())));
                self.store
                    .mark_resource_backoffs(&mut page, &offers, now_ms)?;
                found.extend(page.into_iter().map(|job| (lane, job)));
            }
            if ends.is_empty() {
                break;
            }
        }
        if found.is_empty() {
            // Even an empty scan has checked the reserved heads explicitly.
            // A withdrawn job must not block the next assessment forever.
            self.state().policy.clear_heads(seekers);
            return Ok(Vec::new());
        }
        let eligibility = Eligibility::read(self, seekers, &found, now_ms)?;
        let active = self.store.active_allocations(now_ms)?;
        let mut state = self.state();
        let demands = found
            .iter()
            .map(|(lane, job)| JobDemand {
                classes: class_bit(lane, &job.capability),
                environments: environment_bit(&job.environment_id),
                ..state.demand(self, lane, job, now_ms)
            })
            .collect();
        let (picks, reservations) =
            state.place(seekers, &found, demands, active, now_ms, &eligibility);
        self.metrics
            .scheduler_backfill_reservations
            .add(reservations);
        Ok(picks)
    }

    /// The store did not give out a pick. Others get a chance at the job before the same
    /// worker is chosen again.
    pub fn refused(&self, pick: &Pick) {
        let until = (self.clock)().saturating_add(REFUSAL_MS);
        self.state()
            .refused
            .entry((pick.lane_id.clone(), pick.request_id.clone()))
            .or_default()
            .push((pick.worker_id.clone(), until));
    }

    /// Whether a machine of the center that asked for work lately could run such a job.
    /// Right after a restart the answer is no until one asks again.
    pub fn center_can_run(&self, environment_id: &str, tier: MemoryTier) -> bool {
        self.state().central_can_run(environment_id, tier)
    }
}
