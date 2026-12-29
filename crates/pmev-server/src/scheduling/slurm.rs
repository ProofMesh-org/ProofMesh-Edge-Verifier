//! Queue policy for a batch of CHBL offers. All times come from the planner.
//! A reservation can only narrow an offer. It cannot increase a lease cap.
use super::{Demand, Pick, Seeker, State};
use pmev_contract::edge_v2::MemoryClass;
use pmev_contract::pm_v1::DRAFT_CAPABILITY;
use pmev_contract::tier::MemoryTier;
use pmev_scheduler::chbl_router::JobDemand;
use pmev_store::{ActiveAllocation, WaitingCursor, WaitingJob, WorkerProfile};
use std::cmp::Reverse;
use std::collections::{BTreeSet, HashMap};

const HALF_LIFE_MS: f64 = 300_000.0;
const MAX_AGE_SECS: u64 = 600;
const WHOLE_TTL_MS: u64 = 300_000;

#[derive(Default)]
struct Usage {
    at_ms: u64,
    value: f64,
}

impl Usage {
    fn at(&self, now: u64) -> f64 {
        self.value * (-(now.saturating_sub(self.at_ms) as f64) / HALF_LIFE_MS).exp2()
    }
}

// Anonymous submissions share one bucket. Member comparisons in the store
// use ASCII NOCASE, so changing capitalization must not reset usage.
fn owner(member: Option<&str>) -> String {
    member.unwrap_or_default().to_ascii_lowercase()
}

#[derive(Default)]
pub(super) struct Policy {
    recent: HashMap<String, Usage>,
    // One entry per registered CHBL node, removed on router eviction.
    workers: HashMap<String, WorkerPlan>,
}

#[derive(Default)]
struct WorkerPlan {
    // The cache reporter starts a new incarnation on each worker boot.
    profile: Option<(u64, MemoryTier, u32, u32)>,
    whole: Option<WholeOffer>,
    reserved: Option<Reservation>,
}

struct WholeOffer {
    cap_mb: u32,
    observed_ms: u64,
}

impl WorkerPlan {
    fn heartbeat(&mut self, incarnation: u64, tier: MemoryTier, total_mb: u32, sandbox_mb: u32) {
        let profile = (incarnation, tier, total_mb, sandbox_mb);
        if self
            .profile
            .replace(profile)
            .is_some_and(|old| old != profile)
        {
            self.whole = None;
            self.reserved = None;
        }
    }

    fn observe(&mut self, class: Option<MemoryClass>, cap_mb: u32, now: u64) {
        if class == Some(MemoryClass::Whole) {
            self.whole = Some(WholeOffer {
                cap_mb,
                observed_ms: now,
            });
        } else if self.whole.as_ref().is_some_and(|last| cap_mb > last.cap_mb) {
            // Even a single slot can now exceed the previous Whole offer.
            self.whole = None;
        }
    }

    fn idle_cap(&self, offer: &Demand, now: u64) -> u32 {
        self.whole
            .as_ref()
            .filter(|last| {
                offer.memory_class == Some(MemoryClass::Split)
                    && now.saturating_sub(last.observed_ms) < WHOLE_TTL_MS
            })
            .map_or(offer.idle_cap_mb, |last| offer.idle_cap_mb.min(last.cap_mb))
    }
}

struct Reservation {
    lane: String,
    cursor: WaitingCursor,
    until_ms: u64,
}

impl Policy {
    pub(super) fn record(&mut self, member: Option<&str>, now: u64) {
        let usage = self.recent.entry(owner(member)).or_default();
        usage.value = usage.at(now) + 1.0;
        usage.at_ms = now;
    }

    pub(super) fn sweep(&mut self, now: u64) {
        self.recent.retain(|_, usage| usage.at(now) >= 0.001);
    }

    pub(super) fn forget(&mut self, worker: &str) {
        self.workers.remove(worker);
    }

    pub(super) fn heartbeat(&mut self, profile: &WorkerProfile, incarnation: u64) {
        self.workers
            .entry(profile.worker_id.clone())
            .or_default()
            .heartbeat(
                incarnation,
                profile.memory_tier,
                profile.total_ram_mb,
                profile.sandbox_cap_ram_mb,
            );
    }

    pub(super) fn observe(&mut self, offer: &Demand, now: u64) {
        self.workers
            .entry(offer.worker_id.clone())
            .or_default()
            .observe(offer.memory_class, offer.memory_cap_mb, now);
    }

    pub(super) fn heads(&self, seekers: &[Seeker<'_>]) -> HashMap<String, Vec<WaitingCursor>> {
        let mut heads = HashMap::<_, Vec<_>>::new();
        for s in seekers {
            if let Some(r) = self
                .workers
                .get(&s.demand.worker_id)
                .and_then(|w| w.reserved.as_ref())
            {
                heads.entry(r.lane.clone()).or_default().push(r.cursor);
            }
        }
        heads
    }

    fn fair_share(&self, key: &str, active: u32, now: u64) -> u64 {
        let usage = self.recent.get(key).map_or(0.0, |u| u.at(now));
        (2_000.0 / (1.0 + f64::from(active) + usage)) as u64
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Rank(bool, u64, Reverse<u64>, Reverse<usize>);

fn rank(job: &WaitingJob, index: usize, tier: MemoryTier, fair: u64, now: u64) -> Rank {
    let queued = job.created_at_ms.max(job.cursor.queue_at_ms());
    let age = (now.saturating_sub(queued) / 1_000).min(MAX_AGE_SECS);
    let fit = match tier.as_u8().saturating_sub(job.min_tier.as_u8()) {
        0 => 800,
        1 => 400,
        _ => 0,
    };
    // Once capped, FIFO alone wins. Merely capping the age term would
    // let newer capped jobs overtake an old low-share job indefinitely.
    let capped = age == MAX_AGE_SECS;
    let bonus = if capped {
        0
    } else {
        fair + fit + u64::from(job.priority) * 10
    };
    Rank(capped, age * 10 + bonus, Reverse(queued), Reverse(index))
}

pub(crate) fn finishes_by(now: u64, timeout_secs: u32, until: u64) -> bool {
    u64::from(timeout_secs.max(1)) * 1_000 <= until.saturating_sub(now)
}

/// Leases are sorted by estimated release time. Split workers must drain
/// completely for an exclusive offer. Older workers quote a live cap and
/// may regain enough memory after only some of their leases have ended.
fn horizon(
    offer: &Demand,
    idle_cap_mb: u32,
    job: &JobDemand,
    leases: &[(u64, u32)],
    now: u64,
) -> Option<u64> {
    if job.peak_ram_mb > idle_cap_mb {
        return None;
    }
    if offer.memory_class == Some(MemoryClass::Split) && job.memory_class == MemoryClass::Whole {
        // Same-tier ordinary Mathlib work that already fits the split cap
        // retains the worker's existing bounded whole-budget probe cadence.
        if job.min_tier > MemoryTier::T1_16G || job.peak_ram_mb > offer.memory_cap_mb {
            return Some(leases.last().map_or(now, |&(at, _)| at));
        }
        return None;
    }
    if offer.memory_class.is_some_and(|c| c != job.memory_class)
        || job.peak_ram_mb <= offer.memory_cap_mb
    {
        return None;
    }
    let mut available = offer.memory_cap_mb;
    for &(at, cap) in leases {
        available = available.saturating_add(cap);
        if available >= job.peak_ram_mb {
            return Some(at);
        }
    }
    None
}

impl State {
    pub(super) fn place(
        &mut self,
        seekers: &[Seeker<'_>],
        jobs: &[(&str, WaitingJob)],
        demands: Vec<JobDemand>,
        active: Vec<ActiveAllocation>,
        now: u64,
    ) -> (Vec<Pick>, u64) {
        let mut running = HashMap::<_, u32>::new();
        let mut allocations = HashMap::<_, Vec<_>>::new();
        for a in active {
            if !a.canary {
                *running
                    .entry(owner(a.submitter_member_id.as_deref()))
                    .or_default() += 1;
            }
            allocations
                .entry(a.worker_id)
                .or_default()
                .push((a.release_ms, a.memory_cap_mb));
        }
        let shares: Vec<_> = jobs
            .iter()
            .map(|(_, job)| {
                let key = owner(job.submitter_member_id.as_deref());
                self.policy
                    .fair_share(&key, running.get(&key).copied().unwrap_or(0), now)
            })
            .collect();
        let score = |i: usize, tier| rank(&jobs[i].1, i, tier, shares[i], now);

        let mut tiers = BTreeSet::new();
        let mut guards = HashMap::new();
        let mut reservations = 0;
        for seeker in seekers {
            let offer = seeker.demand;
            let id = &offer.worker_id;
            let Some(spec) = self.router.spec(id) else {
                continue;
            };
            let tier = spec.tier;
            tiers.insert(tier);
            let Some(worker) = self.policy.workers.get_mut(id) else {
                continue;
            };
            let idle_cap_mb = worker.idle_cap(offer, now);
            let prior = worker.reserved.take();
            let leases = allocations.get_mut(id);
            // Only busy machines create reservations. Once drained, keep
            // an existing split guard until the worker probes Whole. An
            // unsuccessful whole probe must leave later split offers usable.
            if leases.is_none()
                && (prior.is_none() || offer.memory_class != Some(MemoryClass::Split))
            {
                continue;
            }
            let leases = leases.map(Vec::as_mut_slice).unwrap_or_default();
            leases.sort_unstable();
            let head = demands
                .iter()
                .enumerate()
                .filter_map(|(i, job)| {
                    let until = horizon(offer, idle_cap_mb, job, leases, now)?;
                    self.router
                        .eligible_when_idle(id, job)
                        .then(|| (score(i, tier), i, until))
                })
                .max();
            let Some((head_rank, i, mut until)) = head else {
                continue;
            };
            let (lane, job) = &jobs[i];
            if let Some(old) = prior.filter(|r| r.cursor == job.cursor) {
                // Renewal or another backfill must never slide the window.
                until = until.min(old.until_ms);
            } else {
                reservations += 1;
            }
            worker.reserved = Some(Reservation {
                lane: (*lane).to_owned(),
                cursor: job.cursor,
                until_ms: until,
            });
            guards.insert(id.as_str(), (head_rank, until));
        }

        // Evaluate a reservation lazily during the ring walk. Materializing a
        // barred-worker list per job would cost O(workers * jobs) strings.
        let backfill = |i: usize, worker: &str, tier| {
            guards
                .get(worker)
                .filter(|(head, _)| score(i, tier) < *head)
                .map(|(_, until)| *until)
        };

        // At most four ranks per job regardless of fleet size. Keep the
        // router's larger-node hold and fallback together for OOM retries.
        let mut order = Vec::new();
        for (i, job) in demands.iter().enumerate() {
            if job.preferred_tier > job.min_tier {
                order.push((Reverse(score(i, job.preferred_tier)), i, None));
            } else {
                for &tier in tiers.range(job.min_tier..) {
                    order.push((Reverse(score(i, tier)), i, Some(tier)));
                }
            }
        }
        order.sort_unstable();
        let order = order.into_iter().map(|(_, i, tier)| (i, tier));
        let picks = self
            .router
            .route_ranked(&demands, order, now, |i, spec| {
                backfill(i, &spec.worker_id, spec.tier)
                    .is_none_or(|until| finishes_by(now, jobs[i].1.timeout_secs, until))
            })
            .into_iter()
            .map(|(i, placement)| {
                let (lane, job) = &jobs[i];
                let backfill_until_ms = backfill(i, &placement.worker_id, placement.tier);
                Pick {
                    worker_id: placement.worker_id,
                    lane_id: (*lane).to_owned(),
                    request_id: job.request_id.clone(),
                    is_draft: job.capability == DRAFT_CAPABILITY,
                    backfill_until_ms,
                    exact_fit: job.min_tier == placement.tier,
                }
            })
            .collect();
        (picks, reservations)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pmev_scheduler::chbl_router::Closure;
    use std::sync::Arc;

    #[test]
    fn usage_halves_every_five_minutes_and_inflight_is_independent() {
        let mut policy = Policy::default();
        policy.record(Some("Alice"), 100);
        policy.record(Some("ALICE"), 100);
        assert_eq!(policy.fair_share("alice", 1, 100), 500);
        assert_eq!(policy.fair_share("alice", 0, 300_100), 1_000);
        assert_eq!(policy.fair_share("alice", 0, 600_100), 1_333);
        assert_eq!(policy.fair_share("bob", 0, 600_100), 2_000);
        policy.sweep(4_000_000);
        assert!(policy.recent.is_empty());
        assert_eq!(policy.fair_share("alice", 1, 4_000_000), 1_000);
    }

    #[test]
    fn whole_ceiling_expires_and_resets_on_capacity_profile_or_boot_change() {
        let tier = MemoryTier::T2_32G;
        let mut worker = WorkerPlan::default();
        let mut offer = Demand {
            worker_id: "w".into(),
            trusted: false,
            filters: vec![],
            memory_cap_mb: 3072,
            idle_cap_mb: 16_384,
            memory_class: Some(MemoryClass::Split),
            active_leases: 1,
            slots: 4,
        };
        worker.heartbeat(1, tier, 32_768, 16_384);
        worker.observe(Some(MemoryClass::Whole), 13_260, 0);
        worker.heartbeat(1, tier, 32_768, 16_384);
        worker.observe(offer.memory_class, offer.memory_cap_mb, WHOLE_TTL_MS - 1);
        assert_eq!(worker.idle_cap(&offer, WHOLE_TTL_MS - 1), 13_260);
        assert_eq!(worker.idle_cap(&offer, WHOLE_TTL_MS), 16_384);
        worker.observe(Some(MemoryClass::Whole), 13_260, WHOLE_TTL_MS);
        worker.observe(Some(MemoryClass::Whole), 15_360, WHOLE_TTL_MS);
        assert_eq!(worker.idle_cap(&offer, WHOLE_TTL_MS), 15_360);
        offer.memory_class = None;
        assert_eq!(worker.idle_cap(&offer, WHOLE_TTL_MS), 16_384);
        offer.memory_class = Some(MemoryClass::Split);
        worker.heartbeat(2, tier, 32_768, 16_384);
        assert_eq!(worker.idle_cap(&offer, WHOLE_TTL_MS), 16_384);
        worker.observe(Some(MemoryClass::Whole), 13_260, WHOLE_TTL_MS);
        worker.heartbeat(2, tier, 36_864, 16_384);
        assert_eq!(worker.idle_cap(&offer, WHOLE_TTL_MS), 16_384);
    }

    #[test]
    fn reserve_first_sufficient_release_or_drain_for_exclusive_work() {
        let mut offer = Demand {
            worker_id: "w".into(),
            trusted: false,
            filters: vec![],
            memory_cap_mb: 4096,
            idle_cap_mb: 16_384,
            memory_class: None,
            active_leases: 3,
            slots: 4,
        };
        let mut job = JobDemand::new(Arc::new(Closure::empty()), MemoryTier::T2_32G);
        let leases = [(31_000, 4096), (91_000, 4096), (110_000, 4096)];
        job.peak_ram_mb = 12_288;
        assert_eq!(
            horizon(&offer, offer.idle_cap_mb, &job, &leases, 1000),
            Some(91_000)
        );
        assert!(finishes_by(1_000, 30, 91_000));
        assert!(finishes_by(1_000, 90, 91_000));
        assert!(!finishes_by(1_001, 90, 91_000));
        assert!(!finishes_by(1_000, 180, 91_000));
        assert!(!finishes_by(u64::MAX, u32::MAX, u64::MAX));
        offer.memory_class = Some(MemoryClass::Split);
        assert_eq!(
            horizon(&offer, offer.idle_cap_mb, &job, &leases, 1000),
            Some(110_000)
        );
        job.peak_ram_mb += 4097;
        assert_eq!(
            horizon(&offer, offer.idle_cap_mb, &job, &leases, 1000),
            None
        );
    }
}
