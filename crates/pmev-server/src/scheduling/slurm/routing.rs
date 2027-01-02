use super::{finishes_by, horizon, owner, Reservation};
use crate::scheduling::{Pick, Seeker, State};
use pmev_contract::edge_v2::MemoryClass;
use pmev_contract::pm_v1::DRAFT_CAPABILITY;
use pmev_contract::tier::MemoryTier;
use pmev_scheduler::chbl_router::JobDemand;
use pmev_store::{ActiveAllocation, WaitingJob};
use std::cmp::Reverse;
use std::collections::{BTreeSet, HashMap};

const MAX_AGE_SECS: u64 = 600;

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

impl State {
    pub(in crate::scheduling) fn place(
        &mut self,
        seekers: &[Seeker<'_>],
        jobs: &[(&str, WaitingJob)],
        demands: Vec<JobDemand>,
        active: Vec<ActiveAllocation>,
        now: u64,
        eligibility: &crate::scheduling::placement::Eligibility<'_>,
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
        let score = |i: usize, tier| {
            (
                eligibility.reserved(&jobs[i].1),
                rank(&jobs[i].1, i, tier, shares[i], now),
            )
        };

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
                    if !eligibility.allows(id, jobs[i].0, &jobs[i].1) {
                        return None;
                    }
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
                eligibility.allows(&spec.worker_id, jobs[i].0, &jobs[i].1)
                    && backfill(i, &spec.worker_id, spec.tier)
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
