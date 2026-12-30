use super::{
    tier_index, Closure, JobDemand, Node, NodeSpec, Placement, Route, Router, TierLoad,
    AFFINITY_PATIENCE_MS, ANCHORS,
};
use pmev_contract::tier::MemoryTier;

const CANDIDATES_PER_ANCHOR: usize = 4;
const MAX_CANDIDATES: usize = ANCHORS * CANDIDATES_PER_ANCHOR;
const MAX_WALK_STEPS: usize = 2_048;
/// Using a node one tier larger than needed costs as much as fetching this much.
const TIER_WASTE_BYTES: u64 = 128 << 20;
/// Waiting for a busy node is pointless when the difference is below this.
const DEFER_GAIN_BYTES: u64 = 64 << 20;
/// After this many urgent placements in a row, one ordinary job goes first.
const URGENT_BURST: u32 = 7;
const MAX_DEFERRALS_PER_CALL: usize = 64;

impl Node {
    /// Stops early once the sum passes `limit`; the result is then a lower bound.
    fn missing_bytes(&self, closure: &Closure, limit: u64) -> u64 {
        if !self.affinity {
            return closure.total_bytes;
        }
        let mut missing = 0u64;
        for m in &closure.sample {
            if !self.digest.contains(m.key) {
                missing = missing.saturating_add(m.bytes);
                if missing > limit {
                    break;
                }
            }
        }
        missing
    }

    fn waste(&self, job: &JobDemand) -> u64 {
        let extra = self.spec.tier.as_u8().saturating_sub(job.min_tier.as_u8());
        u64::from(extra) * TIER_WASTE_BYTES
    }
}

impl Router {
    /// Whether one more job keeps the node within `ceil(1.25 * average load)`, where the
    /// average includes the new job and is weighted by slots.
    fn within_bound(node: &Node, totals: &TierLoad) -> bool {
        let share = 5 * u128::from(totals.in_flight + 1) * u128::from(node.spec.slots);
        let bound = share.div_ceil(4 * u128::from(totals.slots.max(1)));
        u128::from(node.in_flight) < bound
    }

    /// Picks a node without changing any load; call [`Router::commit`] once leased.
    pub fn route(&mut self, job: &JobDemand, now_ms: u64) -> Route {
        self.route_at(job, now_ms, None, &|_| true)
    }

    fn route_at(
        &mut self,
        job: &JobDemand,
        now_ms: u64,
        only: Option<MemoryTier>,
        permitted: &dyn Fn(&NodeSpec) -> bool,
    ) -> Route {
        // The planner builds these masks from the current claimants. Either
        // zero makes Node::allowed false in every tier, even for a trusted
        // node. Avoid a ring walk and a full scan per incompatible job.
        if job.classes == 0 || job.environments == 0 {
            return Route::NoCapacity;
        }
        if job.preferred_tier > job.min_tier {
            let larger = JobDemand {
                min_tier: job.preferred_tier,
                ..job.clone()
            };
            let route = self.route_at(&larger, now_ms, only, permitted);
            let online = || self.nodes.iter().flatten().any(|n| n.allowed(&larger));
            if route != Route::NoCapacity || (now_ms < job.hold_until_ms && online()) {
                return route;
            }
        }
        let totals = self.totals(job.min_tier);
        let pool = only.map_or(&totals, |tier| &self.load[tier_index(tier)]);
        let ready = if job.trusted_only {
            pool.ready_trusted
        } else {
            pool.ready
        };
        if ready == 0 {
            return Route::NoCapacity;
        }
        let mut candidates: Vec<u32> = Vec::with_capacity(MAX_CANDIDATES);
        let mut busy: Vec<u32> = Vec::with_capacity(ANCHORS);
        let accept = |spec: &NodeSpec| only.is_none_or(|t| t == spec.tier) && permitted(spec);
        self.walk(job, &accept, &totals, &mut candidates, &mut busy);
        if candidates.is_empty() || ready as usize <= MAX_CANDIDATES {
            self.scan(job, &accept, &mut candidates);
        }

        let mut best: Option<(u64, u32)> = None;
        for &id in &candidates {
            let Some(node) = self.node(id) else { continue };
            let waste = node.waste(job);
            let limit = best.map_or(u64::MAX, |(score, _)| score);
            if waste > limit {
                continue;
            }
            let missing = node.missing_bytes(&job.closure, limit - waste);
            let score = missing.saturating_add(waste);
            let better = match best.and_then(|(s, b)| Some((s, self.node(b)?))) {
                None => true,
                Some((s, b)) => {
                    let load = |n: &Node, other: &Node| {
                        u64::from(n.in_flight) * u64::from(other.spec.slots)
                    };
                    score < s || (score == s && load(node, b) < load(b, node))
                }
            };
            if better {
                best = Some((score, id));
            }
        }
        let Some((score, node)) = best.and_then(|(s, id)| Some((s, self.node(id)?))) else {
            return Route::NoCapacity;
        };

        let waited = now_ms.saturating_sub(job.queued_at_ms);
        if !job.urgent && waited < AFFINITY_PATIENCE_MS && score > DEFER_GAIN_BYTES {
            let target = (score / 2).min(score - DEFER_GAIN_BYTES);
            let worth_waiting = busy.iter().filter_map(|&id| self.node(id)).any(|n| {
                let waste = n.waste(job);
                waste <= target && n.missing_bytes(&job.closure, target) <= target - waste
            });
            if worth_waiting {
                return Route::Deferred;
            }
        }
        Route::Assigned(Placement {
            worker_id: node.spec.worker_id.clone(),
            tier: node.spec.tier,
            missing_bytes: score - node.waste(job),
            total_bytes: job.closure.total_bytes,
            submitter_unknown: job.submitter.is_none(),
        })
    }

    /// Collects ready nodes clockwise from each anchor, plus the nearest busy one.
    fn walk(
        &mut self,
        job: &JobDemand,
        accept: &dyn Fn(&NodeSpec) -> bool,
        totals: &TierLoad,
        candidates: &mut Vec<u32>,
        busy: &mut Vec<u32>,
    ) {
        self.stamp += 1;
        let tier = tier_index(job.min_tier);
        if self.unsorted[tier] {
            self.rings[tier].sort_unstable();
            self.unsorted[tier] = false;
        }
        let ring = &self.rings[tier];
        for anchor in job.closure.anchors {
            let start = ring.partition_point(|p| p.hash < anchor);
            let mut found = 0;
            let mut primary_busy = false;
            for step in 0..ring.len().min(MAX_WALK_STEPS) {
                let id = ring[(start + step) % ring.len()].node;
                let seen = &mut self.seen[id as usize];
                if *seen == self.stamp {
                    continue;
                }
                *seen = self.stamp;
                let Some(node) = self.nodes[id as usize].as_ref() else {
                    continue;
                };
                if !node.allowed(job) || !accept(&node.spec) {
                    continue;
                }
                if !node.ready() {
                    if !primary_busy {
                        primary_busy = true;
                        busy.push(id);
                    }
                } else if Self::within_bound(node, totals) {
                    candidates.push(id);
                    found += 1;
                    if found == CANDIDATES_PER_ANCHOR {
                        break;
                    }
                }
            }
        }
    }

    /// Finds ready nodes the walk missed. The load bound is dropped here: leaving a free
    /// node idle while a job waits helps nobody.
    fn scan(&self, job: &JobDemand, accept: &dyn Fn(&NodeSpec) -> bool, candidates: &mut Vec<u32>) {
        let count = self.nodes.len();
        if count == 0 {
            return;
        }
        let start = (job.closure.anchors[0] % count as u64) as usize;
        for step in 0..count {
            if candidates.len() >= MAX_CANDIDATES {
                return;
            }
            let id = (start + step) % count;
            if let Some(node) = &self.nodes[id] {
                if node.ready()
                    && accept(&node.spec)
                    && node.allowed(job)
                    && !candidates.contains(&(id as u32))
                {
                    candidates.push(id as u32);
                }
            }
        }
    }

    /// Places as many jobs as possible and records each placement as a lease. Returns
    /// indices into `jobs` in the order of placement; a node gets at most one job.
    ///
    /// Urgent jobs go first, otherwise the order of `jobs` holds. After seven urgent
    /// placements in a row an ordinary job gets one turn; the count carries over to the
    /// next call. A job that no waiting node can take never blocks the jobs behind it.
    pub fn route_all(&mut self, jobs: &[JobDemand], now_ms: u64) -> Vec<(usize, Placement)> {
        self.route_ranked(jobs, (0..jobs.len()).map(|i| (i, None)), now_ms, |_, _| {
            true
        })
    }

    /// Like route_all, with a caller-ranked stream of (job index, worker tier).
    /// Jobs can occur at different ranks for different tiers. Take each at
    /// most once and preserve the urgent burst limit across plans.
    pub fn route_ranked(
        &mut self,
        jobs: &[JobDemand],
        order: impl IntoIterator<Item = (usize, Option<MemoryTier>)>,
        now_ms: u64,
        permitted: impl Fn(usize, &NodeSpec) -> bool,
    ) -> Vec<(usize, Placement)> {
        let (urgent, ordinary): (Vec<_>, Vec<_>) = order
            .into_iter()
            .filter(|(i, _)| *i < jobs.len())
            .partition(|&(i, _)| jobs[i].urgent);
        let mut taken = vec![false; jobs.len()];
        let mut urgent = urgent.into_iter().peekable();
        let mut ordinary = ordinary.into_iter().peekable();
        let mut placed = Vec::new();
        let mut deferred = 0;
        while self.totals(MemoryTier::T1_16G).ready > 0 && deferred < MAX_DEFERRALS_PER_CALL {
            let ordinary_first = self.urgent_streak >= URGENT_BURST;
            let next = if ordinary_first {
                ordinary.next().or_else(|| urgent.next())
            } else {
                urgent.next().or_else(|| ordinary.next())
            };
            let Some((i, tier)) = next else { break };
            if taken[i] {
                continue;
            }
            match self.route_at(&jobs[i], now_ms, tier, &|spec| permitted(i, spec)) {
                Route::Assigned(placement) => {
                    taken[i] = true;
                    let overtakes = jobs[i].urgent && ordinary.peek().is_some();
                    self.urgent_streak = if overtakes {
                        self.urgent_streak.saturating_add(1)
                    } else {
                        0
                    };
                    self.commit(&placement.worker_id);
                    placed.push((i, placement));
                }
                Route::Deferred => deferred += 1,
                Route::NoCapacity => {}
            }
        }
        placed
    }
}
