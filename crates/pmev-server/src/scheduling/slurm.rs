//! Queue policy for a batch of CHBL offers. All times come from the planner.
//! A reservation can only narrow an offer. It cannot increase a lease cap.

mod routing;
#[cfg(test)]
mod tests;

use super::{Demand, Seeker};
use pmev_contract::edge_v2::MemoryClass;
use pmev_contract::tier::MemoryTier;
use pmev_scheduler::chbl_router::JobDemand;
use pmev_store::{WaitingCursor, WorkerProfile};
use std::collections::HashMap;

const HALF_LIFE_MS: f64 = 300_000.0;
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

impl super::Scheduler {
    /// A drained split offer must protect a still-eligible head. A draft-only
    /// worker may lose all business lanes when renewal falls due. It no longer
    /// participates in placement, so an old head cannot block its assessment.
    pub(crate) fn reserved(&self, demand: &Demand) -> bool {
        if demand.filters.is_empty() {
            return false;
        }
        self.state()
            .policy
            .workers
            .get(&demand.worker_id)
            .and_then(|w| w.reserved.as_ref())
            .is_some_and(|head| demand.filters.iter().any(|f| f.lane_id == head.lane))
    }
}

impl Policy {
    pub(super) fn clear_heads(&mut self, seekers: &[Seeker<'_>]) {
        for seeker in seekers {
            if let Some(worker) = self.workers.get_mut(&seeker.demand.worker_id) {
                worker.reserved = None;
            }
        }
    }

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
