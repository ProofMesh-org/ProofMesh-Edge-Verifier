use super::{
    mix64, tier_index, JobDemand, Node, NodeSpec, Offer, RingPoint, Router, RouterError, TierLoad,
    DIGEST_BUDGET_BYTES, MAX_NODES, MAX_SLOTS,
};
use crate::digest::NodeDigest;
use pmev_contract::tier::MemoryTier;
use std::collections::HashMap;

const VNODES: u64 = 64;

impl Default for Router {
    fn default() -> Self {
        Self::new()
    }
}

impl Router {
    pub fn new() -> Self {
        Self::with_digest_budget(DIGEST_BUDGET_BYTES)
    }

    pub fn with_digest_budget(digest_budget: usize) -> Self {
        Self {
            nodes: Vec::new(),
            free: Vec::new(),
            index: HashMap::new(),
            rings: Default::default(),
            unsorted: [false; 4],
            load: Default::default(),
            seen: Vec::new(),
            stamp: 0,
            urgent_streak: 0,
            digest_bytes: 0,
            untrusted_digest_bytes: 0,
            digest_budget,
        }
    }

    pub fn len(&self) -> usize {
        self.index.len()
    }

    pub fn is_empty(&self) -> bool {
        self.index.is_empty()
    }

    /// The node starts idle, not waiting, and with an empty digest.
    pub fn register(&mut self, spec: NodeSpec, now_ms: u64) -> Result<(), RouterError> {
        if spec.slots == 0 || spec.slots > MAX_SLOTS {
            return Err(RouterError::InvalidSlots);
        }
        if self.index.contains_key(&spec.worker_id) {
            return Err(RouterError::DuplicateWorker);
        }
        if self.index.len() >= MAX_NODES {
            return Err(RouterError::TooManyNodes);
        }
        let id = self.free.pop().unwrap_or_else(|| {
            self.nodes.push(None);
            self.seen.push(0);
            // Bounded by MAX_NODES.
            (self.nodes.len() - 1) as u32
        });
        // Placement on the ring depends only on the worker ID, so a restart of the server
        // or the node keeps its affinity.
        let digest = blake3::hash(spec.worker_id.as_bytes());
        let [a, b, c, d, e, f, g, h, ..] = *digest.as_bytes();
        let origin = u64::from_le_bytes([a, b, c, d, e, f, g, h]);
        // A wave of heartbeats can register thousands of nodes under the same
        // scheduler lock. Sort once per tier actually used, at the next walk.
        for t in 0..=tier_index(spec.tier) {
            self.rings[t].extend((0..VNODES).map(|v| RingPoint {
                hash: mix64(origin.wrapping_add(v)),
                node: id,
            }));
            self.unsorted[t] = true;
        }
        self.load[tier_index(spec.tier)].slots += u64::from(spec.slots);
        self.index.insert(spec.worker_id.clone(), id);
        self.nodes[id as usize] = Some(Node {
            spec,
            offer: Offer::default(),
            digest: NodeDigest::new(),
            in_flight: 0,
            waiting: false,
            quarantined: false,
            draining: false,
            affinity: true,
            last_seen_ms: now_ms,
        });
        Ok(())
    }

    pub fn remove(&mut self, worker_id: &str) -> bool {
        if !self.detach(worker_id) {
            return false;
        }
        self.discard_detached_points();
        true
    }

    /// Call discard_detached_points before reusing any freed indices.
    fn detach(&mut self, worker_id: &str) -> bool {
        // Take the node out of the totals before dropping it.
        self.with_digest(worker_id, |d| *d = NodeDigest::new());
        if !self.mutate(worker_id, |n| n.quarantined = true) {
            return false;
        }
        let Some(id) = self.index.remove(worker_id) else {
            return false;
        };
        self.nodes[id as usize] = None;
        self.free.push(id);
        true
    }

    fn discard_detached_points(&mut self) {
        for ring in &mut self.rings {
            ring.retain(|p| self.nodes[p.node as usize].is_some());
        }
    }

    /// Removes nodes not heard from for more than `max_silence_ms` and returns their IDs.
    pub fn evict_stale(&mut self, now_ms: u64, max_silence_ms: u64) -> Vec<String> {
        let stale: Vec<String> = self
            .nodes
            .iter()
            .flatten()
            .filter(|n| now_ms.saturating_sub(n.last_seen_ms) > max_silence_ms)
            .map(|n| n.spec.worker_id.clone())
            .collect();
        if !stale.is_empty() {
            for worker in &stale {
                self.detach(worker);
            }
            // Retain is stable. A previously sorted ring stays sorted.
            self.discard_detached_points();
        }
        stale
    }

    pub(super) fn account(load: &mut [TierLoad; 4], node: &Node, add: bool) {
        if !node.active() {
            return;
        }
        let t = &mut load[tier_index(node.spec.tier)];
        let ready = u32::from(node.ready());
        let trusted = u32::from(node.ready() && node.spec.trusted);
        let (slots, in_flight) = (u64::from(node.spec.slots), u64::from(node.in_flight));
        if add {
            t.slots += slots;
            t.in_flight += in_flight;
            t.ready += ready;
            t.ready_trusted += trusted;
        } else {
            t.slots -= slots;
            t.in_flight -= in_flight;
            t.ready -= ready;
            t.ready_trusted -= trusted;
        }
    }

    /// The only way node load or status changes, so the totals cannot drift.
    fn mutate(&mut self, worker_id: &str, change: impl FnOnce(&mut Node)) -> bool {
        let Some(&id) = self.index.get(worker_id) else {
            return false;
        };
        let Some(node) = self.nodes.get_mut(id as usize).and_then(Option::as_mut) else {
            return false;
        };
        Self::account(&mut self.load, node, false);
        change(node);
        Self::account(&mut self.load, node, true);
        true
    }

    /// Records a heartbeat.
    pub fn touch(&mut self, worker_id: &str, now_ms: u64) -> bool {
        self.mutate(worker_id, |n| n.last_seen_ms = n.last_seen_ms.max(now_ms))
    }

    /// Whether the node has an open claim that a placement can answer.
    pub fn set_waiting(&mut self, worker_id: &str, waiting: bool) -> bool {
        self.mutate(worker_id, |n| n.waiting = waiting)
    }

    /// Records an open claim together with its limits.
    pub fn set_offer(&mut self, worker_id: &str, offer: Offer) -> bool {
        self.mutate(worker_id, |n| {
            n.offer = offer;
            n.waiting = true;
        })
    }

    /// Nodes that can take a job now.
    pub fn ready(&self) -> usize {
        self.totals(MemoryTier::T1_16G).ready as usize
    }

    /// Forgets all open claims. Call it before offering the current ones.
    pub fn clear_waiting(&mut self) {
        for node in self.nodes.iter_mut().flatten() {
            Self::account(&mut self.load, node, false);
            node.waiting = false;
            Self::account(&mut self.load, node, true);
        }
    }

    pub fn spec(&self, worker_id: &str) -> Option<&NodeSpec> {
        Some(&self.node(*self.index.get(worker_id)?)?.spec)
    }

    /// Whether the latest offer could take this job, even between polls.
    /// This is only a scheduling hint. Actual placement requires readiness.
    pub fn last_center_offer_allows(&self, worker: &str, job: &JobDemand) -> bool {
        self.index
            .get(worker)
            .and_then(|id| self.node(*id))
            .is_some_and(|node| node.spec.trusted && node.allowed(job))
    }

    /// Check all non-memory restrictions of an open claim. A reservation
    /// still needs an idle memory budget and never authorizes a placement.
    pub fn eligible_when_idle(&self, worker: &str, job: &JobDemand) -> bool {
        self.index
            .get(worker)
            .and_then(|id| self.node(*id))
            .is_some_and(|node| node.ready() && node.eligible(job))
    }

    /// Values outside `1..=MAX_SLOTS` are moved into that range.
    pub fn set_slots(&mut self, worker_id: &str, slots: u32) -> bool {
        self.mutate(worker_id, |n| n.spec.slots = slots.clamp(1, MAX_SLOTS))
    }

    pub fn set_quarantined(&mut self, worker_id: &str, quarantined: bool) -> bool {
        self.mutate(worker_id, |n| n.quarantined = quarantined)
    }

    pub fn set_draining(&mut self, worker_id: &str, draining: bool) -> bool {
        self.mutate(worker_id, |n| n.draining = draining)
    }

    /// With affinity off, every module counts as missing whatever the digest claims.
    pub fn set_affinity(&mut self, worker_id: &str, affinity: bool) -> bool {
        self.mutate(worker_id, |n| n.affinity = affinity)
    }

    /// Restores the lease count after a restart. Values above the slot count are kept.
    pub fn set_in_flight(&mut self, worker_id: &str, in_flight: u32) -> bool {
        self.mutate(worker_id, |n| n.in_flight = in_flight)
    }

    /// Records that a placement became a lease and consumed the node's open claim.
    pub fn commit(&mut self, worker_id: &str) -> bool {
        self.mutate(worker_id, |n| {
            n.in_flight = n.in_flight.saturating_add(1);
            n.waiting = false;
        })
    }

    /// Records the end of a lease, whatever its outcome.
    pub fn release(&mut self, worker_id: &str) -> bool {
        self.mutate(worker_id, |n| n.in_flight = n.in_flight.saturating_sub(1))
    }
}
