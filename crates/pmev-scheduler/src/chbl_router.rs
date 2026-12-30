//! Cache-affine placement: byte-weighted MinHash anchors pick candidates on a
//! consistent-hash ring with bounded loads (c = 1.25), and the candidate that would have
//! to fetch the fewest bytes wins.
//!
//! The router performs no I/O and reads no clock. Digests are untrusted hints: a lie can
//! attract work but never changes a verdict. Callers clear affinity through
//! [`Router::set_affinity`] when a custody challenge fails.

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

use pmev_contract::edge_v2::MemoryClass;
use pmev_contract::tier::MemoryTier;

use crate::digest::{Baseline, BaselineOutcome, Delta, DeltaOutcome, DigestError, NodeDigest};
use crate::mix64;

pub const MAX_CLOSURE_MODULES: usize = 16_384;
pub const MAX_NODES: usize = 16_384;
pub const MAX_SLOTS: u32 = 1_024;
pub const ANCHORS: usize = 3;
/// How long a fresh job may wait for a busy node that already holds most of its data.
pub const AFFINITY_PATIENCE_MS: u64 = 2_000;

/// Modules checked per candidate node. The estimate's standard error is at most about
/// 4.5% of the closure's bytes.
const SAMPLE: usize = 128;
const VNODES: u64 = 64;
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
/// Default heap memory for the digests of all nodes together.
pub const DIGEST_BUDGET_BYTES: usize = 96 << 20;
/// Untrusted nodes may use this share of the budget, so that a crowd of new accounts
/// cannot push out the digests of trusted ones.
const UNTRUSTED_BUDGET_PERCENT: usize = 75;
/// Room that must be left before a node is asked for a baseline.
const DIGEST_RESERVE_BYTES: usize = 64 << 10;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouterError {
    TooManyModules,
    /// The same module appears twice with different sizes.
    ConflictingSize(u64),
    TooManyNodes,
    InvalidSlots,
    DuplicateWorker,
}

impl fmt::Display for RouterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooManyModules => f.write_str("import closure is too large"),
            Self::ConflictingSize(key) => write!(f, "module {key:016x} has conflicting sizes"),
            Self::TooManyNodes => f.write_str("too many registered nodes"),
            Self::InvalidSlots => f.write_str("slot count out of range"),
            Self::DuplicateWorker => f.write_str("worker is already registered"),
        }
    }
}

impl std::error::Error for RouterError {}

/// One module: its digest key and the total size of its file group, sidecars included.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ModuleWeight {
    pub key: u64,
    pub bytes: u64,
}

/// Everything a job needs. Build once, when the job is queued.
#[derive(Clone, Debug)]
pub struct Closure {
    /// At most [`SAMPLE`] modules, largest first, whose weights add up to about
    /// `total_bytes`. Exact for closures of up to `SAMPLE` modules.
    sample: Vec<ModuleWeight>,
    total_bytes: u64,
    anchors: [u64; ANCHORS],
}

impl Closure {
    /// `base` is the shared toolchain and library pack. It counts as missing data but does
    /// not choose anchors unless there is nothing else, because a pack that every job
    /// imports would give every job the same anchors.
    pub fn new(base: &[ModuleWeight], modules: &[ModuleWeight]) -> Result<Self, RouterError> {
        if base.len().saturating_add(modules.len()) > MAX_CLOSURE_MODULES {
            return Err(RouterError::TooManyModules);
        }
        let anchors = anchors(if modules.is_empty() { base } else { modules });
        let mut all: Vec<ModuleWeight> = base.iter().chain(modules).copied().collect();
        all.sort_unstable_by_key(|m| (m.key, m.bytes));
        if let Some(w) = all
            .windows(2)
            .find(|w| w[0].key == w[1].key && w[0].bytes != w[1].bytes)
        {
            return Err(RouterError::ConflictingSize(w[0].key));
        }
        all.dedup();
        all.sort_unstable_by_key(|m| (std::cmp::Reverse(m.bytes), m.key));
        let total_bytes = all.iter().fold(0u64, |sum, m| sum.saturating_add(m.bytes));
        Ok(Self {
            sample: sample(all, total_bytes),
            total_bytes,
            anchors,
        })
    }

    /// Of a job whose needs are unknown. Placement then goes by load.
    pub fn empty() -> Self {
        Self {
            sample: Vec::new(),
            total_bytes: 0,
            anchors: anchors(&[]),
        }
    }

    pub fn anchors(&self) -> [u64; ANCHORS] {
        self.anchors
    }

    pub fn total_bytes(&self) -> u64 {
        self.total_bytes
    }
}

/// Systematic sampling proportional to size: `SAMPLE` evenly spaced points over the
/// concatenated bytes, each standing for an equal share. Scoring a node then costs the
/// same for any closure size, and every module larger than one share is always checked.
fn sample(modules: Vec<ModuleWeight>, total_bytes: u64) -> Vec<ModuleWeight> {
    if modules.len() <= SAMPLE {
        return modules;
    }
    let share = total_bytes / SAMPLE as u64;
    let mut out: Vec<ModuleWeight> = Vec::with_capacity(SAMPLE);
    let mut end = 0u128;
    let mut point = u128::from(share / 2);
    let mut left = SAMPLE;
    for m in modules {
        end += u128::from(m.bytes);
        let mut bytes = 0u64;
        while left > 0 && point < end {
            bytes = bytes.saturating_add(share);
            point += u128::from(share.max(1));
            left -= 1;
        }
        if bytes > 0 {
            out.push(ModuleWeight { key: m.key, bytes });
        }
    }
    out
}

/// Weighted MinHash by exponential races: two closures share an anchor with probability
/// close to their byte-weighted Jaccard similarity.
fn anchors(modules: &[ModuleWeight]) -> [u64; ANCHORS] {
    let mut out = [0; ANCHORS];
    for (seed, slot) in (1u64..).zip(out.iter_mut()) {
        let salt = mix64(seed);
        let mut best = (f64::INFINITY, 0u64);
        for m in modules {
            // Uniform in (0, 1].
            let u = ((mix64(m.key ^ salt) >> 11) + 1) as f64 / (1u64 << 53) as f64;
            let arrival = -u.ln() / m.bytes.max(1) as f64;
            if arrival < best.0 || (arrival == best.0 && m.key < best.1) {
                best = (arrival, m.key);
            }
        }
        *slot = mix64(best.1 ^ salt.rotate_left(17));
    }
    out
}

#[derive(Clone, Debug)]
pub struct NodeSpec {
    pub worker_id: String,
    pub member_id: String,
    pub tier: MemoryTier,
    pub slots: u32,
    /// Central machines and nodes whose reports are accepted without a second opinion.
    pub trusted: bool,
}

/// What the open claim of a node can take. The center derives it; nothing here is taken
/// from the node without a check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Offer {
    /// Bit set of the job classes the node may run. The caller assigns the bits.
    pub classes: u64,
    pub memory_cap_mb: u32,
    pub memory_class: Option<MemoryClass>,
    /// Bit set of the environments whose toolchain the node has.
    pub environments: u64,
}

impl Default for Offer {
    /// No restriction.
    fn default() -> Self {
        Self {
            classes: u64::MAX,
            memory_cap_mb: u32::MAX,
            memory_class: None,
            environments: u64::MAX,
        }
    }
}

fn names(list: &[String], member: &str) -> bool {
    list.iter().any(|m| m.eq_ignore_ascii_case(member))
}

#[derive(Debug)]
struct Node {
    spec: NodeSpec,
    /// Of the latest claim, also while the node is busy.
    offer: Offer,
    digest: NodeDigest,
    in_flight: u32,
    waiting: bool,
    quarantined: bool,
    draining: bool,
    affinity: bool,
    last_seen_ms: u64,
}

impl Node {
    fn active(&self) -> bool {
        !self.quarantined && !self.draining
    }

    fn ready(&self) -> bool {
        self.active() && self.waiting && self.in_flight < self.spec.slots
    }

    fn allowed(&self, job: &JobDemand) -> bool {
        self.offer.memory_cap_mb >= job.peak_ram_mb
            && self
                .offer
                .memory_class
                .is_none_or(|class| class == job.memory_class)
            && self.eligible(job)
    }

    // Shared by actual placement and the idle-budget reservation preview.
    fn eligible(&self, job: &JobDemand) -> bool {
        self.active()
            && self.spec.tier >= job.min_tier
            && (self.spec.trusted || !job.trusted_only)
            && self.offer.classes & job.classes != 0
            && self.offer.environments & job.environments != 0
            && !job
                .submitter
                .as_ref()
                .is_some_and(|m| m.eq_ignore_ascii_case(&self.spec.member_id))
            && (self.spec.trusted || !names(&job.excluded_members, &self.spec.member_id))
            && !names(&job.spent_members, &self.spec.member_id)
            && !job.barred_workers.contains(&self.spec.worker_id)
    }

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

#[derive(Clone, Copy, Debug, Default)]
struct TierLoad {
    slots: u64,
    in_flight: u64,
    ready: u32,
    ready_trusted: u32,
}

#[derive(Clone, Debug)]
pub struct JobDemand {
    pub closure: Arc<Closure>,
    pub min_tier: MemoryTier,
    /// Nodes of at least this tier come first. Smaller ones get the job when none of them
    /// waits for work, but not before `hold_until_ms` while one is online.
    pub preferred_tier: MemoryTier,
    pub hold_until_ms: u64,
    /// Bits of [`Offer::classes`], any of which admits the job.
    pub classes: u64,
    /// Bits of [`Offer::environments`], any of which admits the job.
    pub environments: u64,
    pub peak_ram_mb: u32,
    pub memory_class: MemoryClass,
    /// `None` when the Host does not name a submitter; self-verification then cannot be
    /// ruled out and [`Placement::submitter_unknown`] is set.
    pub submitter: Option<String>,
    pub trusted_only: bool,
    /// Members whose resource reports were used up. Does not apply to trusted nodes.
    pub excluded_members: Vec<String>,
    /// Members that reported a failure already. Applies to every node.
    pub spent_members: Vec<String>,
    /// Workers that may not have the job back yet.
    pub barred_workers: Vec<String>,
    /// Glue checks: the Host waits about 20 s for them, so they go first and never wait
    /// for a better node.
    pub urgent: bool,
    pub queued_at_ms: u64,
}

impl JobDemand {
    /// A job without restrictions, queued at time zero.
    pub fn new(closure: Arc<Closure>, min_tier: MemoryTier) -> Self {
        Self {
            closure,
            min_tier,
            preferred_tier: min_tier,
            hold_until_ms: 0,
            classes: u64::MAX,
            environments: u64::MAX,
            peak_ram_mb: 0,
            memory_class: MemoryClass::Whole,
            submitter: None,
            trusted_only: false,
            excluded_members: Vec::new(),
            spent_members: Vec::new(),
            barred_workers: Vec::new(),
            urgent: false,
            queued_at_ms: 0,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Placement {
    pub worker_id: String,
    pub tier: MemoryTier,
    /// Bytes the node must fetch according to its own digest; an estimate when the closure
    /// has more than 128 modules.
    pub missing_bytes: u64,
    pub total_bytes: u64,
    pub submitter_unknown: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Route {
    Assigned(Placement),
    /// A busy node holds much more of the data; retry before the patience runs out.
    Deferred,
    /// No waiting node may run this job.
    NoCapacity,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct RingPoint {
    hash: u64,
    node: u32,
}

#[derive(Debug)]
pub struct Router {
    nodes: Vec<Option<Node>>,
    free: Vec<u32>,
    index: HashMap<String, u32>,
    /// `rings[t]` holds every node whose tier is at least `t + 1`.
    rings: [Vec<RingPoint>; 4],
    /// Entries are appended during registration. Only a ring walk needs order.
    unsorted: [bool; 4],
    load: [TierLoad; 4],
    /// Walk stamps, so that visiting a node twice costs one comparison.
    seen: Vec<u64>,
    stamp: u64,
    urgent_streak: u32,
    /// Heap memory of all digests, and the part held by untrusted nodes.
    digest_bytes: usize,
    untrusted_digest_bytes: usize,
    digest_budget: usize,
}

fn tier_index(tier: MemoryTier) -> usize {
    usize::from(tier.as_u8() - 1)
}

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

    fn node(&self, id: u32) -> Option<&Node> {
        self.nodes.get(id as usize)?.as_ref()
    }

    fn account(load: &mut [TierLoad; 4], node: &Node, add: bool) {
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

    pub fn digest(&self, worker_id: &str) -> Option<&NodeDigest> {
        Some(&self.node(*self.index.get(worker_id)?)?.digest)
    }

    /// The only way a digest changes, so the memory totals cannot drift. A digest that no
    /// longer fits the budget is dropped; the node then counts as holding nothing.
    fn with_digest<T>(
        &mut self,
        worker_id: &str,
        change: impl FnOnce(&mut NodeDigest) -> T,
    ) -> Option<T> {
        let id = *self.index.get(worker_id)?;
        let node = self.nodes.get_mut(id as usize)?.as_mut()?;
        let untrusted = !node.spec.trusted;
        let mut digest = std::mem::replace(&mut node.digest, NodeDigest::new());
        let before = digest.heap_bytes();
        self.digest_bytes -= before;
        self.untrusted_digest_bytes -= if untrusted { before } else { 0 };
        let value = change(&mut digest);
        let after = digest.heap_bytes();
        if self.fits(untrusted, after) {
            self.digest_bytes += after;
            self.untrusted_digest_bytes += if untrusted { after } else { 0 };
            self.nodes[id as usize].as_mut()?.digest = digest;
        }
        Some(value)
    }

    /// Whether `more` bytes fit on top of what the totals hold now.
    fn fits(&self, untrusted: bool, more: usize) -> bool {
        self.digest_bytes.saturating_add(more) <= self.digest_budget
            && (!untrusted
                || self.untrusted_digest_bytes.saturating_add(more)
                    <= self.digest_budget / 100 * UNTRUSTED_BUDGET_PERCENT)
    }

    /// `None` for an unknown worker, as for the calls below.
    pub fn apply_baseline(
        &mut self,
        worker_id: &str,
        baseline: Baseline,
    ) -> Option<Result<BaselineOutcome, DigestError>> {
        self.with_digest(worker_id, |d| d.apply_baseline(baseline))
    }

    pub fn apply_delta(
        &mut self,
        worker_id: &str,
        delta: Delta,
    ) -> Option<Result<DeltaOutcome, DigestError>> {
        self.with_digest(worker_id, |d| d.apply_delta(delta))
    }

    /// The node admitted that it does not hold this key.
    pub fn mark_absent(&mut self, worker_id: &str, key: u64) -> bool {
        self.with_digest(worker_id, |d| d.mark_absent(key))
            .is_some()
    }

    /// Forgets everything the node claimed; it has to send a new baseline.
    pub fn reset_digest(&mut self, worker_id: &str) -> bool {
        self.with_digest(worker_id, |d| *d = NodeDigest::new())
            .is_some()
    }

    /// Whether to ask the node for a baseline: it is needed and there is room for it.
    pub fn wants_baseline(&self, worker_id: &str) -> bool {
        self.index
            .get(worker_id)
            .and_then(|&id| self.node(id))
            .is_some_and(|n| {
                n.digest.needs_baseline() && self.fits(!n.spec.trusted, DIGEST_RESERVE_BYTES)
            })
    }

    /// Heap memory of all digests.
    pub fn digest_bytes(&self) -> usize {
        self.digest_bytes
    }

    fn totals(&self, min_tier: MemoryTier) -> TierLoad {
        let mut sum = TierLoad::default();
        for t in &self.load[tier_index(min_tier)..] {
            sum.slots += t.slots;
            sum.in_flight += t.in_flight;
            sum.ready += t.ready;
            sum.ready_trusted += t.ready_trusted;
        }
        sum
    }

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

#[cfg(test)]
#[path = "chbl_router_tests.rs"]
mod tests;
