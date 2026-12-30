//! Cache-affine placement: byte-weighted MinHash anchors pick candidates on a
//! consistent-hash ring with bounded loads (c = 1.25), and the candidate that would have
//! to fetch the fewest bytes wins.
//!
//! The router performs no I/O and reads no clock. Digests are untrusted hints: a lie can
//! attract work but never changes a verdict. Callers clear affinity through
//! [`Router::set_affinity`] when a custody challenge fails.

mod closure;
mod demand;
mod digests;
mod placement;
mod registry;

pub use demand::{JobDemand, NodeSpec, Offer, Placement, Route};

use std::collections::HashMap;
use std::fmt;
#[cfg(test)]
use std::sync::Arc;

use pmev_contract::tier::MemoryTier;

use crate::digest::NodeDigest;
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

/// Default heap memory for the digests of all nodes together.
pub const DIGEST_BUDGET_BYTES: usize = 96 << 20;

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
}

#[derive(Clone, Copy, Debug, Default)]
struct TierLoad {
    slots: u64,
    in_flight: u64,
    ready: u32,
    ready_trusted: u32,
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

impl Router {
    fn node(&self, id: u32) -> Option<&Node> {
        self.nodes.get(id as usize)?.as_ref()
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
}

#[cfg(test)]
#[path = "chbl_router_tests.rs"]
mod tests;
