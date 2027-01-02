use super::Closure;
use pmev_contract::edge_v2::MemoryClass;
use pmev_contract::tier::MemoryTier;
use std::sync::Arc;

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

    /// Enforce grayscale high-memory slot protection (`>= 16 GiB` / `16_384 MiB`,
    /// `T2_32G+`) for single-file `lean4:l1` and `lean4:l1-draft` tasks exceeding `2 MiB`.
    pub fn apply_grayscale_single_file_guard(&mut self, capability: &str, source_bytes: usize) {
        if matches!(
            capability,
            "lean4:l1" | pmev_contract::pm_v1::DRAFT_CAPABILITY
        ) && source_bytes > pmev_contract::pm_v1::LARGE_SINGLE_FILE_SOURCE_BYTES
        {
            self.min_tier = self.min_tier.max(MemoryTier::T2_32G);
            self.preferred_tier = self.preferred_tier.max(self.min_tier);
            self.peak_ram_mb = self
                .peak_ram_mb
                .max(pmev_contract::pm_v1::LARGE_SINGLE_FILE_MIN_MEMORY_MB);
            self.memory_class = MemoryClass::Whole;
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
