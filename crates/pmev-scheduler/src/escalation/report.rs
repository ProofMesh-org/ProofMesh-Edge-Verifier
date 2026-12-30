use pmev_contract::tier::MemoryTier;

/// Pressure stall limits of the sandbox: more than 20% for 60 s.
const PSI_PERCENT: u8 = 20;
const PSI_DURATION_MS: u64 = 60_000;
/// 2 GiB written, or 2 GiB/s of resident-set growth from a worker that turned that rule on. It
/// is off by default (docs/DECISIONS.md D43).
const RUNAWAY_BYTES: u64 = 2 << 30;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResourceEvidence {
    /// The sandbox hit its hard memory limit.
    MemoryCap,
    /// The worker stopped a job that was thrashing.
    PressureStall {
        stalled_percent: u8,
        duration_ms: u64,
    },
    /// Resident memory grew faster than 2 GiB/s.
    RssSlope { bytes_per_second: u64 },
    /// The job wrote more than the file-size limit.
    FileSizeCap { written_bytes: u64 },
}

#[derive(Clone, Copy, Debug)]
pub struct ResourceReport<'a> {
    pub worker_id: &'a str,
    /// Both from the authenticated session, as is `worker_tier`.
    pub member_id: &'a str,
    pub worker_tier: MemoryTier,
    pub trusted: bool,
    pub evidence: ResourceEvidence,
    pub peak_bytes: u64,
    /// The memory limit written into the lease, not a value from the report.
    pub limit_bytes: u64,
    /// `authoritative_attempts` of the lease; returned unchanged.
    pub attempt: u32,
}

impl ResourceReport<'_> {
    /// Checks the numbers against each other. It rejects careless lies only.
    pub(super) fn consistent(&self) -> bool {
        let peak_at_least = |percent: u128| {
            self.limit_bytes > 0
                && u128::from(self.peak_bytes) * 100 >= u128::from(self.limit_bytes) * percent
        };
        match self.evidence {
            ResourceEvidence::MemoryCap => peak_at_least(90),
            ResourceEvidence::PressureStall {
                stalled_percent,
                duration_ms,
            } => {
                (PSI_PERCENT..=100).contains(&stalled_percent)
                    && duration_ms >= PSI_DURATION_MS
                    && peak_at_least(50)
            }
            ResourceEvidence::RssSlope { bytes_per_second } => bytes_per_second >= RUNAWAY_BYTES,
            ResourceEvidence::FileSizeCap { written_bytes } => written_bytes >= RUNAWAY_BYTES,
        }
    }

    /// Legacy Lean allocation failures warrant a center check, but do
    /// not establish sandbox exhaustion or a permanent trust restriction.
    pub fn low_peak_memory(&self) -> bool {
        self.evidence == ResourceEvidence::MemoryCap
            && self.limit_bytes > 0
            && self.peak_bytes > 0
            && !self.consistent()
    }

    pub(super) fn runaway(&self) -> bool {
        matches!(
            self.evidence,
            ResourceEvidence::RssSlope { .. } | ResourceEvidence::FileSizeCap { .. }
        )
    }
}
