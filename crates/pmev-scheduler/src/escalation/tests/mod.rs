use super::MemoryTier::{T1_16G as T1, T2_32G as T2, T3_64G as T3, T4_128G as T4};
use super::*;

const GIB: u64 = 1 << 30;

fn oom<'a>(member: &'a str, tier: MemoryTier, trusted: bool) -> ResourceReport<'a> {
    ResourceReport {
        worker_id: member,
        member_id: member,
        worker_tier: tier,
        trusted,
        evidence: ResourceEvidence::MemoryCap,
        peak_bytes: 8 * GIB,
        limit_bytes: 8 * GIB,
        attempt: 2,
    }
}

fn leaf(tier: MemoryTier) -> EscalationState {
    EscalationState::new(EscalationPolicy::leaf(0), tier, 0)
}

fn t1_oom(member: &str, cap_mb: u32) -> ResourceReport<'_> {
    ResourceReport {
        limit_bytes: u64::from(cap_mb) * MIB,
        peak_bytes: u64::from(cap_mb) * MIB,
        ..oom(member, T1, false)
    }
}

fn retry(
    min_tier: MemoryTier,
    preferred_tier: MemoryTier,
    trusted_only: bool,
    escalated: bool,
) -> Decision {
    Decision::Retry {
        attempt: 2,
        min_tier,
        min_offer_mb: 0,
        preferred_tier,
        trusted_only,
        escalated,
    }
}

fn cause(decision: Decision) -> Option<TerminalCause> {
    match decision {
        Decision::Finish(t) => {
            assert_eq!(t.attempt, 2);
            assert!(!t.detail.is_empty() && t.detail.len() < 200);
            Some(t.cause)
        }
        _ => None,
    }
}

// Keep both groups under escalation::tests for test filters.
include!("tiers.rs");
include!("reports.rs");
