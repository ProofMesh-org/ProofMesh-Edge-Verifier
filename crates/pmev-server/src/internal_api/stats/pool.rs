//! One physical offer per worker across all lanes. Formal compute is a
//! subset of the L1 pool, with an additional one-per-member constraint.
use super::{draft_ready, HostCapacityWorker, LaneState, Offer, ReportedCapacity};
use crate::internal_api::{AdmissionPool, CapacityReports};
use pmev_store::admission::SlotOffer;
use pmev_store::{FormalPermit, HostStats};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

#[derive(Serialize)]
pub(super) struct Summary {
    pool_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    l1_environment: Option<String>,
    as_of_ms: u64,
    valid_until_ms: u64,
    cohort: String,
    shared_free: u64,
    review_ready: bool,
    l1: Capacity,
    formal_compute: Capacity,
}

#[derive(Serialize)]
struct Capacity {
    members: usize,
    free: u64,
}

pub(super) struct Totals<'a> {
    pool_id: &'a str,
    environment: Option<&'a str>,
    now: u64,
    valid_until_ms: u64,
    review_ready: bool,
    members: BTreeSet<String>,
    free: u64,
    formal_members: BTreeSet<String>,
    formal_free: BTreeSet<String>,
}

impl<'a> Totals<'a> {
    pub(super) fn new(pool: &'a AdmissionPool, reports: &CapacityReports, now: u64) -> Self {
        Self::for_pool(
            &pool.id,
            pool.l1_environment.as_deref(),
            pool.reviewer_worker.as_deref(),
            || pool.review_ready(),
            reports,
            now,
        )
    }

    pub(super) fn for_pool(
        pool_id: &'a str,
        environment: Option<&'a str>,
        reviewer: Option<&str>,
        review_ready: impl FnOnce() -> bool,
        reports: &CapacityReports,
        now: u64,
    ) -> Self {
        let reviewer_until = reviewer.and_then(|worker| {
            reports.reviewer_until(worker, now, super::HOME_SMALL_LEAF_ESTIMATE_MB, None)
        });
        let deadline = now.saturating_add(10_000);
        Self {
            pool_id,
            environment,
            now,
            valid_until_ms: deadline.min(reviewer_until.unwrap_or(deadline)),
            review_ready: reviewer_until.is_some()
                && review_ready()
                && !reports.audit_unavailable(),
            members: BTreeSet::new(),
            free: 0,
            formal_members: BTreeSet::new(),
            formal_free: BTreeSet::new(),
        }
    }

    pub(super) fn include(
        &mut self,
        lane: &LaneState,
        worker: &HostCapacityWorker,
        offer: &Offer<'_>,
        snapshot: &HostStats,
        scope: Option<&str>,
    ) {
        let Some(env) = self.environment else {
            return;
        };
        let Some(cap) = qualified(worker, offer, scope, self.now) else {
            return;
        };
        let member = worker.member_id.to_ascii_lowercase();
        self.members.insert(member.clone());
        self.free += offer.free;
        self.valid_until_ms = self.valid_until_ms.min(cap.expires_at_ms);
        if self.review_ready {
            let reports = lane.metrics.capacity_reports();
            if let Some((permit, poll_until)) = formal(
                &reports,
                worker,
                cap,
                self.now,
                super::HOME_SMALL_LEAF_ESTIMATE_MB,
            ) {
                if let Some(stored) = snapshot.eligible_formal.get(&worker.worker_id).filter(|p| {
                    permit.environment_id == env
                        && permit.expires_at_ms > self.now
                        && p.same_grant(&permit)
                }) {
                    self.valid_until_ms = self
                        .valid_until_ms
                        .min(stored.expires_at_ms)
                        .min(permit.expires_at_ms)
                        .min(poll_until);
                    self.formal_members.insert(member.clone());
                    if offer.free > 0 && !snapshot.reservations.formal_members.contains(&member) {
                        self.formal_free.insert(member);
                    }
                }
            }
        }
    }

    pub(super) fn summary(self) -> Summary {
        // Membership, not current free slots, defines a rollout cohort.
        let mut hash = Sha256::new();
        for member in &self.members {
            hash.update((member.len() as u64).to_be_bytes());
            hash.update(member.as_bytes());
        }
        Summary {
            l1_environment: self.environment.map(str::to_owned),
            pool_id: self.pool_id.to_owned(),
            as_of_ms: self.now,
            valid_until_ms: self.valid_until_ms,
            cohort: hex::encode(hash.finalize()),
            shared_free: self.free,
            review_ready: self.review_ready,
            l1: Capacity {
                free: self.free,
                members: self.members.len(),
            },
            formal_compute: Capacity {
                free: self.formal_free.len() as u64,
                members: self.formal_members.len(),
            },
        }
    }
}

fn qualified<'a>(
    worker: &HostCapacityWorker,
    offer: &Offer<'a>,
    scope: Option<&str>,
    now: u64,
) -> Option<&'a ReportedCapacity> {
    let cap = offer.capacity?;
    (offer.l1_draft()
        && !cap.central
        && cap.expires_at_ms > now
        && cap.free_ram_mb.is_some()
        && (!cap.probation_member
            || draft_ready(
                &worker.draft_progress,
                worker.custody_failed,
                worker.spot_audit_failed,
                scope,
                now,
            )))
    .then_some(cap)
}

fn formal(
    reports: &CapacityReports,
    worker: &HostCapacityWorker,
    cap: &ReportedCapacity,
    now: u64,
    required_mb: u32,
) -> Option<(FormalPermit, u64)> {
    if cap.central
        || cap.trusted
        || !cap.probation_member
        || !cap.report.capabilities.contains("lean4:l1")
    {
        return None;
    }
    reports.polled_permit(&worker.worker_id, now, required_mb)
}

/// Called by the store with its transactional worker, load and exam snapshot.
/// No store calls here. The writer also verifies the grant and reservations.
pub(in crate::internal_api) fn admission_offer(
    reports: &CapacityReports,
    worker: &HostCapacityWorker,
    now: u64,
    required_mb: u32,
    public_l1: bool,
) -> Option<SlotOffer> {
    let (cap, blocked) = reports.for_claim(&worker.worker_id, now);
    if blocked {
        return None;
    }
    let scope = reports.draft_scope();
    let offer = Offer::new(worker, cap.as_ref(), scope.as_deref(), now, true, false);
    let cap = qualified(worker, &offer, scope.as_deref(), now)?;
    if offer.free == 0 || offer.draft_memory_ceiling_mb? < required_mb {
        return None;
    }
    let (permit, expires_ms) = if public_l1 {
        let (permit, poll_until) = formal(reports, worker, cap, now, required_mb)?;
        (Some(permit), cap.expires_at_ms.min(poll_until))
    } else {
        (None, cap.expires_at_ms)
    };
    Some(SlotOffer {
        free: offer.free,
        expires_ms,
        permit,
    })
}
