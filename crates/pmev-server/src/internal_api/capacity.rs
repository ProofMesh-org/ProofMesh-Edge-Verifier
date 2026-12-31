//! Worker capacity reports, expiry and center-side drains.

use super::CapacityReports;
use pmev_contract::edge_v2::CapacityReport;
use pmev_store::FormalPermit;
use std::collections::{HashMap, HashSet};
use std::sync::{MutexGuard, PoisonError};

/// Fresh node capacity is deliberately held only in memory. A restart or a
/// missed heartbeat makes it unknown until a new negotiated report arrives.
#[derive(Debug, Clone)]
pub struct ReportedCapacity {
    pub report: CapacityReport,
    pub effective_kinds: Vec<String>,
    pub trusted: bool,
    pub central: bool,
    /// The negotiated draft kind also covers GLUE. Only this exact
    /// environment match can back an L1 probation qualification.
    pub l1_draft: bool,
    pub probation_member: bool,
    pub free_ram_mb: Option<u32>,
    pub expires_at_ms: u64,
    pub expired: bool,
    /// A center-side drain takes effect immediately, while the worker's next
    /// heartbeat may still be in flight. Keep it separate from the worker's
    /// own reason so a stale `ok` report cannot add headroom after drain.
    pub center_draining: bool,
}

impl ReportedCapacity {
    pub(crate) fn reported_at_ms(&self) -> u64 {
        self.expires_at_ms.saturating_sub(CapacityReports::LEASE_MS)
    }

    pub(crate) fn ceiling(&self, cpu_logical_cores: u16) -> u64 {
        u64::from(
            self.report
                .effective_slots
                .min(cpu_logical_cores.clamp(1, 16)),
        )
    }

    /// The heartbeat already deducted its running jobs. Only additional
    /// center leases need to be deducted again from that snapshot.
    pub(crate) fn available(&self, active_leases: u64, cpu_logical_cores: u16) -> u64 {
        if self.expired || self.center_draining || self.report.capacity_reason != "ok" {
            return 0;
        }
        let newly_active = active_leases.saturating_sub(u64::from(self.report.active_slots));
        u64::from(self.report.available_slots)
            .saturating_sub(newly_active)
            .min(
                self.ceiling(cpu_logical_cores)
                    .saturating_sub(active_leases),
            )
    }
}

/// Kept beside the offer, never used to admit work or exported in capacity stats.
#[derive(Default)]
pub(crate) struct ReportEvidence {
    generation: u64,
    pub(crate) heartbeat_slots_free: Option<u16>,
    pub(crate) trust_root_version: Option<u64>,
}

#[derive(Default)]
pub(crate) struct CapacityReportsInner {
    // Populated only while an L1 probation checker is attached.
    draft_scope: Option<String>,
    draft_probation: bool,
    audit_unavailable: bool,
    reports: HashMap<String, (ReportedCapacity, ReportEvidence)>,
    report_generation: u64,
    // Heartbeat and claim progress expire independently.
    formal: HashMap<String, FormalOffer>,
    /// Only a configured central worker reporting the exact L1 toolchain.
    reviewer: Option<ReviewerOffer>,
    expired_workers: HashSet<String>,
    // A heartbeat may lift only the drain it observed before reading trust.
    center_draining: HashMap<String, u64>,
    next_generation: u64,
}

struct FormalOffer {
    permit: FormalPermit,
    limit_mb: u32,
    poll_until_ms: u64,
}

struct ReviewerOffer {
    worker_id: String,
    member_id: String,
    limit_mb: u32,
}

impl CapacityReportsInner {
    fn set_center_draining(&mut self, worker_id: &str, draining: bool) {
        if draining {
            self.clear_reviewer(worker_id);
            self.formal.remove(worker_id);
            self.next_generation = self.next_generation.wrapping_add(1);
            self.center_draining
                .insert(worker_id.to_owned(), self.next_generation);
        } else {
            self.center_draining.remove(worker_id);
        }
        if let Some((entry, _)) = self.reports.get_mut(worker_id) {
            entry.center_draining = draining;
        }
    }

    pub(crate) fn lift_center_draining(&mut self, worker_id: &str) {
        self.set_center_draining(worker_id, false);
    }

    fn clear_reviewer(&mut self, worker_id: &str) {
        if self
            .reviewer
            .as_ref()
            .is_some_and(|offer| offer.worker_id == worker_id)
        {
            self.reviewer = None;
        }
    }

    pub(crate) fn reviewer_offer(&mut self, worker_id: &str, member_id: String, limit_mb: u32) {
        self.reviewer = Some(ReviewerOffer {
            worker_id: worker_id.to_owned(),
            member_id,
            limit_mb,
        });
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn report_for_worker(
        &mut self,
        worker_id: &str,
        report: CapacityReport,
        effective_kinds: Vec<String>,
        trusted: bool,
        central: bool,
        l1_draft: bool,
        probation_member: bool,
        free_ram_mb: Option<u32>,
        now_ms: u64,
    ) -> &mut ReportEvidence {
        self.clear_reviewer(worker_id);
        // A late heartbeat starts a new offer cycle. An earlier poll cannot
        // re-enable formal capacity after the old report expired.
        if self.reports.get(worker_id).is_some_and(|(old, _)| {
            old.expires_at_ms <= now_ms
                || old.report.capabilities != report.capabilities
                || old.report.toolchains != report.toolchains
        }) || self.expired_workers.contains(worker_id)
        {
            self.formal.remove(worker_id);
        }
        self.expired_workers.remove(worker_id);
        let capacity = ReportedCapacity {
            report,
            effective_kinds,
            trusted,
            central,
            l1_draft,
            probation_member,
            free_ram_mb,
            expires_at_ms: now_ms.saturating_add(CapacityReports::LEASE_MS),
            center_draining: self.center_draining.contains_key(worker_id),
            expired: false,
        };
        self.report_generation = self.report_generation.wrapping_add(1);
        let evidence = ReportEvidence {
            generation: self.report_generation,
            ..ReportEvidence::default()
        };
        &mut self
            .reports
            .entry(worker_id.to_owned())
            .insert_entry((capacity, evidence))
            .into_mut()
            .1
    }

    pub(crate) fn clear(&mut self, worker_id: &str) {
        self.clear_reviewer(worker_id);
        self.formal.remove(worker_id);
        if !self.center_draining.contains_key(worker_id) {
            self.reports.remove(worker_id);
            self.expired_workers.remove(worker_id);
        }
    }
}

impl CapacityReports {
    pub(crate) fn set_audit_unavailable(&self, unavailable: bool) {
        self.lock().audit_unavailable = unavailable;
    }

    pub(crate) fn audit_unavailable(&self) -> bool {
        self.lock().audit_unavailable
    }

    pub(crate) fn reviewer_ready(&self, worker_id: &str, now: u64, required_mb: u32) -> bool {
        self.reviewer_until(worker_id, now, required_mb, None)
            .is_some()
    }

    pub(super) fn reviewer_until(
        &self,
        worker_id: &str,
        now: u64,
        required_mb: u32,
        submitter: Option<&str>,
    ) -> Option<u64> {
        let inner = self.lock();
        let offer = inner.reviewer.as_ref()?;
        let (report, _) = inner.reports.get(worker_id)?;
        (offer.worker_id == worker_id
            && !submitter.is_some_and(|id| id.eq_ignore_ascii_case(&offer.member_id))
            && offer.limit_mb >= required_mb
            && report.trusted
            && report.central
            && !report.center_draining
            && !inner.expired_workers.contains(worker_id)
            && report.expires_at_ms > now
            && report.report.capacity_reason == "ok"
            && report.report.available_slots > 0
            && report.report.capabilities.contains("lean4:l1")
            && report.effective_kinds.iter().any(|kind| kind == "L1"))
        .then_some(report.expires_at_ms)
    }

    pub(crate) fn formal_offer(&self, worker_id: &str, permit: Option<(FormalPermit, u32)>) {
        self.formal_offer_at(worker_id, permit, crate::now_ms());
    }

    pub(super) fn formal_offer_at(
        &self,
        worker_id: &str,
        permit: Option<(FormalPermit, u32)>,
        now_ms: u64,
    ) {
        let mut inner = self.lock();
        if let Some((permit, limit_mb)) = permit.filter(|(p, _)| {
            p.worker_id == worker_id
                && inner
                    .reports
                    .get(worker_id)
                    .is_some_and(|(r, _)| r.expires_at_ms > now_ms)
                && !inner.center_draining.contains_key(worker_id)
        }) {
            inner.formal.insert(
                worker_id.to_owned(),
                FormalOffer {
                    permit,
                    limit_mb,
                    poll_until_ms: now_ms.saturating_add(Self::LEASE_MS),
                },
            );
        } else {
            inner.formal.remove(worker_id);
        }
    }

    pub(crate) fn permit(
        &self,
        worker_id: &str,
        now_ms: u64,
        required_mb: u32,
    ) -> Option<FormalPermit> {
        self.polled_permit(worker_id, now_ms, required_mb)
            .map(|(permit, _)| permit)
    }

    pub(super) fn polled_permit(
        &self,
        worker_id: &str,
        now_ms: u64,
        required_mb: u32,
    ) -> Option<(FormalPermit, u64)> {
        let inner = self.lock();
        if inner.audit_unavailable {
            return None;
        }
        inner
            .formal
            .get(worker_id)
            .filter(|offer| {
                offer.limit_mb >= required_mb
                    && offer.permit.expires_at_ms > now_ms
                    && offer.poll_until_ms > now_ms
                    && inner.reports.get(worker_id).is_some_and(|(r, _)| {
                        r.expires_at_ms > now_ms
                            && r.probation_member
                            && r.l1_draft
                            && !r.central
                            && !r.trusted
                            && r.report.capabilities.contains("lean4:l1")
                    })
                    && !inner.center_draining.contains_key(worker_id)
                    && !inner.expired_workers.contains(worker_id)
            })
            .map(|offer| (offer.permit.clone(), offer.poll_until_ms))
    }

    pub(crate) fn enable_draft_probation(&self) {
        self.lock().draft_probation = true;
    }

    pub(crate) fn set_draft_scope(&self, scope: String) {
        let mut inner = self.lock();
        if inner.draft_scope.as_ref() != Some(&scope) {
            inner.formal.clear();
        }
        inner.draft_scope = Some(scope);
    }

    pub(crate) fn clear_draft_scope(&self) {
        let mut inner = self.lock();
        inner.formal.clear();
        inner.draft_scope = None;
    }

    pub(crate) fn draft_scope(&self) -> Option<String> {
        self.lock().draft_scope.clone()
    }

    /// Capture the publication before the database read. Two consecutive
    /// heartbeats can have identical timestamps and different device limits.
    pub(crate) fn draft_context(&self, worker_id: &str) -> (Option<String>, Option<u64>) {
        let inner = self.lock();
        let generation = inner.reports.get(worker_id).map(|(_, e)| e.generation);
        (inner.draft_scope.clone(), generation)
    }

    /// Recheck the hint only. Do not refresh or expire any offers here.
    pub(crate) fn current_draft_report(
        &self,
        worker_id: &str,
        scope: &str,
        generation: u64,
        last_seen: u64,
        checked_at: u64,
        min_root: Option<u64>,
    ) -> bool {
        let inner = self.lock();
        let Some((cap, evidence)) = inner.reports.get(worker_id) else {
            return false;
        };
        let now = crate::now_ms();
        evidence.generation == generation
            && evidence.heartbeat_slots_free == Some(1)
            && min_root.is_none_or(|min| evidence.trust_root_version.is_some_and(|v| v >= min))
            && now >= checked_at
            && now.saturating_sub(last_seen) <= super::ONLINE_WINDOW_MS
            && now < cap.expires_at_ms
            && !cap.expired
            && !cap.center_draining
            && inner.draft_scope.as_deref() == Some(scope)
            && !inner.center_draining.contains_key(worker_id)
            && !inner.expired_workers.contains(worker_id)
    }

    pub(super) const LEASE_MS: u64 = 30_000;
    const RETAIN_EXPIRED_MS: u64 = 5 * 60_000;

    fn lock(&self) -> MutexGuard<'_, CapacityReportsInner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn drain_generation(&self, worker_id: &str) -> Option<u64> {
        self.lock().center_draining.get(worker_id).copied()
    }

    /// Do not hold the lock across the trust lookup. If a newer drain
    /// arrived during that lookup, ignore the stale healthy response.
    pub(crate) fn after_trust_check(
        &self,
        worker_id: &str,
        observed_drain: Option<u64>,
    ) -> Option<MutexGuard<'_, CapacityReportsInner>> {
        let inner = self.lock();
        let current = inner.center_draining.get(worker_id).copied();
        (current.is_none() || current == observed_drain).then_some(inner)
    }

    pub fn report(
        &self,
        worker_id: &str,
        report: CapacityReport,
        effective_kinds: Vec<String>,
        trusted: bool,
        now_ms: u64,
    ) {
        // The compatibility caller has no central authority or evidence
        // distinguishing L1 from GLUE.
        let mut inner = self.lock();
        let probation_member = inner.draft_probation;
        inner.report_for_worker(
            worker_id,
            report,
            effective_kinds,
            trusted,
            false,
            false,
            probation_member,
            None,
            now_ms,
        );
    }

    pub fn set_center_draining(&self, worker_id: &str, draining: bool) {
        self.lock().set_center_draining(worker_id, draining);
    }

    pub fn lift_center_draining(&self, worker_id: &str) {
        self.lock().lift_center_draining(worker_id);
    }

    pub fn clear(&self, worker_id: &str) {
        self.lock().clear(worker_id);
    }

    pub fn expired(&self, worker_id: &str) -> bool {
        self.lock().expired_workers.contains(worker_id)
    }

    pub fn get(&self, worker_id: &str, now_ms: u64) -> Option<ReportedCapacity> {
        self.for_claim(worker_id, now_ms).0
    }

    /// Read capacity and the admission block together, including drains before
    /// the first negotiated report and expiry after detail eviction.
    pub(crate) fn for_claim(
        &self,
        worker_id: &str,
        now_ms: u64,
    ) -> (Option<ReportedCapacity>, bool) {
        let mut inner = self.lock();
        if inner.expired_workers.contains(worker_id) {
            return (None, true);
        }
        let report = inner.reports.get(worker_id).map(|(entry, _)| entry);
        if report.is_some_and(|entry| entry.expires_at_ms <= now_ms) {
            inner.expired_workers.insert(worker_id.to_owned());
            return (None, true);
        }
        let blocked = inner.center_draining.contains_key(worker_id);
        (report.cloned(), blocked)
    }

    pub fn snapshot(&self, now_ms: u64) -> HashMap<String, ReportedCapacity> {
        let mut inner = self.lock();
        let CapacityReportsInner {
            reports,
            expired_workers,
            formal,
            ..
        } = &mut *inner;
        reports.retain(|worker_id, (entry, _)| {
            // A clock correction cannot revive an already expired report.
            entry.expired = entry.expires_at_ms <= now_ms || expired_workers.contains(worker_id);
            if entry.expired && !expired_workers.contains(worker_id) {
                expired_workers.insert(worker_id.clone());
            }
            entry.expires_at_ms.saturating_add(Self::RETAIN_EXPIRED_MS) > now_ms
        });
        formal.retain(|id, offer| {
            !expired_workers.contains(id)
                && reports.contains_key(id)
                && offer.permit.expires_at_ms > now_ms
                && offer.poll_until_ms > now_ms
        });
        reports
            .iter()
            .map(|(id, (entry, _))| (id.clone(), entry.clone()))
            .collect()
    }
}
