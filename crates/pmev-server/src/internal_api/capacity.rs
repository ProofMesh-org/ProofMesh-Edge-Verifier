//! Worker capacity reports, expiry and center-side drains.

use super::CapacityReports;
use pmev_contract::edge_v2::CapacityReport;
use std::collections::{HashMap, HashSet};
use std::sync::{MutexGuard, PoisonError};

/// Fresh node capacity is deliberately held only in memory. A restart or a
/// missed heartbeat makes it unknown until a new negotiated report arrives.
#[derive(Debug, Clone)]
pub struct ReportedCapacity {
    pub report: CapacityReport,
    pub effective_kinds: Vec<String>,
    pub trusted: bool,
    pub expires_at_ms: u64,
    pub expired: bool,
    /// A center-side drain takes effect immediately, while the worker's next
    /// heartbeat may still be in flight. Keep it separate from the worker's
    /// own reason so a stale `ok` report cannot add headroom after drain.
    pub center_draining: bool,
}

#[derive(Default)]
pub(crate) struct CapacityReportsInner {
    reports: HashMap<String, ReportedCapacity>,
    expired_workers: HashSet<String>,
    // A heartbeat may lift only the drain it observed before reading trust.
    center_draining: HashMap<String, u64>,
    next_generation: u64,
}

impl CapacityReportsInner {
    fn set_center_draining(&mut self, worker_id: &str, draining: bool) {
        if draining {
            self.next_generation = self.next_generation.wrapping_add(1);
            self.center_draining
                .insert(worker_id.to_owned(), self.next_generation);
        } else {
            self.center_draining.remove(worker_id);
        }
        if let Some(entry) = self.reports.get_mut(worker_id) {
            entry.center_draining = draining;
        }
    }

    pub(crate) fn lift_center_draining(&mut self, worker_id: &str) {
        self.set_center_draining(worker_id, false);
    }

    pub(crate) fn report(
        &mut self,
        worker_id: &str,
        report: CapacityReport,
        effective_kinds: Vec<String>,
        trusted: bool,
        now_ms: u64,
    ) {
        self.expired_workers.remove(worker_id);
        self.reports.insert(
            worker_id.to_owned(),
            ReportedCapacity {
                report,
                effective_kinds,
                trusted,
                expires_at_ms: now_ms.saturating_add(CapacityReports::LEASE_MS),
                center_draining: self.center_draining.contains_key(worker_id),
                expired: false,
            },
        );
    }

    pub(crate) fn clear(&mut self, worker_id: &str) {
        if !self.center_draining.contains_key(worker_id) {
            self.reports.remove(worker_id);
            self.expired_workers.remove(worker_id);
        }
    }
}

impl CapacityReports {
    const LEASE_MS: u64 = 30_000;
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
        self.lock()
            .report(worker_id, report, effective_kinds, trusted, now_ms);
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
        let report = inner.reports.get(worker_id);
        if report.is_some_and(|entry| entry.expires_at_ms <= now_ms) {
            if !inner.expired_workers.contains(worker_id) {
                inner.expired_workers.insert(worker_id.to_owned());
            }
            return (None, true);
        }
        let blocked = inner.center_draining.contains_key(worker_id)
            || inner.expired_workers.contains(worker_id);
        (report.cloned(), blocked)
    }

    pub fn snapshot(&self, now_ms: u64) -> HashMap<String, ReportedCapacity> {
        let mut inner = self.lock();
        let CapacityReportsInner {
            reports,
            expired_workers,
            ..
        } = &mut *inner;
        reports.retain(|worker_id, entry| {
            entry.expired = entry.expires_at_ms <= now_ms;
            if entry.expired && !expired_workers.contains(worker_id) {
                expired_workers.insert(worker_id.clone());
            }
            entry.expires_at_ms.saturating_add(Self::RETAIN_EXPIRED_MS) > now_ms
        });
        reports.clone()
    }
}
