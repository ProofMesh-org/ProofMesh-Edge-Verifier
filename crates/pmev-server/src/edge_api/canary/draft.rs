//! Bounded, demand-driven admission for the ordinary draft pool. Formal
//! reputation and the signed-origin inventory never consume these samples.
pub(super) mod sample;
mod verdict;

use super::{
    can_requalify, draft_ready, lock, stopped, CanaryDesk, CheckerEntry, CheckerSlot, OsRandom,
    TrustRecord,
};
use crate::internal_api::ONLINE_WINDOW_MS;
use crate::now_ms;
use pmev_contract::{
    edge_v2::TrustState,
    pm_v1::{InternalJobState, DRAFT_CAPABILITY},
    tier::HOME_SMALL_LEAF_ESTIMATE_MB,
};
use pmev_store::{ClaimFilter, ClaimedJob, DraftProgress, StoreError, StoredCanary, WorkerRecord};
use sample::Sample;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;
use tokio::sync::{watch, Notify};
use tokio::time::Instant;

const TARGET_PER_KIND: usize = 4;

pub(super) struct Stock {
    environment: String,
    checker: Mutex<Option<CheckerSlot>>,
    waiting: Mutex<[Vec<Weak<()>>; 2]>,
    refill: Notify,
    reset: Notify,
    ready: Notify,
    ready_kinds: AtomicU8,
    /// At most one background request per polarity, even across short polls.
    formal_requests: AtomicU8,
}

impl Stock {
    fn signal(&self, kinds: u8) {
        if self.ready_kinds.fetch_or(kinds, Ordering::Release) == 0 {
            self.ready.notify_one();
        }
    }

    // A probe lives for the poll, including its retries. Never retain the
    // poll just because a previous attempt could not obtain a sample.
    fn request(&self, negative: bool, live: &Arc<()>) {
        let mut waiting = lock(&self.waiting);
        let group = &mut waiting[usize::from(negative)];
        group.retain(|ticket| ticket.strong_count() != 0);
        let ticket = Arc::downgrade(live);
        if group.len() < TARGET_PER_KIND && !group.iter().any(|t| t.ptr_eq(&ticket)) {
            group.push(ticket);
        }
        // Another poll may have taken the previous replacement, even
        // when this ticket is still in the waiting group.
        self.refill.notify_one();
    }

    fn forget(&self, probe: &Probe) {
        let ticket = Arc::downgrade(&probe.live);
        lock(&self.waiting)[usize::from(probe.negative)].retain(|t| !t.ptr_eq(&ticket));
    }

    fn target(&self, negative: bool) -> usize {
        let mut waiting = lock(&self.waiting);
        let group = &mut waiting[usize::from(negative)];
        group.retain(|ticket| ticket.strong_count() != 0);
        group.len()
    }
}

/// One draw per waiting poll, independent of stock wakeups and retries.
#[derive(Clone)]
pub(in crate::edge_api) struct Probe {
    filter: ClaimFilter,
    live: Arc<()>,
    pub(in crate::edge_api) member_id: String,
    pub(in crate::edge_api) negative: bool,
    pub(in crate::edge_api) scope: String,
    pub(in crate::edge_api) expected: DraftProgress,
    pub(in crate::edge_api) delay_ms: u64,
}

/// Remove all business draft lanes while probing or blocked. A formal
/// grant stays in the normal planner even when the checker is busy.
pub(in crate::edge_api) fn gate_drafts(
    filters: &mut Vec<ClaimFilter>,
    scope: Option<&str>,
    p: &DraftProgress,
    record: &WorkerRecord,
    idle: bool,
) -> Option<Probe> {
    if !p.blocked && record.trust_state != TrustState::Probation {
        return None;
    }
    let now = now_ms();
    if draft_ready(
        p,
        record.custody_failed,
        record.spot_audit_failed,
        scope,
        now,
    ) {
        // This assessment vouches only for L1, never a separate glue
        // environment. Existing formal authority is handled above.
        for f in filters.iter_mut().filter(|f| f.lane_id != "L1") {
            f.capabilities.retain(|c| c != DRAFT_CAPABILITY);
        }
        filters.retain(|f| !f.capabilities.is_empty());
        return None;
    }
    let filter = filters
        .iter()
        .find(|f| {
            f.lane_id == "L1"
                && f.memory_cap_mb >= HOME_SMALL_LEAF_ESTIMATE_MB
                && f.capabilities.iter().any(|c| c == DRAFT_CAPABILITY)
        })
        .cloned();
    for f in filters.iter_mut() {
        f.capabilities.retain(|c| c != DRAFT_CAPABILITY);
    }
    filters.retain(|f| !f.capabilities.is_empty());
    if !idle || p.blocked || !can_requalify(record) || p.cooldown_until_ms > now {
        return None;
    }
    // An empty scope can only wait. Attaching a checker wakes these
    // polls for revalidation, never a lease under the old eligibility.
    let current = scope.unwrap_or_default();
    Some(Probe {
        filter: filter?,
        live: Arc::new(()),
        member_id: record.profile.member_id.clone(),
        negative: wants_negative(p, current),
        scope: current.to_owned(),
        expected: p.clone(),
        // Rotation enforces the remaining gap on its monotonic clock.
        delay_ms: if p.updated_ms == 0 {
            0
        } else {
            1_000u64.saturating_sub(now.saturating_sub(p.updated_ms))
        },
    })
}

pub(super) fn scope(environment: &str, fingerprint: &str) -> String {
    crate::edge_api::sha256_hex(format!("draft-v1\n{environment}\n{fingerprint}").as_bytes())
}

impl CanaryDesk {
    pub(in crate::edge_api) fn with_draft_probation(mut self, enabled: bool) -> Self {
        if enabled {
            self.capacity_reports.enable_draft_probation();
        }
        if let Some(lane) = self
            .lanes
            .iter()
            .find(|l| enabled && l.id == "L1" && l.capability == "lean4:l1" && l.supports_canaries)
        {
            self.draft = Some(Stock {
                environment: lane.environment.clone(),
                checker: Mutex::default(),
                waiting: Mutex::default(),
                refill: Notify::new(),
                reset: Notify::new(),
                ready: Notify::new(),
                ready_kinds: AtomicU8::new(0),
                formal_requests: AtomicU8::new(0),
            });
            self.publish_scope(&lock(&self.entries));
        }
        self
    }

    pub(super) fn publish_scope(&self, entries: &BTreeMap<String, CheckerEntry>) {
        let Some(draft) = &self.draft else { return };
        let entry = entries
            .get(&draft.environment)
            .filter(|checker| !checker.fingerprint.trim().is_empty());
        let current = entry.map(|e| scope(&draft.environment, &e.fingerprint));
        let mut slot = lock(&draft.checker);
        let old = self.capacity_reports.draft_scope();
        let replaced =
            entry.is_some_and(|e| !slot.as_ref().is_some_and(|s| Arc::ptr_eq(s, &e.slot)));
        if old != current {
            *lock(&draft.waiting) = Default::default();
            draft.formal_requests.store(0, Ordering::Release);
            if let Some(current) = current {
                self.capacity_reports.set_draft_scope(current);
            } else {
                self.capacity_reports.clear_draft_scope();
            }
        } else if !replaced {
            return;
        }
        *slot = entry.map(|e| e.slot.clone());
        draft.reset.notify_one();
        draft.signal(3);
    }

    // One background check at a time. Retry clocks are independent: a
    // steady stream of new polls must not defeat the checker's backoff.
    pub(in crate::edge_api) async fn run_draft_stock(
        self: Arc<Self>,
        mut stop: watch::Receiver<bool>,
    ) {
        let Some(stock) = &self.draft else {
            stopped(&mut stop).await;
            return;
        };
        let mut retry = [None; 4];
        let mut delay = [1u64; 4];
        loop {
            let next = retry.iter().flatten().copied().min();
            tokio::select! {
                biased;
                () = stopped(&mut stop) => return,
                () = stock.reset.notified() => {
                    retry = [None; 4];
                    delay = [1; 4];
                }
                () = stock.refill.notified() => {}
                () = tokio::time::sleep_until(next.unwrap_or_else(Instant::now)), if next.is_some() => {}
            }
            for index in [1, 0, 2, 3] {
                let negative = index & 1 != 0;
                let formal = index >= 2;
                if retry[index].is_some_and(|at| at > Instant::now()) {
                    continue;
                }
                retry[index] = None;
                let wanted = if formal {
                    stock
                        .formal_requests
                        .fetch_and(!(1 << index), Ordering::AcqRel)
                        & (1 << index)
                        != 0
                } else {
                    stock.target(negative) != 0
                };
                if !wanted {
                    delay[index] = 1;
                    continue;
                }
                let desk = self.clone();
                let fill = tokio::task::spawn_blocking(move || {
                    if formal {
                        desk.fill_formal_probe(negative)
                    } else {
                        desk.fill_draft(negative)
                    }
                });
                let result = tokio::select! {
                    () = stopped(&mut stop) => return,
                    result = fill => result,
                };
                match result {
                    Ok(Ok(Some(count))) => {
                        delay[index] = 1;
                        if formal {
                            continue;
                        }
                        stock.signal(1 << index);
                        if stock.target(negative) > count {
                            stock.refill.notify_one();
                        }
                    }
                    _ => {
                        if !formal {
                            self.metrics.draft_probes_deferred.add(1);
                        }
                        if delay[index] == 1 {
                            tracing::warn!(environment = %stock.environment, formal, "admission sample unavailable, will retry on demand");
                        }
                        retry[index] = Some(Instant::now() + Duration::from_secs(delay[index]));
                        delay[index] = (delay[index] * 2).min(60);
                    }
                }
            }
        }
    }

    pub(super) fn request_formal_probe(&self, negative: bool) {
        if let Some(stock) = &self.draft {
            let bit = 1 << (2 + usize::from(negative));
            if stock.formal_requests.fetch_or(bit, Ordering::AcqRel) & bit == 0 {
                stock.refill.notify_one();
            }
        }
    }

    fn fill_formal_probe(&self, negative: bool) -> Result<Option<usize>, StoreError> {
        let Some(stock) = &self.draft else {
            return Ok(None);
        };
        let env = &stock.environment;
        let Some(draft_scope) = self.capacity_reports.draft_scope() else {
            return Ok(None);
        };
        let current = super::formal_scope(&draft_scope);
        if self
            .store
            .formal_probe_sample(None, env, &current, negative)?
            .is_some()
        {
            return Ok(Some(1));
        }
        let Some(slot) = lock(&stock.checker).clone() else {
            return Ok(None);
        };
        let exercise = {
            let mut checker = lock(&slot);
            let exercise = sample::make_for(env, checker.as_mut(), negative, &current, true);
            let fingerprint = checker.environment_fingerprint();
            let mut entries = lock(&self.entries);
            let Some(entry) = entries.get_mut(env).filter(|e| Arc::ptr_eq(&e.slot, &slot)) else {
                return Ok(None);
            };
            if fingerprint != entry.fingerprint {
                entry.fingerprint = fingerprint;
                self.publish_scope(&entries);
                return Ok(None);
            }
            exercise
        };
        let Some(exercise) = exercise else {
            return Ok(None);
        };
        if self.capacity_reports.draft_scope().as_ref() != Some(&draft_scope) {
            return Ok(None);
        }
        Ok(self.store.insert_canary(exercise, now_ms())?.then_some(1))
    }

    fn fill_draft(&self, negative: bool) -> Result<Option<usize>, StoreError> {
        let Some(stock) = &self.draft else {
            return Ok(None);
        };
        let env = &stock.environment;
        let (slot, current) = {
            let entries = lock(&self.entries);
            let Some(entry) = entries.get(env) else {
                return Ok(None);
            };
            (entry.slot.clone(), scope(env, &entry.fingerprint))
        };
        if self.capacity_reports.draft_scope().as_ref() != Some(&current) {
            return Ok(None);
        }
        let count = self
            .available_samples(env, &current, negative, TARGET_PER_KIND)?
            .len();
        if count >= stock.target(negative) {
            return Ok(Some(count));
        }
        // The slot is shared with formal canaries. Release it between
        // samples and before writing to SQLite. Never hold entries while
        // waiting for a checker or executing Lean.
        let probe = {
            let mut checker = lock(&slot);
            if stock.target(negative) == 0 {
                return Ok(Some(count));
            }
            let result = sample::make(env, checker.as_mut(), negative, &current);
            let fingerprint = checker.environment_fingerprint();
            let mut entries = lock(&self.entries);
            let Some(entry) = entries.get_mut(env).filter(|e| Arc::ptr_eq(&e.slot, &slot)) else {
                return Ok(None);
            };
            if entry.fingerprint != fingerprint {
                entry.fingerprint = fingerprint;
                self.publish_scope(&entries);
                return Ok(None);
            }
            result
        };
        let Some(probe) = probe else { return Ok(None) };
        // A short poll can expire while the checker is running. Keep this
        // one finished sample for the next poll. The next kernel invocation
        // still requires live demand and room in this stock class.
        if self.capacity_reports.draft_scope().as_ref() != Some(&current) {
            return Ok(None);
        }
        Ok(self
            .store
            .insert_canary(probe, now_ms())?
            .then_some(count + 1))
    }

    fn available_samples(
        &self,
        env: &str,
        current: &str,
        negative: bool,
        limit: usize,
    ) -> Result<Vec<StoredCanary>, StoreError> {
        let mut ready = Vec::new();
        // Filter the resource class and polarity before applying the page
        // limit. The import policy lives in the payload, not the job row.
        for stored in
            self.store
                .ready_draft_probes("L1", env, HOME_SMALL_LEAF_ESTIMATE_MB, negative, 8)?
        {
            if let Some(sample) = Sample::read(
                &stored.record,
                &stored.canary_id,
                &stored.request_id,
                current,
            ) {
                if sample.rejection.is_some() != negative {
                    continue;
                }
                match self.store.load_payload("L1", &stored.request_id) {
                    Ok(payload) if sample.matches_basic(&payload, env) => {
                        ready.push(stored);
                        if ready.len() == limit {
                            break;
                        }
                        continue;
                    }
                    Ok(_) => continue,
                    Err(StoreError::Corrupt(_)) => {}
                    Err(error) => return Err(error),
                }
            }
            if self.capacity_reports.draft_scope().as_deref() == Some(current) {
                self.store
                    .withdraw_unused_canary(&stored.canary_id, now_ms())?;
            }
        }
        Ok(ready)
    }

    pub(in crate::edge_api) fn draft_enabled(&self) -> bool {
        self.draft.is_some()
    }

    // Coalesce wakeups for the single dispatcher. Bit 0 is positive stock,
    // bit 1 is negative stock, and a checker replacement wakes both.
    pub(in crate::edge_api) async fn draft_wake(&self) -> u8 {
        if let Some(stock) = &self.draft {
            stock.ready.notified().await;
            stock.ready_kinds.swap(0, Ordering::Acquire)
        } else {
            std::future::pending().await
        }
    }

    // An outstanding sample survives a decline or disconnect. A live worker
    // can hold at most one L1 probe, independently of advertised CPU slots.
    pub(in crate::edge_api) fn try_probe(&self, probe: &Probe) -> Result<Attempt, StoreError> {
        let filter = &probe.filter;
        let id = &filter.worker_id;
        // A sibling's verdict retires this ticket even while the checker
        // is absent. Stop requesting replacement samples for it as well.
        let progress = self.store.draft_progress(id)?;
        if progress.blocked {
            if let Some(stock) = &self.draft {
                stock.forget(probe);
            }
            return Ok(Attempt::Blocked);
        }
        let Some(stock) = &self.draft else {
            return Ok(Attempt::Wait);
        };
        let Some(current) = self.capacity_reports.draft_scope() else {
            return Ok(if probe.scope.is_empty() {
                Attempt::Wait
            } else {
                Attempt::Recheck
            });
        };
        let now = now_ms();
        let worker = self.store.worker(id)?.ok_or(StoreError::UnknownWorker)?;
        if worker.trust_state != TrustState::Probation
            || current != probe.scope
            || progress != probe.expected
            || progress.cooldown_until_ms > now
            || !worker
                .profile
                .member_id
                .eq_ignore_ascii_case(&probe.member_id)
            || !can_requalify(&worker)
            || draft_ready(
                &progress,
                worker.custody_failed,
                worker.spot_audit_failed,
                Some(&current),
                now,
            )
        {
            return Ok(Attempt::Recheck);
        }
        let (capacity, barred) = self.capacity_reports.for_claim(id, now);
        if barred
            || now.saturating_sub(worker.last_seen_at_ms) > ONLINE_WINDOW_MS
            || filter.memory_cap_mb < HOME_SMALL_LEAF_ESTIMATE_MB
            || worker.profile.sandbox_cap_ram_mb < HOME_SMALL_LEAF_ESTIMATE_MB
            || !filter.environment_ids.contains(&stock.environment)
            || capacity.is_none_or(|c| {
                !c.probation_member
                    || !c.l1_draft
                    || c.report.active_slots != 0
                    || c.available(0, worker.profile.cpu_logical_cores) == 0
                    || !c.report.capabilities.contains(DRAFT_CAPABILITY)
                    || c.free_ram_mb.is_none_or(|free| {
                        crate::edge_api::assign::memory_cap_mb(&worker.profile, free)
                            < filter.memory_cap_mb
                    })
            })
            || self.store.active_leases(id, now)? != 0
        {
            stock.forget(probe);
            return Ok(Attempt::Wait);
        }
        let env = &stock.environment;
        let stored = if let Some(held) = self.store.outstanding_draft_probe(id)? {
            if held.state != InternalJobState::Queued {
                return Ok(Attempt::Wait);
            }
            if Sample::read(&held.record, &held.canary_id, &held.request_id, &current).is_none() {
                if self.capacity_reports.draft_scope().as_ref() == Some(&current) {
                    self.store.withdraw_queued_probe(&held.canary_id, now)?;
                }
                return Ok(Attempt::Wait);
            }
            held
        } else {
            let negative = probe.negative;
            let candidate = self
                .available_samples(env, &current, negative, 1)?
                .into_iter()
                .next();
            let Some(stored) = candidate else {
                if self.capacity_reports.draft_scope().as_ref() != Some(&current) {
                    return Ok(Attempt::Recheck);
                }
                stock.request(negative, &probe.live);
                return Ok(Attempt::OutOfStock);
            };
            stored
        };
        stock.forget(probe);
        if self.capacity_reports.draft_scope().as_ref() != Some(&current) {
            return Ok(Attempt::Recheck);
        }
        self.issue_draft_at(filter, &progress, stored, &current, now_ms())
    }

    fn issue_draft_at(
        &self,
        filter: &ClaimFilter,
        progress: &DraftProgress,
        stored: StoredCanary,
        current: &str,
        issued_at: u64,
    ) -> Result<Attempt, StoreError> {
        // Validate at the exact acquisition time the verdict will see.
        if Sample::read_at(
            &stored.record,
            &stored.canary_id,
            &stored.request_id,
            current,
            issued_at,
        )
        .is_none()
        {
            return Ok(Attempt::Wait);
        }
        let named = ClaimFilter {
            capabilities: vec![DRAFT_CAPABILITY.into()],
            request_id: Some(stored.request_id),
            ..filter.clone()
        };
        let Some(job) = self.store.claim_draft_probe(named, progress, issued_at)? else {
            return Ok(Attempt::Wait);
        };
        self.metrics.draft_probes_assigned.add(1);
        Ok(Attempt::Claimed(Box::new(job)))
    }
}

pub(in crate::edge_api) enum Attempt {
    Wait,
    OutOfStock,
    Blocked,
    Recheck,
    Claimed(Box<ClaimedJob>),
}

// Use the existing probation draw between compulsory checks. Bound the
// number of controls so unlucky sampling cannot keep a healthy node waiting.
fn wants_negative(p: &DraftProgress, current: &str) -> bool {
    if p.scope == current && (p.retest_negative_pending || p.retest_positive_pending) {
        return p.retest_negative_pending;
    }
    if p.scope != current || p.passed == 0 || p.positive >= 4 {
        return true;
    }
    if p.passed >= 4 {
        return false;
    }
    let mut trust = TrustRecord {
        canary_due: false,
        ..Default::default()
    };
    trust.wants_canary(&mut OsRandom::default())
}
