use super::{
    lock, now_ms, CanaryDesk, CanaryStock, CheckerSlot, Lane, LaneCanaries, OsRandom, RandomSource,
    Store, StoreError, TrustedChecker, WorkerRecord, LOG_TARGET, MAX_AGE_MS,
};
use pmev_contract::{edge_v2::MemoryClass, pm_v1::LeanPayload};
use pmev_scheduler::stealth_canary::{
    forge, CanaryStore, CheckVerdict, ConfirmedCanary, EdgeTask, ForgeError, TaskSnapshot,
};
use pmev_store::{StockOffer, StockPurpose};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[cfg(test)]
mod tests;

/// Unused canaries kept per lane.
const STOCK: usize = 16;
/// Forged in one round, so that a lane does not starve the others.
const FORGED_PER_ROUND: usize = 4;
const VARIANTS_PER_ORIGIN: usize = 8;
const ORIGINS: u32 = 64;
const WAITING_MEMBERS: usize = 64;
const NEED_TTL: Duration = Duration::from_secs(2 * 3600);
const IDLE_TTL: Duration = Duration::from_millis(crate::internal_api::ONLINE_WINDOW_MS);
// About one online window of five-second member turns, in addition to
// the current offer. Bound memory even if polls arrive in a burst.
const IDLE_HISTORY: usize = 24;

/// Missed substitutions and idle probation polls share one bounded queue.
/// Hints never reserve a sample, authorize a claim, or change durable debt.
/// Each member gets at most one hint per purpose across all devices.
/// The 64-member limit therefore bounds this queue at 192 hints per lane.
#[derive(Default)]
pub(super) struct FormalNeeds(BTreeMap<String, VecDeque<Need>>);

#[derive(Clone)]
struct Need {
    permit: Option<pmev_store::FormalPermit>,
    class: Option<MemoryClass>,
    idle: bool,
    member: String,
    worker: String,
    memory_cap_mb: u32,
    requested: Instant,
    checked: bool,
    cursor: Option<(i64, i64)>,
    idle_pages: VecDeque<IdlePage>,
    idle_read: Option<Arc<()>>,
}

/// Inactive device configurations keep their progress but never enter
/// the offer list or give this member another turn.
#[derive(Clone)]
struct IdlePage {
    worker: String,
    class: Option<MemoryClass>,
    cap: u32,
    requested: Instant,
    cursor: Option<(i64, i64)>,
    read: Option<Arc<()>>,
}

impl IdlePage {
    fn fresh(&self) -> bool {
        self.requested.elapsed() < IDLE_TTL
    }

    fn matches(&self, need: &Need) -> bool {
        self.worker == need.worker && self.class == need.class && self.cap == need.memory_cap_mb
    }
}

impl Need {
    fn fresh(&self) -> bool {
        let ttl = if self.idle { IDLE_TTL } else { NEED_TTL };
        self.requested.elapsed() < ttl
            && self
                .permit
                .as_ref()
                .is_none_or(|p| p.expires_at_ms > now_ms())
    }

    fn same_slot(&self, other: &Self) -> bool {
        self.member == other.member
            && self.idle == other.idle
            && self.permit.is_some() == other.permit.is_some()
    }

    fn same_offer(&self, other: &Self) -> bool {
        self.same_slot(other)
            && self.worker == other.worker
            && self.class == other.class
            && self.memory_cap_mb == other.memory_cap_mb
            && match (&self.permit, &other.permit) {
                (Some(a), Some(b)) => a.same_grant(b),
                (None, None) => true,
                _ => false,
            }
    }

    fn switch_idle_device(&mut self, previous: &mut Self) {
        let pages = &mut previous.idle_pages;
        // Take a hit out before making room for the outgoing device.
        if let Some(page) = pages
            .iter()
            .position(|p| p.matches(self))
            .and_then(|i| pages.remove(i))
        {
            self.cursor = page.cursor;
            self.idle_read = page.read;
        }
        if pages.len() == IDLE_HISTORY {
            pages.pop_front();
        }
        pages.push_back(IdlePage {
            worker: std::mem::take(&mut previous.worker),
            class: previous.class,
            cap: previous.memory_cap_mb,
            requested: previous.requested,
            cursor: previous.cursor,
            read: previous.idle_read.take(),
        });
    }

    fn offer(&self) -> StockOffer {
        StockOffer {
            worker: self.worker.clone(),
            cap: self.memory_cap_mb,
            class: self.class,
            purpose: if self.permit.is_some() {
                StockPurpose::PublicAudit
            } else if self.idle {
                StockPurpose::Probation
            } else {
                StockPurpose::Business
            },
        }
    }
}

impl FormalNeeds {
    fn record(&mut self, lane: &str, mut need: Need) {
        let queue = self.0.entry(lane.to_owned()).or_default();
        queue.retain(Need::fresh);
        if !need.fresh() {
            return;
        }
        need.member.make_ascii_lowercase();
        if let Some(existing) = queue.iter_mut().find(|n| n.same_slot(&need)) {
            existing.idle_pages.retain(IdlePage::fresh);
            if existing.same_offer(&need) {
                need.checked = existing.checked;
                need.cursor = existing.cursor;
                need.idle_read = existing.idle_read.take();
            } else if need.idle {
                need.switch_idle_device(existing);
            }
            need.idle_pages = std::mem::take(&mut existing.idle_pages);
            *existing = need;
            return;
        }
        // Reclaim one member only if every live purpose already had a turn.
        if queue.len() >= WAITING_MEMBERS {
            let mut checked = BTreeMap::new();
            for n in queue.iter() {
                *checked.entry(&n.member).or_insert(true) &= n.checked;
            }
            if checked.len() >= WAITING_MEMBERS && !checked.contains_key(&need.member) {
                let Some(retry) = queue.iter().find(|n| checked[&n.member]) else {
                    return;
                };
                let member = retry.member.clone();
                queue.retain(|n| n.member != member);
            }
        }
        queue.push_back(need);
    }

    fn next(&mut self, lane: &str, targeted: bool) -> Option<Need> {
        let queue = self.0.get_mut(lane)?;
        queue.retain(Need::fresh);
        // Recheck after waiting for the checker. An expired idle request
        // must not turn an extra round into an ordinary stock rotation.
        let index = queue.iter().position(|n| !targeted || n.idle)?;
        let mut need = queue.remove(index)?;
        need.checked = true;
        // The store read runs without the queue lock. A poll may move this
        // read into history, or evict and recreate the very same offer.
        need.idle_read = need.idle.then(|| Arc::new(()));
        let idle_pages = std::mem::take(&mut need.idle_pages);
        queue.push_back(Need {
            idle_pages,
            ..need.clone()
        });
        Some(need)
    }

    fn waiting(&self, lane: &str) -> Vec<StockOffer> {
        self.0
            .get(lane)
            .into_iter()
            .flatten()
            .filter(|n| n.fresh())
            .map(Need::offer)
            .collect()
    }

    fn advance(&mut self, lane: &str, need: &Need) {
        let Some(current) = self
            .0
            .get_mut(lane)
            .into_iter()
            .flatten()
            .find(|n| n.same_slot(need))
        else {
            return;
        };
        if !need.idle {
            if current.same_offer(need) {
                current.cursor = need.cursor;
            }
            return;
        }
        if !need.fresh() || !current.fresh() {
            return;
        }
        let (cursor, read) = if current.same_offer(need) {
            (&mut current.cursor, &mut current.idle_read)
        } else if let Some(page) = current
            .idle_pages
            .iter_mut()
            .find(|p| p.matches(need) && p.fresh())
        {
            (&mut page.cursor, &mut page.read)
        } else {
            return;
        };
        if read
            .as_ref()
            .zip(need.idle_read.as_ref())
            .is_some_and(|(a, b)| Arc::ptr_eq(a, b))
        {
            *cursor = need.cursor;
            *read = None;
        }
    }
}

impl CanaryDesk {
    pub(super) fn need_formal_sample(&self, lane: &str, worker: &WorkerRecord, memory_cap_mb: u32) {
        self.record_need(lane, worker, memory_cap_mb, None, None, false);
    }

    pub(super) fn need_idle_sample(
        &self,
        lane: &str,
        worker: &WorkerRecord,
        cap: u32,
        class: Option<MemoryClass>,
    ) {
        self.record_need(lane, worker, cap, None, class, true);
        self.idle_miss.notify_one();
    }

    pub(super) fn need_restricted_sample(
        &self,
        permit: &pmev_store::FormalPermit,
        worker: &WorkerRecord,
        memory_cap_mb: u32,
        class: Option<pmev_contract::edge_v2::MemoryClass>,
    ) {
        self.record_need(
            "L1",
            worker,
            memory_cap_mb,
            Some(permit.clone()),
            class,
            false,
        );
    }

    fn record_need(
        &self,
        lane: &str,
        worker: &WorkerRecord,
        memory_cap_mb: u32,
        permit: Option<pmev_store::FormalPermit>,
        class: Option<MemoryClass>,
        idle: bool,
    ) {
        lock(&self.formal_needs).record(
            lane,
            Need {
                permit,
                class,
                idle,
                member: worker.profile.member_id.clone(),
                worker: worker.profile.worker_id.clone(),
                memory_cap_mb,
                requested: Instant::now(),
                checked: false,
                cursor: None,
                idle_pages: VecDeque::new(),
                idle_read: None,
            },
        );
    }

    pub(super) fn restock_all(&self) {
        self.refill(false);
    }

    pub(super) fn restock_waiting(&self) {
        self.refill(true);
    }

    fn refill(&self, targeted: bool) {
        let snapshot: Vec<(String, CheckerSlot)> = lock(&self.entries)
            .iter()
            .map(|(environment, entry)| (environment.clone(), entry.slot.clone()))
            .collect();
        for (environment, slot) in &snapshot {
            let fingerprint = lock(slot).environment_fingerprint();
            let mut entries = lock(&self.entries);
            if let Some(current) = entries.get_mut(environment) {
                if Arc::ptr_eq(&current.slot, slot) {
                    current.fingerprint = fingerprint;
                    self.publish_scope(&entries);
                }
            }
        }
        for lane in self.lanes.iter().filter(|lane| lane.supports_canaries) {
            if targeted
                && !lock(&self.formal_needs)
                    .0
                    .get(&lane.id)
                    .is_some_and(|q| q.iter().any(|n| n.idle && n.fresh()))
            {
                continue;
            }
            let Some(slot) = lock(&self.entries)
                .get(&lane.environment)
                .map(|entry| entry.slot.clone())
            else {
                continue;
            };
            let mut checker = lock(&slot);
            let mut checker_fault = false;
            let status = match self.restock(lane, checker.as_mut(), &mut checker_fault, targeted) {
                Ok(Some(status)) => status,
                Ok(None) => continue,
                Err(_) => {
                    tracing::warn!(target: LOG_TARGET, lane = %lane.id, "cannot refill the canary stock");
                    CanaryStock::StoreError
                }
            };
            // Empty or full stock can skip the kernel entirely. After a fault,
            // confirm a fresh local baseline before restoring restricted offers.
            // Do not publish this control as a worker exercise or hold entries
            // while invoking Lean.
            if lane.id == "L1"
                && !checker_fault
                && self.review.is_some()
                && self.capacity_reports.audit_unavailable()
                && !matches!(
                    status,
                    CanaryStock::StoreError | CanaryStock::RandomUnavailable
                )
            {
                if let Some(scope) = self.capacity_reports.draft_scope() {
                    checker_fault = super::draft::sample::make_for(
                        &lane.environment,
                        checker.as_mut(),
                        false,
                        &super::formal_scope(&scope),
                        true,
                    )
                    .is_none();
                }
            }
            // A replacement checker must validate this inventory against its own
            // fingerprint before "ready" is published again.
            let entries = lock(&self.entries);
            if entries
                .get(&lane.environment)
                .is_some_and(|entry| Arc::ptr_eq(&entry.slot, &slot))
            {
                self.metrics.canary_stock(&lane.id, status);
                if lane.id == "L1" {
                    let unavailable = matches!(
                        status,
                        CanaryStock::CheckerUnavailable
                            | CanaryStock::BaselineUnconfirmed
                            | CanaryStock::RandomUnavailable
                            | CanaryStock::StoreError
                    );
                    self.capacity_reports
                        .set_audit_unavailable(unavailable || checker_fault);
                }
            }
        }
    }

    /// Only formal, signed passes in the same scope can seed inventory. A healthy
    /// lane handling drafts alone will therefore report `no_formal_origins`.
    fn restock(
        &self,
        lane: &Lane,
        checker: &mut dyn TrustedChecker,
        checker_fault: &mut bool,
        targeted: bool,
    ) -> Result<Option<CanaryStock>, StoreError> {
        let mut canaries = LaneCanaries {
            restricted: None,
            store: &self.store,
            lane_id: &lane.id,
            memory_cap_mb: u32::MAX,
            assigned: false,
        };
        let fingerprint = checker.environment_fingerprint();
        let mut ready = 0;
        for record in canaries.ready(&lane.capability, &lane.environment, 4 * STOCK)? {
            let id = record.canary_id.clone();
            let fresh = record.environment_fingerprint == fingerprint
                && now_ms().saturating_sub(record.confirmed_at_ms) <= MAX_AGE_MS;
            if fresh
                && ConfirmedCanary::from_record(record).is_some()
                && self.store.formal_canary_source_present(&id)?
            {
                ready += 1;
            } else {
                self.store.withdraw_unused_canary(&id, now_ms())?;
            }
        }
        // Rotate even when this member has no eligible source. Extra rounds
        // only consider independent sources and share the same stock cap.
        let need = lock(&self.formal_needs).next(&lane.id, targeted);
        let mut batch = match need {
            Some(mut need) => {
                let batch = if let Some(p) = &need.permit {
                    self.store.restricted_canary_origins(
                        p,
                        need.memory_cap_mb,
                        need.class,
                        ORIGINS,
                        &mut need.cursor,
                        now_ms(),
                    )?
                } else if need.idle {
                    self.store.idle_canary_origins(
                        &lane.id,
                        &lane.capability,
                        &lane.environment,
                        ORIGINS,
                        (&need.worker, need.memory_cap_mb, need.class),
                        &mut need.cursor,
                    )?
                } else {
                    self.store.canary_origins_for_worker(
                        &lane.id,
                        &lane.capability,
                        &lane.environment,
                        ORIGINS,
                        (&need.worker, need.memory_cap_mb),
                        &mut need.cursor,
                    )?
                };
                lock(&self.formal_needs).advance(&lane.id, &need);
                batch
            }
            None if targeted => return Ok(None),
            None => (Vec::new(), 0),
        };
        let mut supplement = !targeted && ready < STOCK && !batch.0.is_empty();
        // An empty targeted page may still contain unreadable origins.
        // Preserve that failure even when falling back to general stock.
        *checker_fault |= batch.1 > 0;
        if batch.0.is_empty() {
            if ready >= STOCK {
                return Ok(Some(CanaryStock::Ready(ready as u64)));
            }
            if targeted {
                return Ok(if *checker_fault {
                    Some(CanaryStock::StoreError)
                } else if ready > 0 {
                    Some(CanaryStock::Ready(ready as u64))
                } else {
                    None
                });
            }
            batch = self.store.canary_origin_batch(
                &lane.id,
                &lane.capability,
                &lane.environment,
                ORIGINS,
            )?;
        }
        let (mut origins, unreadable) = batch;
        *checker_fault |= unreadable > 0;
        let replace = if ready >= STOCK {
            let waiting = lock(&self.formal_needs).waiting(&lane.id);
            let Some(unused) = self.store.formal_replacement(
                &lane.id,
                &lane.capability,
                &lane.environment,
                &waiting,
            )?
            else {
                // All remaining candidates may be someone else's last
                // eligible question. A concurrent claim also wakes refill.
                return Ok(Some(CanaryStock::Ready(ready as u64)));
            };
            Some(unused)
        } else {
            None
        };
        let mut empty = if !origins.is_empty() {
            CanaryStock::IneligibleOrigins
        } else if unreadable > 0 {
            CanaryStock::StoreError
        } else {
            CanaryStock::NoFormalOrigins
        };
        // Nodes get no jobs with project modules yet.
        origins.retain(|origin| origin.required_modules.is_empty());
        let mut random = OsRandom::default();
        let mut checked = 0;
        let mut tried = BTreeSet::new();
        while checked < FORGED_PER_ROUND {
            // A page of unsuitable targeted jobs must not block ordinary
            // warm-up for everyone else. Share the same checker and stock caps.
            if supplement && (origins.is_empty() || checked + 1 == FORGED_PER_ROUND) {
                supplement = false;
                let (extra, damaged) = self.store.canary_origin_batch(
                    &lane.id,
                    &lane.capability,
                    &lane.environment,
                    ORIGINS,
                )?;
                *checker_fault |= damaged > 0;
                origins = extra;
                origins.retain(|origin| {
                    origin.required_modules.is_empty()
                        && !tried.contains(&origin.request.request_id)
                });
            }
            if origins.is_empty() {
                break;
            }
            let index = (random.next_u64() % origins.len() as u64) as usize;
            let origin = snapshot(origins.swap_remove(index));
            if supplement {
                tried.insert(origin.task.request.request_id.clone());
            }
            let mut fresh = FreshVariantChecker {
                checker,
                checker_fault,
                store: &self.store,
                original: &origin.task.request.content_sha256,
                ran: false,
                duplicate: false,
                error: None,
            };
            let forged = forge(
                &origin,
                &mut fresh,
                &mut random,
                now_ms(),
                VARIANTS_PER_ORIGIN,
            );
            // Structurally unsuitable origins do not use up the kernel-run budget.
            checked += usize::from(fresh.ran);
            if let Some(error) = fresh.error {
                return Err(error);
            }
            if random.broken {
                *checker_fault = true;
                tracing::error!(target: LOG_TARGET, "the system has no random numbers; no canaries are forged");
                empty = CanaryStock::RandomUnavailable;
                break;
            }
            match forged {
                Ok(canary) => {
                    // A poll may have arrived while the kernel was running.
                    // Release the queue lock before entering the store writer.
                    let waiting = if replace.is_some() {
                        lock(&self.formal_needs).waiting(&lane.id)
                    } else {
                        Vec::new()
                    };
                    if !canaries.stock_formal(canary.record(), replace.as_deref(), &waiting)? {
                        empty = CanaryStock::DuplicateOrRejected;
                        continue;
                    }
                    if replace.is_none() {
                        ready += 1;
                    }
                    if targeted || ready >= STOCK {
                        break;
                    }
                }
                Err(ForgeError::NoneConfirmed { .. }) if fresh.duplicate => {
                    empty = CanaryStock::DuplicateOrRejected;
                }
                Err(ForgeError::NoneConfirmed { .. })
                    if empty != CanaryStock::DuplicateOrRejected =>
                {
                    empty = CanaryStock::MutationUnconfirmed;
                }
                Err(ForgeError::BaselineNotAccepted) if empty == CanaryStock::IneligibleOrigins => {
                    empty = CanaryStock::BaselineUnconfirmed;
                }
                Err(error) => {
                    tracing::debug!(target: LOG_TARGET, %error, "no canary from this job")
                }
            }
        }
        Ok(Some(if ready > 0 {
            CanaryStock::Ready(ready as u64)
        } else {
            empty
        }))
    }
}

/// Give `forge` a chance to try another mutation when a one-use digest already
/// exists. Only the central checker can accept the baseline or reject a variant.
struct FreshVariantChecker<'a> {
    checker: &'a mut dyn TrustedChecker,
    checker_fault: &'a mut bool,
    store: &'a Store,
    original: &'a str,
    ran: bool,
    duplicate: bool,
    error: Option<StoreError>,
}

impl TrustedChecker for FreshVariantChecker<'_> {
    fn environment_fingerprint(&self) -> String {
        self.checker.environment_fingerprint()
    }

    fn check(&mut self, task: &EdgeTask) -> CheckVerdict {
        if self.error.is_some() {
            return CheckVerdict::Inconclusive;
        }
        if task.request.content_sha256 != self.original {
            match self
                .store
                .canary_content_in_use(&task.request.content_sha256)
            {
                Ok(true) => {
                    self.duplicate = true;
                    return CheckVerdict::Inconclusive;
                }
                Ok(false) => {}
                Err(error) => {
                    self.error = Some(error);
                    return CheckVerdict::Inconclusive;
                }
            }
        }
        self.ran = true;
        let result = self.checker.check(task);
        *self.checker_fault |= matches!(result, CheckVerdict::Inconclusive);
        result
    }
}

fn snapshot(payload: LeanPayload) -> TaskSnapshot {
    TaskSnapshot {
        task: EdgeTask {
            request: payload.request,
            source: payload.source,
            signatures: payload.signatures,
            allowed_imports: payload.allowed_imports,
            required_modules: payload.required_modules,
            target_module: payload.target_module,
            allow_sorry: payload.allow_sorry,
        },
        submitter_member_id: payload.submitter_member_id,
    }
}
