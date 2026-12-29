//! Runs the canary engine of `pmev-scheduler` on the store.
//!
//! Three separate activities: stock is forged in the background, because it needs
//! kernel runs; a canary takes the place of a real job at the moment one would be
//! handed out; results are judged after they were recorded. Without a trusted checker
//! for an environment none of this happens there, and the metrics say so.

use super::p2p_directory::P2pDirectory;
use super::EdgeLane;
use crate::http_util::{stopped, ApiError, BlockingGate};
use crate::internal_api::CapacityReports;
use crate::metrics::{CanaryStock, Metrics};
use crate::now_ms;
use pmev_arbiter::guard_v2::{guard, GuardInput};
use pmev_contract::pm_v1::{InternalJobState, LeanPayload};
use pmev_scheduler::stealth_canary::{
    dispatch, forge, CanaryJudgement, CanaryRecord, CanaryStore, CanaryViolation, CheckVerdict,
    ConfirmedCanary, DispatchTarget, DispatchedCanary, EdgeTask, ForgeError, RandomSource,
    TaskSnapshot, TrustRecord, TrustedChecker,
};
use pmev_store::{
    JobSchedule, NewCanary, NewJob, QuarantineOrder, ReportedCanary, Store, StoreError,
    StoredCanary, WorkerRecord, WorkerTrust,
};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use tokio::sync::{watch, Notify};

/// Unused canaries kept per lane.
const STOCK: usize = 16;
/// Forged in one round, so that a lane does not starve the others.
const FORGED_PER_ROUND: usize = 4;
const VARIANTS_PER_ORIGIN: usize = 8;
const ORIGINS: u32 = 64;
const MAX_AGE_MS: u64 = 7 * 24 * 60 * 60 * 1000;
const STOCK_INTERVAL: Duration = Duration::from_secs(60);
const JUDGE_INTERVAL: Duration = Duration::from_secs(5);
const JUDGED_PER_ROUND: u32 = 256;

pub type Checkers = BTreeMap<String, Box<dyn TrustedChecker + Send>>;
type CheckerSlot = Arc<Mutex<Box<dyn TrustedChecker + Send>>>;

/// Numbers from the operating system.
#[derive(Default)]
struct OsRandom {
    /// The system had none. Nothing secret may be built from the numbers then.
    broken: bool,
}

impl RandomSource for OsRandom {
    fn next_u64(&mut self) -> u64 {
        getrandom::u64().unwrap_or_else(|_| {
            self.broken = true;
            0
        })
    }
}

fn parse(record: &str) -> Option<CanaryRecord> {
    serde_json::from_str(record).ok()
}

/// The canaries of one lane as the engine sees them.
struct LaneCanaries<'a> {
    store: &'a Store,
    lane_id: &'a str,
    memory_cap_mb: u32,
    assigned: bool,
}

impl LaneCanaries<'_> {
    /// A record that cannot be read is of no use to anyone.
    fn read(&self, stored: StoredCanary) -> Result<Option<CanaryRecord>, StoreError> {
        let record = parse(&stored.record);
        if record.is_none() {
            tracing::error!(
                lane = self.lane_id,
                "a stored canary is unreadable and withdrawn"
            );
            self.store.conclude_canary(&stored.canary_id, now_ms())?;
        }
        Ok(record)
    }
}

impl CanaryStore for LaneCanaries<'_> {
    type Error = StoreError;

    fn insert(&mut self, record: &CanaryRecord) -> Result<bool, StoreError> {
        // Limits must be those of the original, or they would give the canary away.
        let Some(origin) = self.store.job(self.lane_id, &record.origin_request_id)? else {
            return Ok(false);
        };
        let task = record.task.clone();
        let payload = LeanPayload {
            request: task.request,
            source: task.source,
            signatures: task.signatures,
            allowed_imports: task.allowed_imports,
            required_modules: task.required_modules,
            target_module: task.target_module,
            allow_sorry: task.allow_sorry,
            // Retain the exclusion after the original job is pruned. As with real
            // jobs, leased_payload strips this field before anything reaches a node.
            submitter_member_id: record.origin_submitter.clone(),
        };
        // A job the guard refuses never reaches a node.
        if guard(&GuardInput::from_payload(&payload)).is_err() {
            return Ok(false);
        }
        let text = serde_json::to_string(record)
            .map_err(|_| StoreError::Invalid("canary is not serializable"))?;
        let new = NewCanary {
            canary_id: record.canary_id.clone(),
            record: text,
            job: NewJob {
                lane_id: self.lane_id.to_owned(),
                payload,
                request_envelope: None,
                schedule: JobSchedule {
                    canary_kind: Some(record.mutation_kind.as_str().to_owned()),
                    ..origin.schedule
                },
            },
        };
        self.store.insert_canary(new, now_ms())
    }

    fn ready(
        &mut self,
        capability: &str,
        environment_id: &str,
        limit: usize,
    ) -> Result<Vec<CanaryRecord>, StoreError> {
        let limit = u32::try_from(limit).unwrap_or(u32::MAX);
        let stored = self
            .store
            .ready_canaries(self.lane_id, capability, environment_id, limit)?;
        let mut out = Vec::with_capacity(stored.len());
        for canary in stored {
            out.extend(self.read(canary)?);
        }
        Ok(out)
    }

    fn claim(
        &mut self,
        canary_id: &str,
        worker_id: &str,
        _member_id: &str,
        now_ms: u64,
    ) -> Result<bool, StoreError> {
        let assigned =
            self.store
                .assign_canary_if_fits(canary_id, worker_id, self.memory_cap_mb, now_ms)?;
        self.assigned |= assigned;
        Ok(assigned)
    }

    fn outstanding(
        &mut self,
        worker_id: &str,
        capability: &str,
        environment_id: &str,
    ) -> Result<Option<CanaryRecord>, StoreError> {
        let lane = self.lane_id;
        match self
            .store
            .outstanding_canary(worker_id, lane, capability, environment_id)?
        {
            Some(canary) => self.read(canary),
            None => Ok(None),
        }
    }

    fn conclude(&mut self, canary_id: &str) -> Result<(), StoreError> {
        self.store.conclude_canary(canary_id, now_ms()).map(drop)
    }

    fn member_saw_work(
        &mut self,
        member_id: &str,
        project_id: &str,
        work_id: &str,
    ) -> Result<bool, StoreError> {
        self.store.member_saw_work(member_id, project_id, work_id)
    }
}

pub(crate) fn trust_record(trust: &WorkerTrust) -> TrustRecord {
    TrustRecord {
        state: trust.state,
        canary_passed: trust.canary_passed,
        canary_failed: trust.canary_failed,
        custody_passed: trust.custody_passed,
        custody_failed: trust.custody_failed,
        spot_audit_passed: trust.spot_audit_passed,
        spot_audit_failed: trust.spot_audit_failed,
        canary_due: trust.canary_due,
        quarantined_by: trust.quarantined_by.clone(),
    }
}

pub(crate) fn write_back(record: TrustRecord, trust: &mut WorkerTrust) {
    *trust = WorkerTrust {
        state: record.state,
        canary_passed: record.canary_passed,
        canary_failed: record.canary_failed,
        custody_passed: record.custody_passed,
        custody_failed: record.custody_failed,
        spot_audit_passed: record.spot_audit_passed,
        spot_audit_failed: record.spot_audit_failed,
        canary_due: record.canary_due,
        quarantined_by: record.quarantined_by,
    };
}

struct Lane {
    id: String,
    capability: String,
    environment: String,
    supports_canaries: bool,
}

struct CheckerEntry {
    slot: CheckerSlot,
    fingerprint: String,
}

pub struct CanaryDesk {
    store: Store,
    lanes: Vec<Lane>,
    /// By environment: checker slot and cached fingerprint kept under one lock so
    /// concurrent `attach` and `restock_all` cannot overwrite a newer fingerprint with an older one.
    entries: Mutex<BTreeMap<String, CheckerEntry>>,
    p2p: Option<Arc<P2pDirectory>>,
    metrics: Arc<Metrics>,
    capacity_reports: CapacityReports,
    stock_poke: Arc<Notify>,
    judge_poke: Arc<Notify>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl CanaryDesk {
    pub(super) fn new(
        store: Store,
        lanes: &[EdgeLane],
        checkers: Checkers,
        metrics: Arc<Metrics>,
        capacity_reports: CapacityReports,
        judge_poke: Arc<Notify>,
    ) -> Self {
        let mut entries = BTreeMap::new();
        for (environment, checker) in checkers {
            let fingerprint = checker.environment_fingerprint();
            entries.insert(
                environment,
                CheckerEntry {
                    slot: Arc::new(Mutex::new(checker)),
                    fingerprint,
                },
            );
        }
        let lanes: Vec<Lane> = lanes
            .iter()
            .map(|lane| Lane {
                id: lane.id.clone(),
                capability: lane.capability.clone(),
                environment: lane.environment.clone(),
                // Drafts share these lanes, but neither seed nor receive draft canaries.
                supports_canaries: lane.drafts
                    && matches!(lane.capability.as_str(), "lean4:l1" | "lean4:l1-glue"),
            })
            .collect();
        for lane in &lanes {
            let status = if !lane.supports_canaries {
                CanaryStock::UnsupportedLane
            } else if entries.contains_key(&lane.environment) {
                CanaryStock::Pending
            } else {
                tracing::warn!(lane = %lane.id, "no canaries: a trusted checker is not attached");
                CanaryStock::CheckerUnavailable
            };
            metrics.canary_stock(&lane.id, status);
        }
        Self {
            store,
            lanes,
            entries: Mutex::new(entries),
            p2p: None,
            metrics,
            capacity_reports,
            stock_poke: Arc::new(Notify::new()),
            judge_poke,
        }
    }

    pub(super) fn with_p2p(mut self, p2p: Arc<P2pDirectory>) -> Self {
        self.p2p = Some(p2p);
        self
    }

    /// Attach or replace the trusted checker for an environment after startup.
    /// Updates lane metrics and immediately wakes the stock and judging tasks.
    pub fn attach(&self, environment_id: &str, checker: Box<dyn TrustedChecker + Send>) {
        let fingerprint = checker.environment_fingerprint();
        let entry = CheckerEntry {
            slot: Arc::new(Mutex::new(checker)),
            fingerprint,
        };
        {
            let mut entries = lock(&self.entries);
            entries.insert(environment_id.to_owned(), entry);
            for lane in &self.lanes {
                if lane.supports_canaries && lane.environment == environment_id {
                    self.metrics.canary_stock(&lane.id, CanaryStock::Pending);
                }
            }
        }
        tracing::info!(environment = environment_id, "canary checker attached");
        self.stock_poke.notify_one();
        self.judge_poke.notify_one();
    }

    fn fingerprint(&self, environment: &str) -> Option<String> {
        lock(&self.entries)
            .get(environment)
            .map(|entry| entry.fingerprint.clone())
    }

    /// Decide whether the job about to be handed out is replaced by a canary, and name
    /// it. Call this only with a real job at hand: a node that gets work while the
    /// queue is empty would know what it got.
    pub fn pick(&self, lane_id: &str, worker_id: &str, memory_cap_mb: u32) -> Option<String> {
        self.try_pick(lane_id, worker_id, memory_cap_mb)
            .unwrap_or_else(|_| {
                tracing::warn!(lane = lane_id, "choosing a canary failed");
                None
            })
    }

    fn try_pick(
        &self,
        lane_id: &str,
        worker_id: &str,
        memory_cap_mb: u32,
    ) -> Result<Option<String>, StoreError> {
        let Some(lane) = self
            .lanes
            .iter()
            .find(|lane| lane.id == lane_id && lane.supports_canaries)
        else {
            return Ok(None);
        };
        let Some(fingerprint) = self.fingerprint(&lane.environment) else {
            return Ok(None);
        };
        let worker: WorkerRecord = self
            .store
            .worker(worker_id)?
            .ok_or(StoreError::UnknownWorker)?;
        let mut random = OsRandom::default();
        let mut trust = TrustRecord {
            state: worker.trust_state,
            canary_due: worker.canary_due,
            ..TrustRecord::default()
        };
        if !trust.wants_canary(&mut random) {
            return Ok(None);
        }
        if !worker.canary_due {
            self.store
                .update_trust(worker_id, |trust| trust.canary_due = true)?;
        }
        let mut canaries = LaneCanaries {
            store: &self.store,
            lane_id,
            memory_cap_mb,
            assigned: false,
        };
        let target = DispatchTarget {
            worker_id,
            member_id: &worker.profile.member_id,
            capability: &lane.capability,
            environment_id: &lane.environment,
            environment_fingerprint: &fingerprint,
        };
        let Some(canary) = dispatch(&mut canaries, target, &mut random, now_ms(), MAX_AGE_MS)?
        else {
            return Ok(None);
        };
        if canaries.assigned {
            self.metrics.canary_assigned(lane_id);
            // A first assignment permanently consumes a sample. Retries, empty
            // claims and ineligible members cannot trigger extra checker work.
            self.stock_poke.notify_one();
        }
        let request_id = &canary.task().request.request_id;
        // It may be running on this node already, or not fit the memory it has now.
        let job = self.store.job(lane_id, request_id)?;
        Ok(job
            .filter(|job| {
                job.state == InternalJobState::Queued
                    && job.schedule.est_peak_ram_mb <= memory_cap_mb
            })
            .map(|job| job.request.request_id))
    }

    // ---------------------------------------------------------------- judging

    fn judge_all(&self) {
        let reported = match self.store.reported_canaries(JUDGED_PER_ROUND) {
            Ok(reported) => reported,
            Err(_) => {
                tracing::warn!("cannot list canary results");
                return;
            }
        };
        for canary in reported {
            if self.judge(canary).is_err() {
                tracing::error!("cannot judge a canary");
            }
        }
    }

    fn judge(&self, reported: ReportedCanary) -> Result<(), StoreError> {
        let ReportedCanary {
            canary_id,
            record,
            worker_id,
            member_id,
            outcome,
            ..
        } = reported;
        let Some(canary) = parse(&record)
            .and_then(|record| DispatchedCanary::resume(record, worker_id.clone(), member_id))
        else {
            tracing::error!("a reported canary is damaged and withdrawn");
            return self.store.conclude_canary(&canary_id, now_ms()).map(drop);
        };
        // Without a checker nobody can say whether the environment is still the same.
        // The result waits.
        let Some(fingerprint) = self.fingerprint(&canary.task().request.environment_id) else {
            return Ok(());
        };
        let judgement = canary.judge(outcome, &fingerprint, now_ms());
        let counter = match &judgement {
            CanaryJudgement::Caught => &self.metrics.canaries_caught,
            CanaryJudgement::FalsePass(_) => &self.metrics.canaries_false_pass,
            CanaryJudgement::Inconclusive | CanaryJudgement::Void => {
                if self.store.conclude_canary(&canary_id, now_ms())? {
                    self.metrics.canaries_void.add(1);
                }
                return Ok(());
            }
        };
        let is_false_pass = matches!(&judgement, CanaryJudgement::FalsePass(_));
        let settled = self
            .store
            .settle_canary(&canary_id, now_ms(), move |trust| {
                let mut record = trust_record(trust);
                let change = record.record_canary(&judgement);
                write_back(record, trust);
                match &judgement {
                    // `None` for a worker in quarantine already.
                    CanaryJudgement::FalsePass(violation) if change.is_some() => {
                        Some(order(violation))
                    }
                    _ => None,
                }
            })?;
        if settled {
            counter.add(1);
        }
        if is_false_pass {
            self.capacity_reports.set_center_draining(&worker_id, true);
            // Immediately remove quarantined worker from P2P seeder pool (D37 / Audit MEDIUM #7).
            if let Some(p2p) = &self.p2p {
                p2p.remove(&worker_id);
            }
        }
        Ok(())
    }

    // ------------------------------------------------------------------ stock

    fn restock_all(&self) {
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
                }
            }
        }
        for lane in self.lanes.iter().filter(|lane| lane.supports_canaries) {
            let Some(slot) = lock(&self.entries)
                .get(&lane.environment)
                .map(|entry| entry.slot.clone())
            else {
                continue;
            };
            let mut checker = lock(&slot);
            let status = self.restock(lane, checker.as_mut()).unwrap_or_else(|_| {
                tracing::warn!(lane = %lane.id, "cannot refill the canary stock");
                CanaryStock::StoreError
            });
            // A replacement checker must validate this inventory against its own
            // fingerprint before "ready" is published again.
            let entries = lock(&self.entries);
            if entries
                .get(&lane.environment)
                .is_some_and(|entry| Arc::ptr_eq(&entry.slot, &slot))
            {
                self.metrics.canary_stock(&lane.id, status);
            }
        }
    }

    /// Only formal, signed passes in the same scope can seed inventory. A healthy
    /// lane handling drafts alone will therefore report `no_formal_origins`.
    fn restock(
        &self,
        lane: &Lane,
        checker: &mut dyn TrustedChecker,
    ) -> Result<CanaryStock, StoreError> {
        let mut canaries = LaneCanaries {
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
            if fresh && ConfirmedCanary::from_record(record).is_some() {
                ready += 1;
            } else {
                canaries.conclude(&id)?;
            }
        }
        if ready >= STOCK {
            return Ok(CanaryStock::Ready(ready as u64));
        }
        let (mut origins, unreadable) = self.store.canary_origin_batch(
            &lane.id,
            &lane.capability,
            &lane.environment,
            ORIGINS,
        )?;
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
        while checked < FORGED_PER_ROUND && ready < STOCK && !origins.is_empty() {
            let index = (random.next_u64() % origins.len() as u64) as usize;
            let origin = snapshot(origins.swap_remove(index));
            let mut fresh = FreshVariantChecker {
                checker,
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
                tracing::error!("the system has no random numbers; no canaries are forged");
                empty = CanaryStock::RandomUnavailable;
                break;
            }
            match forged {
                Ok(canary) if canaries.insert(canary.record())? => ready += 1,
                Ok(_) => empty = CanaryStock::DuplicateOrRejected,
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
                Err(error) => tracing::debug!(%error, "no canary from this job"),
            }
        }
        Ok(if ready > 0 {
            CanaryStock::Ready(ready as u64)
        } else {
            empty
        })
    }
}

/// Give `forge` a chance to try another mutation when a one-use digest already
/// exists. Only the central checker can accept the baseline or reject a variant.
struct FreshVariantChecker<'a> {
    checker: &'a mut dyn TrustedChecker,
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
        self.checker.check(task)
    }
}

fn order(violation: &CanaryViolation) -> QuarantineOrder {
    QuarantineOrder {
        worker_id: violation.worker_id().to_owned(),
        reason: CanaryViolation::REASON.to_owned(),
        canary_kind: Some(violation.mutation_kind().as_str().to_owned()),
        sample_request_id: Some(violation.sample_request_id().to_owned()),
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

async fn repeat(
    desk: Arc<CanaryDesk>,
    round: fn(&CanaryDesk),
    interval: Duration,
    poke: Arc<Notify>,
    mut shutdown: watch::Receiver<bool>,
) {
    let gate = BlockingGate::new(1, Duration::from_secs(5));
    loop {
        let worker = desk.clone();
        let work = gate.run(move || {
            round(&worker);
            Ok(())
        });
        // A kernel run may be long. What it was for is not worth waiting at shutdown.
        let done: Result<(), ApiError> = tokio::select! {
            () = stopped(&mut shutdown) => return,
            done = work => done,
        };
        if done.is_err() {
            tracing::error!("a canary task failed");
        }
        tokio::select! {
            () = stopped(&mut shutdown) => return,
            () = poke.notified() => {}
            () = tokio::time::sleep(interval) => {}
        }
    }
}

pub async fn run_stock(desk: Arc<CanaryDesk>, shutdown: watch::Receiver<bool>) {
    let poke = desk.stock_poke.clone();
    repeat(
        desk,
        CanaryDesk::restock_all,
        STOCK_INTERVAL,
        poke,
        shutdown,
    )
    .await;
}

/// Judges now and again whenever `poke` fires.
pub async fn run_judge(desk: Arc<CanaryDesk>, poke: Arc<Notify>, shutdown: watch::Receiver<bool>) {
    repeat(desk, CanaryDesk::judge_all, JUDGE_INTERVAL, poke, shutdown).await;
}
