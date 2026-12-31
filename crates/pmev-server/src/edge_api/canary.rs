//! Runs the canary engine of `pmev-scheduler` on the store.
//!
//! Three separate activities: stock is forged in the background, because it needs
//! kernel runs. A canary can replace a real pick or occupy an idle probation
//! poll. Results are judged after they were recorded. Without a trusted checker
//! for an environment none of this happens there, and the metrics say so.

pub(super) mod draft;
mod eligibility;
mod formal;
mod idle;
mod judge;
mod lane_store;
mod stock;

pub(crate) use eligibility::{can_requalify, draft_ready};
pub(crate) use formal::{formal_ready, formal_scope};
pub(crate) use judge::{trust_record, write_back};

use super::p2p_directory::P2pDirectory;
use super::EdgeLane;
use crate::http_util::{stopped, ApiError, BlockingGate};
use crate::internal_api::CapacityReports;
use crate::metrics::{CanaryStock, Metrics};
use crate::now_ms;
use pmev_contract::pm_v1::InternalJobState;
use pmev_scheduler::stealth_canary::{
    dispatch, CanaryRecord, DispatchTarget, RandomSource, TrustRecord, TrustedChecker,
};
use pmev_store::{Store, StoreError, WorkerRecord};
use std::collections::BTreeMap;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};
use tokio::sync::{watch, Notify};

// Preserve the canary target for tracing filters.
const LOG_TARGET: &str = module_path!();
const MAX_AGE_MS: u64 = 7 * 24 * 60 * 60 * 1000;
const STOCK_INTERVAL: Duration = Duration::from_secs(60);
const JUDGE_INTERVAL: Duration = Duration::from_secs(5);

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
struct AuditWindow<'a> {
    memory_class: Option<pmev_contract::edge_v2::MemoryClass>,
    pick: Option<&'a crate::scheduling::Pick>,
    retry_later: bool,
}

struct LaneCanaries<'a> {
    restricted: Option<AuditWindow<'a>>,
    store: &'a Store,
    lane_id: &'a str,
    memory_cap_mb: u32,
    assigned: bool,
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
    review: Option<Arc<dyn super::FinalReview>>,
    draft: Option<draft::Stock>,
    store: Store,
    lanes: Vec<Lane>,
    /// By environment: checker slot and cached fingerprint kept under one lock so
    /// concurrent `attach` and `restock_all` cannot overwrite a newer fingerprint with an older one.
    entries: Mutex<BTreeMap<String, CheckerEntry>>,
    p2p: Option<Arc<P2pDirectory>>,
    metrics: Arc<Metrics>,
    capacity_reports: CapacityReports,
    stock_poke: Arc<Notify>,
    idle_miss: Notify,
    formal_needs: Mutex<stock::FormalNeeds>,
    judge_poke: Arc<Notify>,
    judge_cursor: AtomicU64,
    last_pending_check: Mutex<Option<Instant>>,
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
                // Only formal jobs feed the signed-origin stock. L1 draft
                // exercises have their own independent admission policy.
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
            draft: None,
            review: None,
            store,
            lanes,
            entries: Mutex::new(entries),
            p2p: None,
            metrics,
            capacity_reports,
            stock_poke: Arc::new(Notify::new()),
            idle_miss: Notify::new(),
            formal_needs: Mutex::default(),
            judge_poke,
            judge_cursor: AtomicU64::new(0),
            last_pending_check: Mutex::default(),
        }
    }

    pub(super) fn with_p2p(mut self, p2p: Arc<P2pDirectory>) -> Self {
        self.p2p = Some(p2p);
        self
    }

    pub(super) fn with_review(mut self, review: Option<Arc<dyn super::FinalReview>>) -> Self {
        self.review = review;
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
            self.publish_scope(&entries);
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
            .filter(|entry| !entry.fingerprint.trim().is_empty())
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
            restricted: None,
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
            self.need_formal_sample(lane_id, &worker, memory_cap_mb);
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
}

// Stop waiting even if a slow checker has already entered a kernel run.
async fn background_round(
    gate: &BlockingGate,
    desk: &Arc<CanaryDesk>,
    round: fn(&CanaryDesk),
    shutdown: &mut watch::Receiver<bool>,
) -> bool {
    let worker = desk.clone();
    let work = gate.run(move || {
        round(&worker);
        Ok(())
    });
    let done: Result<(), ApiError> = tokio::select! {
        () = stopped(shutdown) => return false,
        done = work => done,
    };
    if done.is_err() {
        tracing::error!("a canary task failed");
    }
    true
}

pub async fn run_stock(desk: Arc<CanaryDesk>, mut shutdown: watch::Receiver<bool>) {
    use tokio::time::{sleep_until, Instant};
    // One checker loop for both tasks. Repeated empty polls can only ask
    // for a bounded targeted pass, never advance ordinary warm-up or delay
    // the normal stock deadline.
    let gate = BlockingGate::new(1, Duration::from_secs(5));
    let mut full = Instant::now();
    let mut targeted = full;
    loop {
        let ordinary = tokio::select! {
            biased;
            () = stopped(&mut shutdown) => return,
            () = desk.stock_poke.notified() => true,
            () = sleep_until(full) => true,
            () = async {
                sleep_until(targeted).await;
                desk.idle_miss.notified().await;
            } => false,
        };
        let round = if ordinary {
            CanaryDesk::restock_all
        } else {
            CanaryDesk::restock_waiting
        };
        if !background_round(&gate, &desk, round, &mut shutdown).await {
            return;
        }
        if ordinary {
            full = Instant::now() + STOCK_INTERVAL;
        } else {
            targeted = Instant::now() + Duration::from_secs(5);
        }
    }
}

/// Judges now and again whenever `poke` fires.
pub async fn run_judge(
    desk: Arc<CanaryDesk>,
    poke: Arc<Notify>,
    mut shutdown: watch::Receiver<bool>,
) {
    let gate = BlockingGate::new(1, Duration::from_secs(5));
    while background_round(&gate, &desk, CanaryDesk::judge_all, &mut shutdown).await {
        tokio::select! {
            () = stopped(&mut shutdown) => return,
            () = poke.notified() => {}
            () = tokio::time::sleep(JUDGE_INTERVAL) => {}
        }
    }
}
