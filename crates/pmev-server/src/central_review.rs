//! Central final review of delivered certificates (docs/DECISIONS.md D16 to D18, D32 to D34).
//!
//! The store is the queue: a certificate is pending there until its job is settled, also
//! across a restart. A pass takes no more of them than there are review threads, and counts
//! the attempt in the store before the kernels see the file.
//!
//! Nothing here can make up a pass. It takes a [`Review`] that passed, and only a
//! [`FinalReviewer`] with a trusted statement compiler and official replay makes one.
//! A configured secondary kernel must agree. Missing pools leave jobs pending.

mod dispatch;
mod results;

use crate::config::LaneConfig;
use crate::edge_api::settle::{lane_keys, LaneKeys};
use crate::edge_api::{certificate_dir, Center, FinalReview};
use crate::http_util::{stopped, ApiError, BlockingGate};
use crate::internal_api::StatusWaiters;
use crate::metrics::Metrics;
use pmev_arbiter::final_review::{Disagreement, FinalReviewer, Review, ReviewService};
use pmev_arbiter::kernel_pool::{KernelPool, PoolStatus};
use pmev_arbiter::official_replay::ReplayPool;
use pmev_arbiter::receipt_signer::SignerError;
use pmev_contract::pm_v1::Request;
use pmev_store::{JobLease, Store};
use std::collections::{BTreeMap, HashMap};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::{Duration, Instant};
use tokio::sync::{watch, Notify};

const LOG_TARGET: &str = module_path!();
const INTERVAL: Duration = Duration::from_secs(5);
/// While certificates wait only for a kernel that is starting.
const NOT_READY: Duration = Duration::from_millis(500);
/// Pauses after the first, second, ... attempt that the center could not finish. They add up
/// to over an hour, so that a short outage does not use up the attempts of every job.
const PAUSES: [Duration; 4] = if cfg!(test) {
    [Duration::from_millis(10); 4]
} else {
    [
        Duration::from_secs(60),
        Duration::from_secs(5 * 60),
        Duration::from_secs(15 * 60),
        Duration::from_secs(60 * 60),
    ]
};

pub struct CentralReviewSetup<'a> {
    pub store: Store,
    pub state_dir: &'a Path,
    pub lanes: &'a [LaneConfig],
    pub metrics: Arc<Metrics>,
    /// Wakes the dispatcher when a job is queued again.
    pub wake: Arc<Notify>,
}

/// All that decides for one environment. `official` is always required; `sieve` is an optional
/// secondary independent kernel (decision D46).
pub struct CentralKernels {
    pub reviewer: Arc<FinalReviewer>,
    pub sieve: Option<Arc<KernelPool>>,
    pub official: Arc<ReplayPool>,
    /// Reviews at the same time.
    pub threads: usize,
}

struct Attached {
    reviewer: Arc<FinalReviewer>,
    // Dropped first, because its threads use the pools.
    service: ReviewService,
    sieve: Option<Arc<KernelPool>>,
    official: Arc<ReplayPool>,
    threads: usize,
}

impl Attached {
    /// An attempt counts even if no kernel was there to take the file, so wait for every
    /// configured kernel pool to serve.
    fn ready(&self) -> bool {
        let serves = |status: PoolStatus| status.idle + status.busy > 0;
        self.sieve.as_ref().is_none_or(|s| serves(s.status())) && serves(self.official.status())
    }
}

#[derive(Clone)]
struct Work {
    lane_id: String,
    environment: String,
    request: Request,
    kproof_sha256: String,
    /// Lowercase member id of the worker that delivered the certificate.
    member_id: String,
    lease: JobLease,
    /// Which attempt of the center this is.
    attempt: u32,
}

/// Where the review threads leave their results. They must not wait for the store.
#[derive(Default)]
struct Inbox {
    results: Mutex<Vec<Review>>,
    news: Notify,
}

#[derive(Default)]
struct State {
    /// By request ID, all that a result tells about its job. An equal ID of another lane
    /// has to wait.
    reviewing: HashMap<String, Work>,
    /// Already checked. A Host outage must not occupy review slots.
    deferred: HashMap<String, (Work, Review)>,
    /// Results the store has not taken yet, with the number of tries.
    results: Vec<(Review, u32)>,
    /// Leases to leave alone for now.
    paused: HashMap<String, Instant>,
    /// By lane and request ID: a member whose proof both kernels refused, and why.
    rejections: HashMap<(String, String), (String, Review)>,
    /// By environment: last lowercase member id dispatched, for round-robin fairness.
    last_member: HashMap<String, String>,
    /// By environment: consecutive fast-lane certificates dispatched while slow work waited.
    fast_streak: HashMap<String, u32>,
    reminded: Option<Instant>,
}

pub struct CentralReview {
    store: Store,
    certificates: PathBuf,
    lanes: HashMap<String, Arc<LaneKeys>>,
    metrics: Arc<Metrics>,
    wake: Arc<Notify>,
    inbox: Arc<Inbox>,
    center: OnceLock<Center>,
    callback: OnceLock<crate::config::CallbackConfig>,
    decisions_healthy: std::sync::atomic::AtomicBool,
    status_waiters: OnceLock<Arc<StatusWaiters>>,
    /// `None` once closed.
    attached: Mutex<Option<BTreeMap<String, Attached>>>,
    state: Mutex<State>,
}

impl FinalReview for CentralReview {
    fn decisions_healthy(&self) -> bool {
        self.decisions_healthy
            .load(std::sync::atomic::Ordering::Acquire)
    }

    fn set_decisions_healthy(&self, healthy: bool) {
        self.decisions_healthy
            .store(healthy, std::sync::atomic::Ordering::Release);
    }

    fn formal_ready(&self, environment_id: &str) -> bool {
        self.callback.get().is_some()
            && self.lanes.values().any(|lane| {
                lane.environment == environment_id && lane.canonical_worker.is_some() && lane.pilot
            })
            && lock(&self.attached)
                .as_ref()
                .and_then(|all| all.get(environment_id))
                .is_some_and(Attached::ready)
    }

    fn review_probe(
        &self,
        payload: pmev_contract::pm_v1::LeanPayload,
        worker_id: String,
        sha256: String,
        size: u64,
    ) -> Option<bool> {
        if !pmev_contract::pm_v1::is_valid_sha256_hex(&sha256) || size == 0 {
            return None;
        }
        // Release the pool registry before running the statement compiler
        // and the configured replay kernels on this blocking judge thread.
        let reviewer = {
            let attached = lock(&self.attached);
            let kernels = attached.as_ref()?.get(&payload.request.environment_id)?;
            kernels.ready().then(|| kernels.reviewer.clone())?
        };
        let path = self.certificates.join(&sha256);
        let metadata = std::fs::symlink_metadata(&path).ok()?;
        if !metadata.is_file() || metadata.len() != size {
            return None;
        }
        let result = reviewer.review(&pmev_arbiter::final_review::ReviewJob {
            payload,
            worker_id,
            kproof_path: path,
            kproof_sha256: sha256,
        });
        (result.passed() || result.certificate_is_invalid()).then(|| result.passed())
    }

    fn notify(&self) {
        self.inbox.news.notify_one();
    }

    fn know_center(&self, mut center: Center) {
        center.members = center
            .members
            .into_iter()
            .map(|m| m.to_ascii_lowercase())
            .collect();
        let _ = self.center.set(center);
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// For `FinalReviewer::new`. A disagreement means that one of the kernels is wrong.
pub fn alert(metrics: Arc<Metrics>) -> impl Fn(&Disagreement) + Send + Sync + 'static {
    move |found| {
        metrics.kernel_disagreements.add(1);
        let sample = match &found.sample {
            Ok(path) => path.display().to_string(),
            Err(why) => format!("not kept: {why}"),
        };
        tracing::error!(
            request_id = %found.request_id,
            kproof_sha256 = %found.kproof_sha256,
            sieve = %found.sieve,
            official = %found.official,
            %sample,
            "the kernels disagree about a proof; one of them is wrong"
        );
    }
}

impl CentralReview {
    /// Reads the receipt keys only. Until [`Self::attach`], certificates stay pending.
    pub fn new(setup: CentralReviewSetup<'_>) -> Result<Arc<Self>, SignerError> {
        let lanes = lane_keys(setup.state_dir, setup.lanes)?;
        for keys in lanes.values() {
            setup.metrics.central_review(&keys.environment, false);
        }
        Ok(Arc::new(Self {
            store: setup.store,
            certificates: certificate_dir(setup.state_dir),
            lanes: lanes
                .into_iter()
                .map(|(id, keys)| (id, Arc::new(keys)))
                .collect(),
            metrics: setup.metrics,
            wake: setup.wake,
            inbox: Arc::default(),
            center: OnceLock::new(),
            callback: OnceLock::new(),
            decisions_healthy: std::sync::atomic::AtomicBool::new(false),
            status_waiters: OnceLock::new(),
            attached: Mutex::new(Some(BTreeMap::new())),
            state: Mutex::default(),
        }))
    }

    /// Attach targeted `/v1/status` long-poll wakeups for settled formal jobs.
    pub fn attach_status_waiters(&self, waiters: Arc<StatusWaiters>) {
        let _ = self.status_waiters.set(waiters);
    }

    pub(crate) fn attach_formal_callback(&self, callback: crate::config::CallbackConfig) {
        let _ = self.callback.set(callback);
    }

    /// Start to review the certificates of an environment.
    pub fn attach(&self, environment_id: &str, kernels: CentralKernels) -> io::Result<()> {
        let mut attached = lock(&self.attached);
        let Some(environments) = attached.as_mut() else {
            return Err(io::Error::other("the server is stopping"));
        };
        if environments.contains_key(environment_id) {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        let threads = kernels.threads.max(1);
        let inbox = self.inbox.clone();
        let service = ReviewService::start(
            kernels.reviewer.clone(),
            threads,
            threads,
            move |_, review| {
                lock(&inbox.results).push(review);
                inbox.news.notify_one();
            },
        )?;
        let entry = Attached {
            reviewer: kernels.reviewer,
            service,
            sieve: kernels.sieve,
            official: kernels.official,
            threads,
        };
        environments.insert(environment_id.to_owned(), entry);
        drop(attached);
        self.metrics.central_review(environment_id, true);
        self.notify();
        Ok(())
    }

    /// Review what is pending, now and whenever something new arrives. On shutdown, waits
    /// for the reviews that are running and records their results.
    pub async fn run(self: Arc<Self>, mut shutdown: watch::Receiver<bool>) {
        let gate = BlockingGate::new(1, Duration::from_secs(5));
        loop {
            let this = self.clone();
            let pass: Result<_, ApiError> = gate.run(move || Ok(this.pass())).await;
            let pause = match pass {
                Ok(Ok(true)) => NOT_READY,
                _ => INTERVAL,
            };
            tokio::select! {
                () = stopped(&mut shutdown) => break,
                () = self.inbox.news.notified() => {}
                () = tokio::time::sleep(pause) => {}
            }
        }
        if tokio::task::spawn_blocking(move || self.close())
            .await
            .is_err()
        {
            tracing::error!("the central review did not end cleanly");
        }
    }

    fn close(&self) {
        // Joins the review threads.
        drop(lock(&self.attached).take());
        // What cannot be recorded now is reviewed again after the restart.
        let _ = self.record_results(&mut lock(&self.state));
    }
}

fn pause(state: &mut State, lease_id: String, attempt: u32) {
    let step = (attempt.max(1) as usize - 1).min(PAUSES.len() - 1);
    state.paused.insert(lease_id, Instant::now() + PAUSES[step]);
}

// The review tests use the parent module's imports via `use super::*`.
#[cfg(test)]
use {
    crate::now_ms,
    dispatch::{is_fast_certificate, FAST_KPROOF_BYTES},
    pmev_contract::pm_v1::{FailureClass, Outcome},
    pmev_store::{CentralAttempt, PendingVerification, StoreError},
    std::collections::BTreeSet,
};

#[cfg(test)]
mod tests;
