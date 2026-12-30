//! Matches waiting long polls with jobs.
//!
//! One task does all claiming, so a new job does not make every waiting node query the
//! database. The scheduler says who gets what; the store has the last word.

use super::canary::CanaryDesk;
use crate::http_util::{stopped, ApiError, BlockingGate};
use crate::now_ms;
use crate::scheduling::{Pick, Scheduler, Seeker};
use pmev_contract::pm_v1::DRAFT_CAPABILITY;
use pmev_store::{ClaimFilter, ClaimedJob, Postponed, Store, StoreError};
use std::collections::{hash_map::Entry, HashMap};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use tokio::sync::{oneshot, watch, Notify};

/// Jobs become eligible again as time passes, without any notification.
const TICK: Duration = Duration::from_secs(1);
/// Plans per pass. Another one helps when a pick was refused or left for a canary.
const ROUNDS: usize = 3;

/// What a waiting node can take.
#[derive(Debug, Clone)]
pub struct Demand {
    pub worker_id: String,
    /// A machine of the center itself, by configuration. Not the role at the Host.
    pub trusted: bool,
    /// One per lane, most urgent lane first.
    pub filters: Vec<ClaimFilter>,
    pub memory_cap_mb: u32,
    /// For planning only. Never used as a lease or execution limit.
    pub idle_cap_mb: u32,
    pub memory_class: Option<pmev_contract::edge_v2::MemoryClass>,
    pub active_leases: u32,
    /// Leases it may hold at once.
    pub slots: u32,
}

/// A lease on its way to a node. Unless it is delivered or settled, dropping it gives
/// the lease back, so a vanished client delays nothing.
pub struct Offer {
    pub claimed: ClaimedJob,
    store: Store,
    gate: BlockingGate,
    wake: Arc<Notify>,
    armed: bool,
    /// How long the job rests once it is given back.
    pause_ms: u64,
    /// The job could not be read, which the store counts.
    trouble: bool,
}

impl Offer {
    /// Give the job back without charge; the node gets it no sooner than this.
    pub fn postpone(mut self, pause_ms: u64) {
        self.pause_ms = pause_ms;
    }

    /// Give the job back because the center had trouble with it. No attempt is charged,
    /// but after several times in a row the job is taken out of dispatch.
    pub fn trouble(mut self, pause_ms: u64) {
        self.pause_ms = pause_ms;
        self.trouble = true;
    }

    pub fn keep(mut self) {
        self.armed = false;
    }
}

impl Drop for Offer {
    fn drop(&mut self) {
        let Some(runtime) = self
            .armed
            .then(|| tokio::runtime::Handle::try_current().ok())
            .flatten()
        else {
            return;
        };
        let (store, gate, wake) = (self.store.clone(), self.gate.clone(), self.wake.clone());
        let (pause_ms, trouble) = (self.pause_ms, self.trouble);
        let (lease, worker) = (
            self.claimed.lease.lease_ref(),
            self.claimed.lease.worker_id.clone(),
        );
        runtime.spawn(async move {
            // Failing is harmless: the short claim lease runs out.
            let _: Result<(), ApiError> = gate
                .run(move || {
                    if !trouble {
                        let _ = store.give_back(&lease, &worker, pause_ms, now_ms());
                    } else if store.postpone(&lease, &worker, pause_ms, now_ms())
                        == Ok(Postponed::Isolated)
                    {
                        tracing::error!("a job is isolated after repeated trouble of the center");
                    }
                    Ok(())
                })
                .await;
            wake.notify_waiters();
        });
    }
}

struct Waiter {
    demand: Arc<Demand>,
    /// Not tried yet.
    fresh: bool,
    reply: oneshot::Sender<Offer>,
}

pub struct Dispatcher {
    store: Store,
    gate: BlockingGate,
    scheduler: Arc<Scheduler>,
    canaries: Arc<CanaryDesk>,
    waiters: Mutex<HashMap<String, Waiter>>,
    arrivals: Notify,
    wake: Arc<Notify>,
}

impl Dispatcher {
    pub fn new(
        store: Store,
        gate: BlockingGate,
        scheduler: Arc<Scheduler>,
        canaries: Arc<CanaryDesk>,
        wake: Arc<Notify>,
    ) -> Self {
        Self {
            store,
            gate,
            scheduler,
            canaries,
            waiters: Mutex::default(),
            arrivals: Notify::new(),
            wake,
        }
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<String, Waiter>> {
        self.waiters.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Wait for a job. A node has one place in the queue; asking again replaces it,
    /// which also ends the older request.
    pub async fn wait(
        &self,
        demand: Arc<Demand>,
        end_wait: impl std::future::Future<Output = ()>,
    ) -> Option<Offer> {
        let (reply, mut offer) = oneshot::channel();
        self.lock().insert(
            demand.worker_id.clone(),
            Waiter {
                demand,
                fresh: true,
                reply,
            },
        );
        self.arrivals.notify_one();
        tokio::select! {
            biased;
            found = &mut offer => return found.ok(),
            () = end_wait => {}
        }
        // An offer made at the last moment still counts.
        offer.close();
        offer.try_recv().ok()
    }

    pub async fn run(self: Arc<Self>, mut shutdown: watch::Receiver<bool>) {
        let mut everyone = true;
        loop {
            let woken = self.wake.notified();
            tokio::pin!(woken);
            // `notify_waiters` leaves nothing behind, so listen before looking.
            woken.as_mut().enable();
            self.pass(everyone).await;
            everyone = tokio::select! {
                biased;
                () = stopped(&mut shutdown) => {
                    self.lock().clear();
                    return;
                }
                () = woken => true,
                () = self.arrivals.notified() => false,
                () = tokio::time::sleep(TICK) => true,
            };
        }
    }

    async fn pass(&self, everyone: bool) {
        // Keep the senders in the shared map even while planning. A replacement
        // poll drops the old sender immediately. Its new Demand has a distinct Arc.
        let mut open = HashMap::new();
        self.lock().retain(|worker, waiter| {
            if waiter.reply.is_closed() {
                return false;
            }
            if everyone || waiter.fresh {
                waiter.fresh = false;
                open.insert(worker.clone(), waiter.demand.clone());
            }
            true
        });
        for _ in 0..ROUNDS {
            if open.is_empty() || !self.round(&mut open).await {
                break;
            }
        }
    }

    /// Carry out one plan. Says whether another one might place more jobs.
    async fn round(&self, open: &mut HashMap<String, Arc<Demand>>) -> bool {
        let mut demands: Vec<_> = open.values().cloned().collect();
        demands.sort_unstable_by(|a, b| a.worker_id.cmp(&b.worker_id));
        let scheduler = self.scheduler.clone();
        let plan = move || {
            let seekers: Vec<_> = demands
                .iter()
                .map(|demand| Seeker {
                    demand,
                    active_leases: demand.active_leases,
                    slots: demand.slots,
                })
                .collect();
            Ok(scheduler.plan(&seekers))
        };
        let picks: Vec<Pick> = match self.gate.run(plan).await {
            Ok::<_, ApiError>(Ok(picks)) => picks,
            _ => {
                tracing::warn!("placing jobs failed");
                return false;
            }
        };
        let mut left_over = false;
        for pick in picks {
            let Some(demand) = open.get(&pick.worker_id) else {
                continue;
            };
            // Commit to one poll before writing. A later arrival can queue for
            // the next slot but cannot cancel an already committing offer.
            let worker_id = pick.worker_id.clone();
            let waiter = match self.lock().entry(worker_id.clone()) {
                Entry::Occupied(entry)
                    if Arc::ptr_eq(&entry.get().demand, demand)
                        && !entry.get().reply.is_closed() =>
                {
                    entry.remove()
                }
                _ => {
                    open.remove(&worker_id);
                    continue;
                }
            };
            let request_id = pick.request_id.clone();
            let offer = self.claim(waiter.demand.clone(), pick).await;
            left_over |= offer
                .as_ref()
                .is_none_or(|offer| offer.claimed.lease.request_id != request_id);
            if let Some(offer) = offer {
                open.remove(&worker_id);
                drop(waiter.reply.send(offer));
            } else {
                // Never overwrite a newer poll that arrived during the write.
                self.lock().entry(worker_id).or_insert(waiter);
            }
        }
        left_over
    }

    async fn claim(&self, demand: Arc<Demand>, pick: Pick) -> Option<Offer> {
        let (store, scheduler) = (self.store.clone(), self.scheduler.clone());
        let canaries = self.canaries.clone();
        let claimed = self
            .gate
            .run(move || Ok(claim_picked(&store, &scheduler, &canaries, &demand, &pick)))
            .await;
        match claimed {
            Ok(Ok(claimed)) => claimed.map(|claimed| Offer {
                claimed,
                store: self.store.clone(),
                gate: self.gate.clone(),
                wake: self.wake.clone(),
                armed: true,
                pause_ms: 0,
                trouble: false,
            }),
            // Quarantined since it began to wait; its next request says so.
            Ok(Err(StoreError::WorkerQuarantined)) => None,
            Ok(Err(_)) | Err(_) => {
                tracing::warn!("claiming a job failed");
                None
            }
        }
    }
}

/// A canary may take the place of the picked job, which then stays in the queue.
fn claim_picked(
    store: &Store,
    scheduler: &Scheduler,
    canaries: &CanaryDesk,
    demand: &Demand,
    pick: &Pick,
) -> Result<Option<ClaimedJob>, StoreError> {
    let Some(filter) = demand.filters.iter().find(|f| f.lane_id == pick.lane_id) else {
        return Ok(None);
    };
    // A draft is never replaced by a formal canary, even for a worker offering both.
    let canary = if !pick.is_draft
        && filter
            .capabilities
            .iter()
            .any(|capability| capability != DRAFT_CAPABILITY)
    {
        canaries.pick(&filter.lane_id, &filter.worker_id, demand.memory_cap_mb)
    } else {
        None
    };
    for request_id in [canary.as_ref(), Some(&pick.request_id)]
        .into_iter()
        .flatten()
    {
        let named = ClaimFilter {
            request_id: Some(request_id.clone()),
            ..filter.clone()
        };
        // A canary can replace a pick and a batch can wait on the writer.
        // Check the actual job at claim time. Never bypass a due canary
        // merely because it would overrun the reservation.
        let timeout = if pick.backfill_until_ms.is_some() {
            let Some(job) = store.job(&filter.lane_id, request_id)? else {
                return Ok(None);
            };
            Some(job.schedule.timeout_secs)
        } else {
            None
        };
        let now = now_ms();
        if timeout.is_some_and(|secs| !pick.within_reservation(now, secs)) {
            return Ok(None);
        }
        if let Some(claimed) = store.claim_with_slots(named, demand.slots, now)? {
            scheduler.dispatched(pick, &claimed.job);
            return Ok(Some(claimed));
        }
    }
    scheduler.refused(pick);
    Ok(None)
}
