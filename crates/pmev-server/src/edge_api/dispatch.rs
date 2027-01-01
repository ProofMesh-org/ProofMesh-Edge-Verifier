//! Matches waiting long polls with jobs.
//!
//! A single business planner, with at most one bounded background batch of exams.
//! The scheduler says who gets what; the store has the last word.

mod idle;
mod probes;
mod restricted;
mod rotation;
#[cfg(test)]
mod tests;

use super::canary::{draft::Probe, CanaryDesk};
use crate::http_util::{stopped, ApiError, BlockingGate};
use crate::now_ms;
use crate::scheduling::{Pick, Scheduler, Seeker};
use pmev_contract::pm_v1::DRAFT_CAPABILITY;
use pmev_store::{ClaimFilter, ClaimedJob, FormalPermit, Postponed, Store, StoreError};
use rotation::Rotation;
use std::collections::{hash_map::Entry, HashMap};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;
use tokio::sync::{oneshot, watch, Notify};
use tokio::task::JoinSet;
use tokio::time::{interval_at, Instant, MissedTickBehavior};

const PROBE_INTERVAL: Duration = Duration::from_millis(200);
/// Jobs become eligible again as time passes, without any notification.
const TICK: Duration = Duration::from_secs(1);
/// Plans per pass. Another one helps when a pick was refused or left for a canary.
const ROUNDS: usize = 3;

/// Only one device can recover a pilot order. Disabling the trial
/// stops new grants, while the center still drains accepted orders.
#[derive(Debug, Clone)]
pub struct PilotReviewer {
    pub worker_id: String,
    pub stopped: bool,
}

/// What a waiting node can take.
#[derive(Debug, Clone)]
pub struct Demand {
    pub worker_id: String,
    /// Applies only to L1 formal jobs, never to a draft on the same poll.
    pub restricted: Option<FormalPermit>,
    /// Only the host's designated reviewer device may take a pilot
    /// recomputation. Other central devices retain ordinary jobs only.
    pub pilot_reviewer: Option<PilotReviewer>,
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

impl Demand {
    pub(crate) fn reviewer_id(&self) -> Option<&str> {
        self.pilot_reviewer.as_ref().map(|r| r.worker_id.as_str())
    }
}

/// A lease on its way to a node. Unless it is delivered or settled, dropping it gives
/// the lease back, so a vanished client delays nothing.
pub struct Offer {
    pub claimed: ClaimedJob,
    pub(super) idle_formal: bool,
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
    poll: Poll,
    probe: Option<Probe>,
    idle_member: Option<String>,
    demand: Arc<Demand>,
    /// Not tried yet.
    fresh: bool,
    reply: oneshot::Sender<Offer>,
}

/// Register immediately after authentication, before the first asynchronous
/// eligibility check. Even a poll that cannot join the queue replaces its
/// predecessor. Already delivered leases are independent of this token.
#[derive(Clone)]
pub(super) struct Poll(Arc<AtomicBool>);

impl Poll {
    pub(super) fn current(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

#[derive(Default)]
struct Queue {
    polls: HashMap<String, Weak<AtomicBool>>,
    waiting: HashMap<String, Waiter>,
    turns: Rotation,
    idle: idle::Turns,
}

impl Queue {
    fn begin(&mut self, worker: &str) -> Poll {
        let poll = Poll(Arc::new(AtomicBool::new(true)));
        if let Some(prior) = self
            .polls
            .insert(worker.to_owned(), Arc::downgrade(&poll.0))
        {
            if let Some(current) = prior.upgrade() {
                current.store(false, Ordering::Release);
            }
        }
        self.waiting.remove(worker);
        poll
    }

    fn take(&mut self, demand: &Arc<Demand>) -> Option<Waiter> {
        if let Entry::Occupied(entry) = self.waiting.entry(demand.worker_id.clone()) {
            let w = entry.get();
            if Arc::ptr_eq(&w.demand, demand) && !w.reply.is_closed() {
                return Some(entry.remove());
            }
        }
        None
    }

    fn restore(&mut self, waiter: Waiter) {
        if waiter.poll.current() && !waiter.reply.is_closed() {
            self.waiting
                .entry(waiter.demand.worker_id.clone())
                .or_insert(waiter);
        }
    }

    /// A mixed poll which took a business turn, or whose plan failed, must
    /// not occupy the front of every probe batch after a quick repoll.
    fn defer_mixed(&mut self, demand: &Arc<Demand>, now: u64) {
        if !demand.filters.is_empty()
            && self
                .waiting
                .get(&demand.worker_id)
                .is_some_and(|w| w.probe.is_some() && Arc::ptr_eq(&w.demand, demand))
        {
            self.turns.defer(&demand.worker_id, now);
        }
    }
}

pub struct Dispatcher {
    store: Store,
    gate: BlockingGate,
    scheduler: Arc<Scheduler>,
    canaries: Arc<CanaryDesk>,
    queue: Mutex<Queue>,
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
            queue: Mutex::default(),
            arrivals: Notify::new(),
            wake,
        }
    }

    fn lock(&self) -> MutexGuard<'_, Queue> {
        self.queue.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn begin_poll(&self, worker: &str) -> Poll {
        self.lock().begin(worker)
    }

    /// A superseded poll may finish authorization late. It must not publish
    /// its stale grant over a newer poll's withdrawal.
    pub(super) fn publish(&self, poll: &Poll, publish: impl FnOnce()) {
        let _queue = self.lock();
        if poll.current() {
            publish();
        }
    }

    /// No queued business or signed origin is required for a first exam.
    /// A miss only asks the background checker for stock. Keep drafts usable.
    pub(super) async fn formal_probe(
        self: &Arc<Self>,
        poll: Poll,
        filter: ClaimFilter,
        permit: FormalPermit,
        slots: u32,
    ) -> Option<Offer> {
        let dispatcher = self.clone();
        match self
            .gate
            .run(move || {
                if !poll.current() {
                    return Ok(Ok(None));
                }
                Ok(dispatcher
                    .canaries
                    .formal_probe(&filter, &permit, slots)
                    .map(|claimed| claimed.map(|job| dispatcher.offer(job))))
            })
            .await
        {
            Ok(Ok(offer)) => offer,
            _ => {
                tracing::warn!("formal probe deferred");
                None
            }
        }
    }

    /// Linearize handoff with registration. Authentication or preparation
    /// can still reject an offer after the dispatcher sent it to the handler.
    pub(super) fn deliver(&self, poll: &Poll, offer: Offer) -> bool {
        let mut queue = self.lock();
        if !poll.current() {
            return false;
        }
        if offer.claimed.job.schedule.canary_kind.is_some()
            && offer.claimed.job.request.capability == DRAFT_CAPABILITY
        {
            queue
                .turns
                .served(&offer.claimed.lease.worker_id, rotation::turn_ms());
        }
        offer.keep();
        true
    }

    /// Wait for a job. A node has one place in the queue; asking again replaces it,
    /// which also ends the older request.
    pub(super) async fn wait(
        &self,
        poll: &Poll,
        metrics: &crate::metrics::Metrics,
        demand: Arc<Demand>,
        mut probe: Option<Probe>,
        idle_member: Option<&str>,
        end_wait: impl std::future::Future<Output = ()>,
    ) -> Option<Offer> {
        let (reply, mut offer) = oneshot::channel();
        {
            let mut queue = self.lock();
            if !poll.current() {
                return None;
            }
            if let Some(probe) = &mut probe {
                probe.negative = queue
                    .turns
                    .enter(&demand.worker_id, probe, rotation::turn_ms());
            }
            queue.waiting.insert(
                demand.worker_id.clone(),
                Waiter {
                    poll: poll.clone(),
                    probe,
                    idle_member: idle_member.map(str::to_ascii_lowercase),
                    demand,
                    fresh: true,
                    reply,
                },
            );
            metrics.edge_claims_queued.add(1);
        }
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
        let mut tick = interval_at(Instant::now() + TICK, TICK);
        tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let mut background = JoinSet::new();
        let mut next_batch = Instant::now();
        let mut everyone = true;
        // notify_waiters has no stored permit. Keep the same listener across
        // refill, arrival and timer events until a full scan consumes it.
        let woken = self.wake.notified();
        tokio::pin!(woken);
        loop {
            if everyone {
                woken.set(self.wake.notified());
                woken.as_mut().enable();
            }
            let timer = self
                .schedule(everyone, &mut background, &mut next_batch)
                .await;
            everyone = tokio::select! {
                biased;
                () = stopped(&mut shutdown) => {
                    self.lock().waiting.clear();
                    background.shutdown().await;
                    return;
                }
                all = probes::next_timer(&mut tick, &mut background, &mut next_batch, timer) => all,
                () = &mut woken => true,
                mask = self.canaries.draft_wake() => {
                    self.lock().turns.restocked(mask);
                    false
                }
                () = self.arrivals.notified() => false,
            };
        }
    }

    /// Return whether a batch deadline needs a wake of its own.
    async fn schedule(
        self: &Arc<Self>,
        everyone: bool,
        background: &mut JoinSet<Instant>,
        next_batch: &mut Instant,
    ) -> bool {
        let drafts = self.canaries.draft_enabled();
        let due = background.is_empty() && Instant::now() >= *next_batch;
        let (batch, deferred_idle) = self.pass(everyone, due).await;
        if !batch.is_empty() {
            background.spawn(self.clone().pass_probes(batch));
        } else if due {
            // Bound assessment scans on arrivals even with drafts disabled.
            *next_batch = Instant::now() + PROBE_INTERVAL;
        }
        // An idle-only queue needs no periodic 200 ms wake. Retry a poll
        // that arrived in the gap before the next (possibly 1 s) timeout.
        drafts || deferred_idle
    }

    async fn pass(&self, everyone: bool, probing: bool) -> (Vec<Arc<Demand>>, bool) {
        // Take one snapshot. A poll arriving during placement has neither
        // participated in business matching nor earned a probe this pass.
        // All reads in this pass schedule queue turns. Lease and permission
        // checks take their own wall time in the claim paths.
        use rotation::turn_ms as now_ms;
        let mut open = HashMap::new();
        let mut idle_requested = false;
        let mut deferred_idle = false;
        let mut batch = {
            let mut queue = self.lock();
            let now = now_ms();
            if everyone {
                queue.polls.retain(|_, token| token.strong_count() > 0);
                queue.turns.sweep(now);
                queue.idle.sweep(now);
            }
            // A full business scan may fall between two draft batches.
            // Include due idle polls on the batch timer as well, or a poll
            // whose fresh business attempt just missed it can wait forever.
            let queue = &mut *queue;
            let idle = &queue.idle;
            queue.waiting.retain(|worker, waiter| {
                if waiter.reply.is_closed() {
                    return false;
                }
                if !probing && waiter.idle_member.is_some() && !waiter.demand.filters.is_empty() {
                    deferred_idle = true;
                }
                let idle_due = probing
                    && waiter
                        .idle_member
                        .as_deref()
                        .is_some_and(|m| idle.due(m, now));
                if everyone || waiter.fresh || idle_due {
                    waiter.fresh = false;
                    if !waiter.demand.filters.is_empty() {
                        idle_requested |= idle_due;
                        open.insert(worker.clone(), waiter.demand.clone());
                    }
                }
                true
            });
            if probing && self.canaries.draft_enabled() {
                queue.turns.batch(&queue.waiting, now)
            } else {
                Vec::new()
            }
        };
        // Reconsider mixed polls chosen for a probe, including older polls
        // on a stock-only wake. Business always gets the first opportunity.
        for d in batch.iter().filter(|d| !d.filters.is_empty()) {
            open.insert(d.worker_id.clone(), d.clone());
        }
        for _ in 0..ROUNDS {
            if open.is_empty() {
                break;
            }
            match self.round(&mut open).await {
                Some(true) => {}
                Some(false) => break,
                None => {
                    let mut queue = self.lock();
                    let now = now_ms();
                    for d in &batch {
                        queue.defer_mixed(d, now);
                    }
                    batch.retain(|d| d.filters.is_empty());
                    return (batch, deferred_idle);
                }
            }
        }
        batch.retain(|d| d.filters.is_empty() || open.contains_key(&d.worker_id));
        if idle_requested && !open.is_empty() {
            self.lock().add_idle(&open, &mut batch, now_ms());
        }
        (batch, deferred_idle)
    }

    /// Carry out one plan. Says whether another one might place more jobs.
    async fn round(&self, open: &mut HashMap<String, Arc<Demand>>) -> Option<bool> {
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
                return None;
            }
        };
        let mut left_over = false;
        for pick in picks {
            let Some(demand) = open.get(&pick.worker_id) else {
                continue;
            };
            // Commit to one poll before writing. Delivery checks its token
            // again in case a new poll arrived during the write.
            let worker_id = pick.worker_id.clone();
            let waiter = {
                let mut queue = self.lock();
                queue.defer_mixed(demand, rotation::turn_ms());
                queue.take(demand)
            };
            let Some(waiter) = waiter else {
                open.remove(&worker_id);
                continue;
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
                self.lock().restore(waiter);
            }
        }
        Some(left_over)
    }

    fn offer(&self, claimed: ClaimedJob) -> Offer {
        Offer {
            claimed,
            idle_formal: false,
            store: self.store.clone(),
            gate: self.gate.clone(),
            wake: self.wake.clone(),
            armed: true,
            pause_ms: 0,
            trouble: false,
        }
    }

    async fn claim(&self, demand: Arc<Demand>, pick: Pick) -> Option<Offer> {
        let (store, scheduler) = (self.store.clone(), self.scheduler.clone());
        let canaries = self.canaries.clone();
        let claimed = self
            .gate
            .run(move || Ok(claim_picked(&store, &scheduler, &canaries, &demand, &pick)))
            .await;
        match claimed {
            Ok(Ok(claimed)) => claimed.map(|claimed| self.offer(claimed)),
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
    if let Some(permit) = demand.restricted.as_ref().filter(|_| !pick.is_draft) {
        let claimed = restricted::claim(store, scheduler, canaries, demand, pick, filter, permit)?;
        if let Some(claimed) = &claimed {
            scheduler.dispatched(pick, &claimed.job);
        } else {
            scheduler.refused(pick);
        }
        return Ok(claimed);
    }
    // An independent center recomputation is tied to one order and device.
    let reviewer = if demand.trusted
        && !pick.is_draft
        && pick.lane_id == "L1"
        && demand.pilot_reviewer.is_some()
        && store.public_l1_request(&pick.lane_id, &pick.request_id)?
    {
        demand.pilot_reviewer.as_ref()
    } else {
        None
    };
    // A draft is never replaced by a formal canary, even for a worker offering both.
    let canary = if !pick.is_draft
        && reviewer.is_none()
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
        let mut named = ClaimFilter {
            request_id: Some(request_id.clone()),
            ..filter.clone()
        };
        if demand.restricted.is_some() {
            // A mixed poll must never reach the ordinary formal claim path.
            named.capabilities.retain(|c| c == DRAFT_CAPABILITY);
        }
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
        let claimed = if let Some(reviewer) = reviewer {
            store.recover_pilot(
                named,
                demand.slots,
                &reviewer.worker_id,
                reviewer.stopped,
                now,
            )?
        } else {
            store.claim_with_slots(named, demand.slots, now)?
        };
        if let Some(claimed) = claimed {
            scheduler.dispatched(pick, &claimed.job);
            return Ok(Some(claimed));
        }
    }
    scheduler.refused(pick);
    Ok(None)
}
