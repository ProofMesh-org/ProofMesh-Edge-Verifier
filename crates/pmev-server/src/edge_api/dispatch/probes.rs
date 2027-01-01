//! A single batch may queue for a writer permit. Tokio's FIFO semaphore
//! gives it a turn even under load, without delaying the business loop.
use super::{now_ms, rotation, Demand, Dispatcher, StoreError, PROBE_INTERVAL};
use crate::edge_api::canary::draft::Attempt;
use std::sync::Arc;
use tokio::task::JoinSet;
use tokio::time::{sleep_until, Instant, Interval};

pub(super) async fn next_timer(
    tick: &mut Interval,
    background: &mut JoinSet<Instant>,
    next_batch: &mut Instant,
    enabled: bool,
) -> bool {
    // A slow business pass can leave the tick permanently ready. Collect
    // the finished writer first or it blocks every subsequent batch.
    tokio::select! {
        biased;
        done = background.join_next(), if !background.is_empty() => {
            *next_batch = done.and_then(Result::ok).unwrap_or_else(Instant::now) + PROBE_INTERVAL;
            false
        }
        _ = tick.tick() => true,
        () = sleep_until(*next_batch), if enabled && background.is_empty() => false,
    }
}

impl Dispatcher {
    pub(super) async fn pass_probes(self: Arc<Self>, batch: Vec<Arc<Demand>>) -> Instant {
        let gate = self.gate.clone();
        if gate
            .run(move || {
                for demand in batch {
                    self.probe_one(&demand);
                }
                Ok(())
            })
            .await
            .is_err()
        {
            tracing::warn!("assessment batch deferred");
        }
        Instant::now()
    }

    /// The planner reads a bounded set of pages. A missed placement alone
    /// cannot prove a mixed worker is idle. Check the indexed, worker-specific
    /// shortlist, including jobs enqueued while waiting for a permit. Keep
    /// the same member, environment and memory fences as a normal claim.
    fn business_waiting(&self, demand: &Demand) -> Result<bool, StoreError> {
        if self.scheduler.reserved(demand) {
            return Ok(true);
        }
        for filter in &demand.filters {
            if !self.store.candidates(filter, now_ms(), 1)?.is_empty() {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn probe_one(&self, demand: &Arc<Demand>) {
        // Take only the exact poll that participated in planning. A newer
        // registration also invalidates this token during a blocking call.
        let (mut waiter, version) = {
            let mut queue = self.lock();
            let Some(w) = queue.take(demand) else { return };
            (w, queue.turns.version())
        };
        let attempt = self.business_waiting(demand).and_then(|busy| {
            if busy || !waiter.poll.current() || waiter.reply.is_closed() {
                Ok(Attempt::Wait)
            } else if let Some(probe) = &waiter.probe {
                self.canaries.try_probe(probe)
            } else if let Some(member) = &waiter.idle_member {
                self.canaries.try_idle_formal(demand, member)
            } else {
                Ok(Attempt::Wait)
            }
        });
        // A mixed worker might have gained real work during the write.
        // Give back the undelivered assessment and replan in that case.
        let mut offer = None;
        let mut missing = false;
        match attempt {
            Ok(Attempt::Claimed(job)) => {
                let mut claimed = self.offer(*job);
                claimed.idle_formal = waiter.idle_member.is_some();
                if matches!(self.business_waiting(demand), Ok(false)) {
                    offer = Some(claimed);
                }
            }
            // gate_drafts already removed every business draft. A mixed
            // poll can keep waiting under its independent formal grant.
            Ok(Attempt::Blocked) if !demand.filters.is_empty() => waiter.probe = None,
            Ok(Attempt::Blocked | Attempt::Recheck) => return,
            Ok(Attempt::OutOfStock) => missing = true,
            Ok(Attempt::Wait) => {}
            Err(_) => tracing::warn!("assessment claim deferred"),
        }
        let mut queue = self.lock();
        if !waiter.poll.current() || waiter.reply.is_closed() {
            return;
        }
        let worker = &demand.worker_id;
        let now = rotation::turn_ms();
        if let Some(offer) = offer {
            drop(waiter.reply.send(offer));
            return;
        }
        if waiter.probe.is_some() {
            if missing {
                queue.turns.missing(worker, version, now);
            } else {
                queue.turns.defer(worker, now);
            }
        }
        // While taken, this waiter could miss a business wake. Recheck it
        // without making any unrelated poll query the store.
        waiter.fresh = !demand.filters.is_empty();
        queue.restore(waiter);
        if !demand.filters.is_empty() {
            self.arrivals.notify_one();
        }
    }
}
