//! An elapsed-time cap for D66 only. A jump back must not turn a short wait
//! into a wait for UTC to catch up. Never use this clock to date a receipt.

use super::{ResourcePolicy, Store};
use std::collections::VecDeque;
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub(super) struct QueueAge {
    opened: Instant,
    pending: Mutex<VecDeque<(Duration, i64)>>,
}

impl QueueAge {
    pub(super) fn new(existing: i64) -> Self {
        Self {
            opened: Instant::now(),
            pending: Mutex::new(VecDeque::from([(Duration::ZERO, existing)])),
        }
    }

    fn sample(&self, window_ms: i64, job: i64) -> i64 {
        if window_ms == 0 {
            return 0;
        }
        let mut pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        advance(
            &mut pending,
            self.opened.elapsed(),
            Duration::from_millis(window_ms as u64),
            job,
        )
    }
}

// Committed AUTOINCREMENT IDs strictly increase. Retain one already aged
// prefix and at most one upper bound per second in the remaining window.
// Coalescing at the later instant can delay this fallback by <1s, never
// shorten the wait. Normal UTC eligibility remains exact to a millisecond.
fn advance(
    pending: &mut VecDeque<(Duration, i64)>,
    now: Duration,
    window: Duration,
    job: i64,
) -> i64 {
    let aged = |at| now.saturating_sub(at) >= window;
    while pending.get(1).is_some_and(|&(at, _)| aged(at)) {
        pending.pop_front();
    }
    if let Some((at, last)) = pending.back_mut() {
        if job > *last {
            if at.as_secs() == now.as_secs() && !aged(*at) {
                (*at, *last) = (now, job);
            } else {
                pending.push_back((now, job));
            }
        }
    }
    pending
        .front()
        .filter(|(at, _)| aged(*at))
        .map_or(0, |&(_, id)| id)
}

impl Store {
    pub(crate) fn resource_policy(&self) -> ResourcePolicy {
        let mut policy = self.inner.resources;
        policy.aged_through = self.inner.queue_age.sample(policy.window_ms, 0);
        policy
    }

    pub(crate) fn observe_enqueue(&self, job: i64) {
        self.inner
            .queue_age
            .sample(self.inner.resources.window_ms, job);
    }
}

#[test]
fn elapsed_cap_never_ages_a_newer_job_or_moves_back() {
    let mut pending = VecDeque::from([(Duration::ZERO, 8)]);
    let ms = Duration::from_millis;
    let mut sample = |at, id| advance(&mut pending, ms(at), ms(1500), id);
    assert_eq!(sample(1000, 10), 0);
    assert_eq!(sample(1100, 9), 0); // Out-of-order notifications.
    assert_eq!(sample(1499, 11), 0);
    assert_eq!(sample(1500, 0), 8);
    assert_eq!(sample(2998, 12), 8);
    assert_eq!(sample(2999, 0), 11);
    assert_eq!(sample(4498, 13), 12);
    assert_eq!(sample(4499, 0), 12);
    assert_eq!(pending.len(), 2);
}
