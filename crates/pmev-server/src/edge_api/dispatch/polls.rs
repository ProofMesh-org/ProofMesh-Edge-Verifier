//! One live claim per worker, including claims that never reach the waiting queue.
//! Registration, publication, withdrawal and handoff all use the queue lock.

use super::{Dispatcher, Queue};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Weak};
use tokio::sync::Notify;

pub(super) struct State {
    id: Option<Box<str>>,
    current: AtomicBool,
    ended: Notify,
}

/// A background eligibility check may retain a token after the HTTP handler exits.
/// Only the handler owns the registration that keeps the claim eligible.
#[derive(Clone)]
pub(in crate::edge_api) struct Poll(Arc<State>);

impl Poll {
    pub(in crate::edge_api) fn current(&self) -> bool {
        self.0.current.load(Ordering::Acquire)
    }

    pub(in crate::edge_api) async fn cancelled(&self) {
        // Subscribe before reading the flag. notify_waiters also covers a Notified
        // created before the notification but first polled after it.
        let ended = self.0.ended.notified();
        if self.current() {
            ended.await;
        }
    }

    fn end(&self) -> bool {
        if !self.0.current.swap(false, Ordering::AcqRel) {
            return false;
        }
        self.0.ended.notify_waiters();
        true
    }
}

pub(in crate::edge_api) struct Registration<'a, F: Fn()> {
    dispatcher: &'a Dispatcher,
    worker: &'a str,
    poll: Poll,
    clear: Option<F>,
}

impl<F: Fn()> Registration<'_, F> {
    /// An ordinary empty claim still advertises recent capacity until its
    /// original expiry. Drop ends the registration without extending that TTL.
    pub(in crate::edge_api) fn finish_empty(mut self) {
        self.clear = None;
    }
}

impl<F: Fn()> Drop for Registration<'_, F> {
    fn drop(&mut self) {
        let mut queue = self.dispatcher.lock();
        // A replacement may already have published an offer for the same worker.
        if queue.owns(self.worker, &self.poll) {
            queue.finish(self.worker, &self.poll);
            if let Some(clear) = &self.clear {
                clear();
            }
        }
    }
}

impl Queue {
    #[cfg(test)]
    pub(super) fn begin(&mut self, worker: &str) -> Poll {
        self.register(worker, None)
    }

    fn register(&mut self, worker: &str, id: Option<&str>) -> Poll {
        let poll = Poll(Arc::new(State {
            id: id.map(Into::into),
            current: AtomicBool::new(true),
            ended: Notify::new(),
        }));
        if let Some(prior) = self
            .polls
            .insert(worker.to_owned(), Arc::downgrade(&poll.0))
            .and_then(|token| token.upgrade())
        {
            Poll(prior).end();
        }
        self.waiting.remove(worker);
        poll
    }

    fn owns(&self, worker: &str, poll: &Poll) -> bool {
        self.polls
            .get(worker)
            .is_some_and(|token| token.as_ptr() == Arc::as_ptr(&poll.0))
    }

    fn finish(&mut self, worker: &str, poll: &Poll) {
        self.polls.remove(worker);
        self.waiting.remove(worker);
        poll.end();
    }

    pub(super) fn handoff(&mut self, worker: &str, poll: &Poll) -> bool {
        // Close withdrawal before Offer::keep. Retain the registration until
        // the handler drops its guard to clear even a mixed poll's formal offer.
        self.owns(worker, poll) && poll.end()
    }
}

impl Dispatcher {
    #[cfg(test)]
    pub(in crate::edge_api) fn begin_poll(&self, worker: &str) -> Poll {
        self.lock().begin(worker)
    }

    /// Register before the first asynchronous eligibility check. Clear the
    /// previous formal offer here. Errors and cancellation clear this poll's
    /// own offer by default, even when a background reader still has its token.
    pub(in crate::edge_api) fn register_poll<'a, F: Fn()>(
        &'a self,
        worker: &'a str,
        id: Option<&str>,
        clear: F,
    ) -> (Poll, Registration<'a, F>) {
        let mut queue = self.lock();
        let poll = queue.register(worker, id);
        clear();
        let guard = Registration {
            dispatcher: self,
            worker,
            poll: poll.clone(),
            clear: Some(clear),
        };
        (poll, guard)
    }

    /// Success fences delivery. Returning any unkept lease still belongs to
    /// Offer::drop and may complete after the withdrawal response.
    pub(in crate::edge_api) fn withdraw_poll(
        &self,
        worker: &str,
        id: &str,
        clear: impl FnOnce(),
    ) -> bool {
        let mut queue = self.lock();
        let Some(state) = queue.polls.get(worker).and_then(Weak::upgrade) else {
            return false;
        };
        let poll = Poll(state);
        if poll.0.id.as_deref() != Some(id) || !poll.current() {
            return false;
        }
        queue.finish(worker, &poll);
        clear();
        true
    }
}
