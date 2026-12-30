use super::{Engine, Lease, RunError, Shared, Slot, State};
use std::time::Instant;

impl<E: Engine> Drop for Lease<'_, E> {
    fn drop(&mut self) {
        let mut state = self.shared.lock();
        if self.served {
            state.failures[self.index] = 0;
        } else {
            state.failures[self.index] = state.failures[self.index].saturating_add(1);
        }
        if let Some(error) = self.error.take() {
            state.last_error = Some(error);
        }
        state.slots[self.index] = match self.process.take() {
            Some(process) => Slot::Returned {
                process,
                keep: self.reusable,
            },
            None => Slot::Down,
        };
        drop(state);
        self.shared.changed.notify_all();
    }
}

impl<E: Engine> Shared<E> {
    pub(super) fn acquire(&self) -> Result<Lease<'_, E>, RunError> {
        let deadline = Instant::now() + self.limits.queue_timeout;
        let mut state = self.lock();
        let mut queued = false;
        let result = loop {
            if self.stopping() {
                break Err("shutting down".to_owned());
            }
            if let Some(lease) = self.take(&mut state) {
                break Ok(lease);
            }
            if !queued {
                if state.waiting >= self.limits.max_waiting {
                    break Err("too many requests are waiting".to_owned());
                }
                state.waiting += 1;
                queued = true;
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break Err(match &state.last_error {
                    Some(error) => format!("no process became ready in time: {error}"),
                    None => "no process became ready in time".to_owned(),
                });
            }
            state = self.wait(state, left);
        };
        if queued {
            state.waiting -= 1;
        }
        result.map_err(RunError::Unavailable)
    }

    fn take<'a>(&'a self, state: &mut State) -> Option<Lease<'a, E>> {
        let index = state
            .slots
            .iter()
            .position(|slot| matches!(slot, Slot::Idle(..)))?;
        self.take_at(state, index)
    }

    pub(super) fn take_at<'a>(&'a self, state: &mut State, index: usize) -> Option<Lease<'a, E>> {
        match std::mem::replace(&mut state.slots[index], Slot::Busy) {
            Slot::Idle(process, _) => Some(Lease {
                shared: self,
                index,
                process: Some(process),
                served: false,
                reusable: false,
                error: None,
            }),
            other => {
                state.slots[index] = other;
                None
            }
        }
    }
}
