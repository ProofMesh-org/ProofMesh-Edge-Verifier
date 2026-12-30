use super::{Engine, Fault, LineProcess, Shared, Slot, RECYCLE_PURGE_GRACE};
use std::sync::PoisonError;
use std::time::Instant;

impl<E: Engine> Shared<E> {
    pub(super) fn supervise(&self, index: usize) {
        while !self.stopping() {
            let failures = {
                let state = self.lock();
                match &state.slots[index] {
                    Slot::Down => state.failures[index],
                    Slot::Busy => {
                        drop(self.wait(state, self.limits.ping_interval));
                        continue;
                    }
                    Slot::Idle(_, since) => {
                        let due = self.limits.ping_interval.saturating_sub(since.elapsed());
                        if !due.is_zero() {
                            drop(self.wait(state, due));
                            continue;
                        }
                        drop(state);
                        self.ping(index);
                        continue;
                    }
                    Slot::Returned { .. } => {
                        drop(state);
                        self.take_back(index);
                        continue;
                    }
                }
            };
            if failures > 0 && !self.back_off(failures) {
                return;
            }
            let started = self.launch();
            let mut state = self.lock();
            match started {
                Ok(process) => {
                    state.starts += 1;
                    state.slots[index] = Slot::Idle(Box::new(process), Instant::now());
                }
                Err(fault) => {
                    state.failures[index] = state.failures[index].saturating_add(1);
                    state.last_error = Some(fault.to_string());
                }
            }
            drop(state);
            self.changed.notify_all();
        }
    }

    /// Makes a returned process available again, or kills it before the slot is freed, so that
    /// two generations never overlap.
    fn take_back(&self, index: usize) {
        let slot = {
            let slot = &mut self.lock().slots[index];
            let meanwhile = match slot {
                Slot::Returned { keep: false, .. } => Slot::Down,
                _ => Slot::Busy,
            };
            std::mem::replace(slot, meanwhile)
        };
        let (next, error) = match slot {
            Slot::Returned {
                mut process,
                keep: true,
            } => match process.sample_memory_within(self.limits.memory_limit_bytes) {
                Ok(used) => {
                    let baseline = process.baseline_memory();
                    if self.limits.should_soft_recycle(used, baseline) {
                        if !self.wait_purge_grace() {
                            drop(process);
                            (Slot::Down, None)
                        } else {
                            match process.sample_memory_within(self.limits.memory_limit_bytes) {
                                Ok(settled)
                                    if self.limits.should_soft_recycle(settled, baseline) =>
                                {
                                    // Graceful high-watermark recycle: drop swollen process before
                                    // opening the slot so generations never overlap; leave
                                    // `last_error` untouched and `failures = 0` (no backoff).
                                    drop(process);
                                    (Slot::Down, None)
                                }
                                Ok(_) => (Slot::Idle(process, Instant::now()), None),
                                Err(fault) => {
                                    drop(process);
                                    (Slot::Down, Some(fault.to_string()))
                                }
                            }
                        }
                    } else {
                        (Slot::Idle(process, Instant::now()), None)
                    }
                }
                Err(fault) => {
                    drop(process);
                    (Slot::Down, Some(fault.to_string()))
                }
            },
            Slot::Returned { process, .. } => {
                drop(process);
                (Slot::Down, None)
            }
            other => (other, None),
        };
        let mut state = self.lock();
        state.slots[index] = next;
        if error.is_some() {
            state.last_error = error;
        }
        drop(state);
        self.changed.notify_all();
    }

    /// Doubles from `backoff_min` up to `backoff_max`. False when the pool is stopping.
    fn back_off(&self, failures: u32) -> bool {
        let factor = 1u32 << (failures - 1).min(20);
        let delay = self
            .limits
            .backoff_min
            .saturating_mul(factor)
            .min(self.limits.backoff_max);
        let deadline = Instant::now() + delay;
        let mut state = self.lock();
        while !self.stopping() {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return true;
            }
            state = self.wait(state, left);
        }
        false
    }

    /// Waits [`RECYCLE_PURGE_GRACE`] without blocking shutdown. False when the pool is stopping.
    fn wait_purge_grace(&self) -> bool {
        let deadline = Instant::now() + RECYCLE_PURGE_GRACE;
        let mut state = self.lock();
        while !self.stopping() {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return true;
            }
            state = self.wait(state, left);
        }
        false
    }

    fn launch(&self) -> Result<LineProcess, Fault> {
        let _turn = self.starting.lock().unwrap_or_else(PoisonError::into_inner);
        if self.stopping() {
            return Err(Fault::Stopped);
        }
        self.engine.prepare(&self.stop)?;
        let mut process = LineProcess::spawn(self.engine.command())?;
        self.engine
            .await_ready(&mut process, self.limits.startup_timeout, self.watch())?;
        let baseline = process.sample_memory_within(self.limits.memory_limit_bytes)?;
        process.set_baseline_memory(baseline);
        Ok(process)
    }

    fn ping(&self, index: usize) {
        let lease = self.take_at(&mut self.lock(), index);
        let Some(mut lease) = lease else { return };
        let Some(process) = lease.process.as_deref_mut() else {
            return;
        };
        let answer = self
            .engine
            .ping(process, self.limits.ping_timeout, self.watch());
        match answer {
            Ok(()) => {
                lease.served = true;
                lease.reusable = true;
            }
            Err(fault) => lease.error = Some(fault.to_string()),
        }
    }
}
