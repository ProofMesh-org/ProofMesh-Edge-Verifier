use super::{
    Engine, Fault, Health, LineProcess, PoolLimits, PoolStatus, RunError, Shared, Slot, State,
    Watch, WorkerPool,
};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

impl<E: Engine> WorkerPool<E> {
    pub(crate) fn start(engine: E, limits: PoolLimits) -> Result<Self, String> {
        limits.validate()?;
        let workers = limits.workers;
        let shared = Arc::new(Shared {
            engine,
            limits,
            stop: AtomicBool::new(false),
            state: Mutex::new(State {
                slots: (0..workers).map(|_| Slot::Down).collect(),
                waiting: 0,
                starts: 0,
                failures: vec![0; workers],
                last_error: None,
            }),
            changed: Condvar::new(),
            starting: Mutex::new(()),
        });
        let mut pool = Self {
            shared,
            supervisors: Vec::with_capacity(workers),
        };
        for index in 0..workers {
            let shared = Arc::clone(&pool.shared);
            let handle = thread::Builder::new()
                .name(format!("pmev-kernel-{index}"))
                .spawn(move || shared.supervise(index))
                .map_err(|err| format!("cannot start supervisor thread: {err}"))?;
            pool.supervisors.push(handle);
        }
        Ok(pool)
    }

    pub(crate) fn engine(&self) -> &E {
        &self.shared.engine
    }

    pub(crate) fn limits(&self) -> &PoolLimits {
        &self.shared.limits
    }

    pub(crate) fn watch(&self) -> Watch<'_> {
        self.shared.watch()
    }

    /// Lends a warm process to `body`. A fault discards the process; the request is not
    /// repeated, because the request may be what broke it.
    pub(crate) fn run<T>(
        &self,
        body: impl FnOnce(&mut LineProcess, Watch<'_>) -> Result<(T, Health), Fault>,
    ) -> Result<T, RunError> {
        let mut lease = self.shared.acquire()?;
        let Some(process) = lease.process.as_deref_mut() else {
            return Err(RunError::Unavailable("no process".into()));
        };
        match body(process, self.shared.watch()) {
            Ok((value, health)) => {
                // A complete answer stays valid even if the process is then recycled.
                lease.served = true;
                match health {
                    Health::Good => lease.reusable = true,
                    Health::Spent => {}
                    Health::Recycle => lease.error = Some("session was poisoned".into()),
                }
                Ok(value)
            }
            Err(fault) => {
                lease.error = Some(fault.to_string());
                Err(RunError::Fault(fault))
            }
        }
    }

    pub(crate) fn status(&self) -> PoolStatus {
        let state = self.shared.lock();
        let mut status = PoolStatus {
            waiting: state.waiting,
            starts: state.starts,
            last_error: state.last_error.clone(),
            ..PoolStatus::default()
        };
        for slot in &state.slots {
            match slot {
                Slot::Down | Slot::Returned { keep: false, .. } => status.down += 1,
                Slot::Idle(..) => status.idle += 1,
                Slot::Busy | Slot::Returned { keep: true, .. } => status.busy += 1,
            }
        }
        status
    }

    /// True once every worker is warm.
    pub(crate) fn wait_ready(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let mut state = self.shared.lock();
        loop {
            if !state
                .slots
                .iter()
                .any(|slot| matches!(slot, Slot::Down | Slot::Returned { keep: false, .. }))
            {
                return true;
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return false;
            }
            state = self.shared.wait(state, left);
        }
    }
}

impl<E: Engine> Drop for WorkerPool<E> {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::Relaxed);
        // Taken so that no supervisor misses the wake-up between its check and its wait.
        drop(self.shared.lock());
        self.shared.changed.notify_all();
        for handle in self.supervisors.drain(..) {
            let _ = handle.join();
        }
    }
}
