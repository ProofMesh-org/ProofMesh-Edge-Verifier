//! A supervised set of warm processes: start, ping, lend out, kill, restart with back-off.

mod lease;
mod pool;
mod supervisor;

use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use super::process::{Fault, LineProcess, Watch};

/// Grace window before confirming a soft high-watermark recycle, giving allocators such as
/// mimalloc (`MIMALLOC_PURGE_DELAY=200`) time to return freed segments to the OS so transient
/// heavy-proof spikes do not trigger unnecessary restarts.
const RECYCLE_PURGE_GRACE: Duration = Duration::from_millis(300);

/// Bounds of one pool. All of them are finite on purpose.
#[derive(Debug, Clone)]
pub struct PoolLimits {
    pub workers: usize,
    /// Callers allowed to wait for a free process. Further ones are turned away at once.
    pub max_waiting: usize,
    pub queue_timeout: Duration,
    /// Covers the load of the whole base environment.
    pub startup_timeout: Duration,
    pub check_timeout: Duration,
    pub ping_interval: Duration,
    pub ping_timeout: Duration,
    /// Per process. Sampled about ten times a second, so short peaks can exceed it.
    pub memory_limit_bytes: u64,
    /// Optional soft RSS ceiling checked AFTER a process finishes serving (or on idle ping).
    /// When strictly above the process's freshly-warmed baseline, exceeding this ceiling after
    /// [`RECYCLE_PURGE_GRACE`] cleanly replaces the worker without recording an error or backoff.
    pub recycle_memory_bytes: Option<u64>,
    /// Optional soft RSS growth ceiling above each worker's freshly-warmed baseline.
    /// Automatically prevents a single giant proof from leaving a resident kernel bloated for
    /// hours, while remaining immune to boot-thrash loops on any base size.
    pub recycle_growth_bytes: Option<u64>,
    pub backoff_min: Duration,
    pub backoff_max: Duration,
}

impl PoolLimits {
    pub(crate) fn validate(&self) -> Result<(), String> {
        let sane = (1..=64).contains(&self.workers)
            && self.max_waiting <= 100_000
            && self.memory_limit_bytes > 0
            && self
                .recycle_memory_bytes
                .is_none_or(|b| b > 0 && b <= self.memory_limit_bytes)
            && self
                .recycle_growth_bytes
                .is_none_or(|b| b > 0 && b <= self.memory_limit_bytes)
            && self.backoff_min > Duration::ZERO
            && self.backoff_min <= self.backoff_max
            && [
                self.queue_timeout,
                self.startup_timeout,
                self.check_timeout,
                self.ping_interval,
                self.ping_timeout,
                self.backoff_max,
            ]
            .iter()
            .all(|limit| *limit > Duration::ZERO && *limit <= Duration::from_secs(24 * 3600));
        if sane {
            Ok(())
        } else {
            Err("pool limits must be positive and bounded".into())
        }
    }

    pub(crate) fn should_soft_recycle(&self, used: u64, baseline: u64) -> bool {
        let over_abs = self
            .recycle_memory_bytes
            .is_some_and(|cap| baseline < cap && used > cap);
        let over_growth = self
            .recycle_growth_bytes
            .is_some_and(|growth| baseline > 0 && used > baseline.saturating_add(growth));
        over_abs || over_growth
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PoolStatus {
    pub idle: usize,
    pub busy: usize,
    /// Starting, or waiting out the back-off after a failure.
    pub down: usize,
    pub waiting: usize,
    /// Processes that became ready, the first start of each worker included.
    pub starts: u64,
    pub last_error: Option<String>,
}

/// What differs between the programs a pool can run.
pub(crate) trait Engine: Send + Sync + 'static {
    /// Runs before every start; checks that the files about to be used are the pinned ones.
    fn prepare(&self, stop: &AtomicBool) -> Result<(), Fault>;
    fn command(&self) -> Command;
    /// Returns once the process has loaded its base and answers.
    fn await_ready(
        &self,
        process: &mut LineProcess,
        timeout: Duration,
        watch: Watch<'_>,
    ) -> Result<(), Fault>;
    fn ping(
        &self,
        process: &mut LineProcess,
        timeout: Duration,
        watch: Watch<'_>,
    ) -> Result<(), Fault>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RunError {
    /// No process became free; nothing was checked.
    Unavailable(String),
    /// The process failed during this request and was replaced.
    Fault(Fault),
}

/// Whether the process may serve another request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Health {
    Good,
    /// It did its work and is replaced as planned.
    Spent,
    Recycle,
}

enum Slot {
    Down,
    Idle(Box<LineProcess>, Instant),
    Busy,
    /// Handed back. The supervisor weighs or kills it, so that the answer need not wait: asking
    /// Windows for the memory of one process takes about 100 ms.
    Returned {
        process: Box<LineProcess>,
        keep: bool,
    },
}

struct State {
    slots: Vec<Slot>,
    waiting: usize,
    starts: u64,
    /// Consecutive failures per slot, for the back-off.
    failures: Vec<u32>,
    last_error: Option<String>,
}

struct Shared<E> {
    engine: E,
    limits: PoolLimits,
    stop: AtomicBool,
    state: Mutex<State>,
    changed: Condvar,
    /// Loading a base takes gigabytes and all cores, so processes start one at a time.
    starting: Mutex<()>,
}

pub(crate) struct WorkerPool<E: Engine> {
    shared: Arc<Shared<E>>,
    supervisors: Vec<JoinHandle<()>>,
}

/// A lent process. Dropping it without `reusable`, also by unwinding, condemns the process.
struct Lease<'a, E: Engine> {
    shared: &'a Shared<E>,
    index: usize,
    process: Option<Box<LineProcess>>,
    served: bool,
    reusable: bool,
    error: Option<String>,
}

impl<E: Engine> Shared<E> {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn wait<'a>(&self, state: MutexGuard<'a, State>, timeout: Duration) -> MutexGuard<'a, State> {
        self.changed
            .wait_timeout(state, timeout)
            .unwrap_or_else(PoisonError::into_inner)
            .0
    }

    fn stopping(&self) -> bool {
        self.stop.load(Ordering::Relaxed)
    }

    fn watch(&self) -> Watch<'_> {
        Watch {
            stop: &self.stop,
            memory_limit: self.limits.memory_limit_bytes,
        }
    }
}
