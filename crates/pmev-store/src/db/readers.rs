use super::configure;
use crate::{Result, StoreError};
use rusqlite::{Connection, OpenFlags};
use std::{
    collections::VecDeque,
    ffi::c_int,
    path::Path,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Condvar, Mutex, PoisonError,
    },
    time::{Duration, Instant},
};

/// SQLite VM opcodes between `sqlite3_progress_handler` deadline checks on `ReaderPool`.
/// Healthy point queries (~50-500 opcodes) never invoke the handler; runaway scans abort
/// promptly within `READER_SNAPSHOT_TIMEOUT`.
const READER_PROGRESS_OPS: c_int = 10_000;
/// Hard deadline for runtime `ReaderPool` snapshots to prevent slow queries from pinning
/// WAL frame 0 and exhausting tmpfs.
const READER_SNAPSHOT_TIMEOUT: Duration = Duration::from_millis(2_000);

struct ReaderConn {
    conn: Connection,
    epoch: Instant,
    /// Active query deadline in nanoseconds since `epoch`, or `0` when unarmed.
    deadline_ns: Arc<AtomicU64>,
}

struct DeadlineGuard<'a>(&'a AtomicU64);

impl Drop for DeadlineGuard<'_> {
    fn drop(&mut self) {
        self.0.store(0, Ordering::Release);
    }
}

impl ReaderConn {
    fn arm_deadline(&self, timeout: Duration) -> DeadlineGuard<'_> {
        let now_ns = self.epoch.elapsed().as_nanos().min(u64::MAX as u128) as u64;
        let span_ns = timeout.as_nanos().min(u64::MAX as u128) as u64;
        let limit = now_ns.saturating_add(span_ns).max(1);
        self.deadline_ns.store(limit, Ordering::Release);
        DeadlineGuard(&self.deadline_ns)
    }
}

pub(super) struct WaitSlot {
    conn: Mutex<Option<ReaderConn>>,
    ready: Condvar,
}

pub(super) struct PoolState {
    idle: VecDeque<ReaderConn>,
    pub(super) waiters: VecDeque<Arc<WaitSlot>>,
}

/// Strict FIFO direct-handoff reader pool.
///
/// Under saturation (`concurrent_readers > reader_connections`), replacing `Vec::pop()`
/// (LIFO + Condvar lock barging, which caused 6,491x thread unfairness and 4+ s tail
/// starvation) with a `VecDeque` direct-handoff waiter queue guarantees 1.03x fairness
/// with 0 heap allocation on the uncontended fast path and 0 thundering herd.
pub(super) struct ReaderPool {
    state: Mutex<PoolState>,
}

struct Checkout<'a> {
    pool: &'a ReaderPool,
    conn: Option<ReaderConn>,
}

impl Drop for Checkout<'_> {
    fn drop(&mut self) {
        if let Some(conn) = self.conn.take() {
            conn.deadline_ns.store(0, Ordering::Release);
            let waiter = {
                let mut state = self.pool.lock();
                if let Some(front) = state.waiters.pop_front() {
                    Some(front)
                } else {
                    state.idle.push_back(conn);
                    return;
                }
            };
            if let Some(front) = waiter {
                let mut handed = front.conn.lock().unwrap_or_else(PoisonError::into_inner);
                *handed = Some(conn);
                front.ready.notify_one();
            }
        }
    }
}

impl ReaderPool {
    pub(super) fn open(path: &Path, count: usize) -> Result<Self> {
        let connect = || -> Result<ReaderConn> {
            let conn = Connection::open_with_flags(
                path,
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )?;
            configure(&conn)?;
            let epoch = Instant::now();
            let deadline_ns = Arc::new(AtomicU64::new(0));
            let dl = Arc::clone(&deadline_ns);
            conn.progress_handler(
                READER_PROGRESS_OPS,
                Some(move || {
                    let limit = dl.load(Ordering::Relaxed);
                    if limit == 0 {
                        return false;
                    }
                    let now = epoch.elapsed().as_nanos().min(u64::MAX as u128) as u64;
                    now >= limit
                }),
            )?;
            Ok(ReaderConn {
                conn,
                epoch,
                deadline_ns,
            })
        };
        let idle: VecDeque<ReaderConn> = (0..count).map(|_| connect()).collect::<Result<_>>()?;
        Ok(Self {
            state: Mutex::new(PoolState {
                idle,
                waiters: VecDeque::new(),
            }),
        })
    }

    pub(super) fn lock(&self) -> std::sync::MutexGuard<'_, PoolState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn with<T>(&self, f: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        self.with_timeout(READER_SNAPSHOT_TIMEOUT, f)
    }

    pub(super) fn with_timeout<T>(
        &self,
        timeout: Duration,
        f: impl FnOnce(&Connection) -> Result<T>,
    ) -> Result<T> {
        self.checkout(|rc| {
            let snapshot = rc.conn.unchecked_transaction()?;
            // Declared after `snapshot` so `DeadlineGuard` disarms BEFORE `snapshot`'s
            // Drop executes `ROLLBACK`, guaranteeing clean transaction cleanup.
            let _guard = rc.arm_deadline(timeout);
            f(&snapshot)
        })
    }

    pub(super) fn with_unbounded<T>(&self, f: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        self.checkout(|rc| {
            let snapshot = rc.conn.unchecked_transaction()?;
            f(&snapshot)
        })
    }

    pub(super) fn with_single<T>(&self, f: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        self.checkout(|rc| {
            let _guard = rc.arm_deadline(READER_SNAPSHOT_TIMEOUT);
            f(&rc.conn)
        })
    }

    fn checkout<T>(&self, f: impl FnOnce(&ReaderConn) -> Result<T>) -> Result<T> {
        let fast = {
            let mut state = self.lock();
            if state.waiters.is_empty() {
                state.idle.pop_front().map(Ok)
            } else {
                None
            }
            .unwrap_or_else(|| {
                let slot = Arc::new(WaitSlot {
                    conn: Mutex::new(None),
                    ready: Condvar::new(),
                });
                state.waiters.push_back(Arc::clone(&slot));
                Err(slot)
            })
        };
        let conn = match fast {
            Ok(conn) => conn,
            Err(slot) => {
                let mut handed = slot.conn.lock().unwrap_or_else(PoisonError::into_inner);
                loop {
                    if let Some(conn) = handed.take() {
                        break conn;
                    }
                    handed = slot
                        .ready
                        .wait(handed)
                        .unwrap_or_else(PoisonError::into_inner);
                }
            }
        };
        let checkout = Checkout {
            pool: self,
            conn: Some(conn),
        };
        match &checkout.conn {
            Some(conn) => f(conn),
            None => Err(StoreError::Closed),
        }
    }
}
