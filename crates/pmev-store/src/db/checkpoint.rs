use crate::Result;
use rusqlite::{Connection, OpenFlags};
use std::{
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Condvar, Mutex, PoisonError,
    },
    thread::JoinHandle,
    time::Duration,
};

/// Minimum coalescing interval between background `PRAGMA wal_checkpoint(PASSIVE)` runs.
const CHECKPOINT_MIN_INTERVAL: Duration = Duration::from_millis(15);
/// Skip background checkpoint syscalls while `-wal` is smaller than 1 MiB.
const CHECKPOINT_TRIGGER_BYTES: u64 = 1024 * 1024;

pub(super) struct CkptSignal {
    dirty: AtomicBool,
    shutdown: Mutex<bool>,
    wake: Condvar,
}

impl CkptSignal {
    pub(super) fn mark_dirty(&self) {
        if !self.dirty.swap(true, Ordering::Release) {
            let _guard = self.shutdown.lock().unwrap_or_else(PoisonError::into_inner);
            self.wake.notify_one();
        }
    }
}

/// Event-driven background `PRAGMA wal_checkpoint(PASSIVE)` worker (Hybrid Run F).
/// Sleeps with 0% CPU when no writes occur, coalesces bursts over `CHECKPOINT_MIN_INTERVAL`,
/// never blocks the writer or readers, and wakes immediately on `Drop`.
pub(super) struct Checkpointer {
    signal: Arc<CkptSignal>,
    thread: Option<JoinHandle<()>>,
}

impl Checkpointer {
    pub(super) fn spawn(db_path: &Path) -> Result<Self> {
        let conn = Connection::open_with_flags(
            db_path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        conn.busy_timeout(Duration::ZERO)?;
        let mut wal_os = db_path.as_os_str().to_os_string();
        wal_os.push("-wal");
        let wal_path = PathBuf::from(wal_os);
        let signal = Arc::new(CkptSignal {
            dirty: AtomicBool::new(false),
            shutdown: Mutex::new(false),
            wake: Condvar::new(),
        });
        let worker_signal = Arc::clone(&signal);
        let thread = std::thread::Builder::new()
            .name("pmev-store-ckpt".into())
            .spawn(move || loop {
                {
                    let mut shut = worker_signal
                        .shutdown
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    while !*shut && !worker_signal.dirty.load(Ordering::Acquire) {
                        shut = worker_signal
                            .wake
                            .wait(shut)
                            .unwrap_or_else(PoisonError::into_inner);
                    }
                    if *shut {
                        break;
                    }
                    let (shut, _) = worker_signal
                        .wake
                        .wait_timeout_while(shut, CHECKPOINT_MIN_INTERVAL, |s| !*s)
                        .unwrap_or_else(PoisonError::into_inner);
                    if *shut {
                        break;
                    }
                    worker_signal.dirty.store(false, Ordering::Release);
                }
                let wal_len = std::fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0);
                if wal_len >= CHECKPOINT_TRIGGER_BYTES {
                    let _ = conn.query_row("PRAGMA wal_checkpoint(PASSIVE)", [], |_| Ok(()));
                }
            })?;
        Ok(Self {
            signal,
            thread: Some(thread),
        })
    }

    pub(super) fn signal(&self) -> Arc<CkptSignal> {
        Arc::clone(&self.signal)
    }
}

impl Drop for Checkpointer {
    fn drop(&mut self) {
        {
            let mut shut = self
                .signal
                .shutdown
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            *shut = true;
            self.signal.wake.notify_all();
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}
