use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

use pmev_sandbox::limits::{ExecSpec, Limits};
use pmev_sandbox::outcome::{ExecReport, SandboxError};

/// Runs one program in isolation. The tests replace it.
pub(crate) trait Runner: Send + Sync {
    fn run(
        &self,
        spec: &ExecSpec,
        limits: &Limits,
        cancel: &AtomicBool,
    ) -> Result<ExecReport, SandboxError>;
}

#[cfg(target_os = "linux")]
pub(crate) mod platform {
    use std::collections::BTreeMap;
    use std::ffi::OsString;
    use std::path::Path;

    use super::*;
    pub use pmev_sandbox::linux_ns::Sandbox;

    pub const MEASURES_PRESSURE: bool = true;

    pub fn environment(_scratch: &Path) -> Result<BTreeMap<OsString, OsString>, SandboxError> {
        Ok(BTreeMap::from([("LANG".into(), "C.UTF-8".into())]))
    }

    pub fn allow_reading(_dir: &Path) -> Result<(), SandboxError> {
        Ok(())
    }
}

#[cfg(windows)]
pub(crate) mod platform {
    pub use pmev_sandbox::windows_job::{
        base_environment as environment, grant_read_only as allow_reading, Sandbox,
    };

    /// Windows has no such metric, and the sandbox refuses a limit it cannot measure.
    pub const MEASURES_PRESSURE: bool = false;
}

#[cfg(not(any(target_os = "linux", windows)))]
pub(crate) mod platform {
    use std::collections::BTreeMap;
    use std::ffi::OsString;
    use std::path::Path;

    use super::*;

    fn unsupported<T>() -> Result<T, SandboxError> {
        Err(SandboxError::Unsupported {
            capability: "sandbox",
            detail: "this system has no sandbox".into(),
        })
    }

    pub struct Sandbox(());

    impl Sandbox {
        pub fn new() -> Result<Self, SandboxError> {
            unsupported()
        }
        pub fn run(
            &self,
            _: &ExecSpec,
            _: &Limits,
            _: &AtomicBool,
        ) -> Result<ExecReport, SandboxError> {
            unsupported()
        }
    }

    pub const MEASURES_PRESSURE: bool = false;

    pub fn environment(_: &Path) -> Result<BTreeMap<OsString, OsString>, SandboxError> {
        unsupported()
    }

    pub fn allow_reading(_: &Path) -> Result<(), SandboxError> {
        unsupported()
    }
}

impl Runner for platform::Sandbox {
    fn run(
        &self,
        spec: &ExecSpec,
        limits: &Limits,
        cancel: &AtomicBool,
    ) -> Result<ExecReport, SandboxError> {
        platform::Sandbox::run(self, spec, limits, cancel)
    }
}

/// Shared concurrency gate coordinating heavy sandboxed `lean` compilations across
/// `CenterCompiler` (live Formal statement compilation) and `CenterCanaryChecker` (background
/// canary forging) so cold Mathlib compiler spikes never stack on top of each other.
pub(crate) struct CompileGate {
    limit: usize,
    running: Mutex<usize>,
    turn: Condvar,
}

pub(crate) struct CompilePermit {
    gate: Arc<CompileGate>,
}

impl CompileGate {
    pub(crate) fn new(limit: usize) -> Arc<Self> {
        Arc::new(Self {
            limit: limit.max(1),
            running: Mutex::new(0),
            turn: Condvar::new(),
        })
    }

    pub(crate) fn acquire(
        self: &Arc<Self>,
        timeout: Duration,
        stop: &AtomicBool,
    ) -> Result<CompilePermit, String> {
        let ends = Instant::now() + timeout;
        let mut running = self.running.lock().unwrap_or_else(PoisonError::into_inner);
        while *running >= self.limit {
            if stop.load(Ordering::Relaxed) {
                return Err("the server is shutting down".into());
            }
            let left = ends.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err("no free slot to compile the frozen statement".into());
            }
            // Short enough to notice `stop`.
            let nap = left.min(Duration::from_millis(100));
            running = self
                .turn
                .wait_timeout(running, nap)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
        *running += 1;
        Ok(CompilePermit {
            gate: Arc::clone(self),
        })
    }

    /// Non-blocking acquisition for low-priority background work (`CenterCanaryChecker`).
    pub(crate) fn try_acquire(self: &Arc<Self>) -> Option<CompilePermit> {
        let mut running = self.running.lock().unwrap_or_else(PoisonError::into_inner);
        if *running >= self.limit {
            return None;
        }
        *running += 1;
        Some(CompilePermit {
            gate: Arc::clone(self),
        })
    }
}

impl Drop for CompilePermit {
    fn drop(&mut self) {
        let mut running = self
            .gate
            .running
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *running = running.saturating_sub(1);
        self.gate.turn.notify_one();
    }
}
