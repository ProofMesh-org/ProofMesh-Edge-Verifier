//! FIFO admission across fetcher clones and local hydration. A group over the
//! concurrency target may run alone, but never over the hard workspace limit.
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

pub const DEFAULT_MAX_INFLIGHT_RAW_BYTES: u64 = 256 << 20;
pub const CONSTRAINED_EDGE_MAX_INFLIGHT_RAW_BYTES: u64 = 128 << 20;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum GateError {
    #[error("unpack admission cancelled")]
    Cancelled,
    #[error("unpack admission deadline elapsed")]
    Deadline,
    #[error("insufficient unpack workspace")]
    Limit,
}

#[derive(Default, Debug)]
struct State {
    raw: u64,
    workspace: u64,
    active: usize,
    next: u64,
    waiting: VecDeque<u64>,
}

pub struct InflightRawGate {
    cap: u64,
    workspace_limit: Box<dyn Fn() -> u64 + Send + Sync>,
    state: Mutex<State>,
    ready: Condvar,
}

#[must_use]
pub struct InflightRawPermit<'a> {
    gate: &'a InflightRawGate,
    raw: u64,
    workspace: u64,
}

impl InflightRawGate {
    pub fn new(cap: u64) -> Self {
        Self::with_workspace_limit(cap, || 3 << 30)
    }

    pub fn with_workspace_limit(cap: u64, limit: impl Fn() -> u64 + Send + Sync + 'static) -> Self {
        Self {
            cap,
            workspace_limit: Box::new(limit),
            state: Mutex::default(),
            ready: Condvar::new(),
        }
    }

    pub fn default_gate() -> Self {
        Self::new(DEFAULT_MAX_INFLIGHT_RAW_BYTES)
    }
    pub fn constrained_edge() -> Self {
        Self::new(CONSTRAINED_EDGE_MAX_INFLIGHT_RAW_BYTES)
    }
    pub fn cap_bytes(&self) -> u64 {
        self.cap
    }
    pub fn inflight_bytes(&self) -> u64 {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .raw
    }
    pub fn active_workers(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .active
    }

    pub fn acquire(&self, raw: u64) -> Result<InflightRawPermit<'_>, GateError> {
        self.acquire_cancellable(raw, &AtomicBool::new(false))
    }

    pub fn acquire_cancellable(
        &self,
        raw: u64,
        cancel: &AtomicBool,
    ) -> Result<InflightRawPermit<'_>, GateError> {
        self.reserve(raw, raw, cancel, None)
    }

    pub(crate) fn check_workspace(&self, bytes: u64) -> Result<(), GateError> {
        if bytes > (self.workspace_limit)() {
            Err(GateError::Limit)
        } else {
            Ok(())
        }
    }

    pub(crate) fn reserve(
        &self,
        raw: u64,
        workspace: u64,
        cancel: &AtomicBool,
        deadline: Option<Instant>,
    ) -> Result<InflightRawPermit<'_>, GateError> {
        if cancel.load(Ordering::Relaxed) {
            return Err(GateError::Cancelled);
        }
        let limit = (self.workspace_limit)();
        if raw == 0
            || self.cap == 0
            || workspace < raw
            || workspace > limit
            || raw > crate::packfile::MAX_GROUP_RAW_LEN
        {
            return Err(GateError::Limit);
        }
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let ticket = state.next;
        state.next = ticket.wrapping_add(1);
        state.waiting.push_back(ticket);
        let mut waited = false;
        loop {
            let remaining = deadline.map(|t| t.saturating_duration_since(Instant::now()));
            let cancelled = cancel.load(Ordering::Relaxed);
            if cancelled || remaining == Some(Duration::ZERO) {
                state.waiting.retain(|&t| t != ticket);
                self.ready.notify_all();
                return Err(if cancelled {
                    GateError::Cancelled
                } else {
                    GateError::Deadline
                });
            }
            if state.waiting.front() == Some(&ticket)
                && (state.active == 0 || raw <= self.cap.saturating_sub(state.raw))
                && workspace <= limit.saturating_sub(state.workspace)
            {
                state.waiting.pop_front();
                state.raw += raw;
                state.workspace += workspace;
                state.active += 1;
                self.ready.notify_all();
                let permit = InflightRawPermit {
                    gate: self,
                    raw,
                    workspace,
                };
                let total = state.workspace;
                drop(state);
                if waited {
                    // Host headroom can change while queued. Recheck without
                    // holding the gate lock and release on failure or unwind.
                    self.check_workspace(total)?;
                }
                if cancel.load(Ordering::Relaxed) {
                    return Err(GateError::Cancelled);
                }
                return Ok(permit);
            }
            waited = true;
            state = self
                .ready
                .wait_timeout(
                    state,
                    remaining
                        .unwrap_or(Duration::MAX)
                        .min(Duration::from_millis(50)),
                )
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    /// Allow for PMOZ streams (2x raw), raw buffers, transform tables,
    /// staging writes, the bounded zstd window and compressed input.
    pub(crate) fn materialize(
        &self,
        raw: u64,
        compressed: u64,
        structured: bool,
        cancel: &AtomicBool,
    ) -> Result<InflightRawPermit<'_>, GateError> {
        self.materialize_until(raw, compressed, structured, cancel, None)
    }

    pub(crate) fn materialize_until(
        &self,
        raw: u64,
        compressed: u64,
        structured: bool,
        cancel: &AtomicBool,
        deadline: Option<Instant>,
    ) -> Result<InflightRawPermit<'_>, GateError> {
        // transform::check_scratch charges 64 bytes per object and 32
        // per external pointer, each count bounded by raw / 8.
        let scratch = if structured {
            raw.saturating_mul(12).min(256 << 20)
        } else {
            0
        };
        let workspace = raw
            .saturating_mul(if structured { 4 } else { 2 })
            .saturating_add(scratch)
            .saturating_add(compressed)
            .saturating_add(20 << 20);
        self.reserve(raw, workspace, cancel, deadline)
    }
}

impl Drop for InflightRawPermit<'_> {
    fn drop(&mut self) {
        let mut state = self
            .gate
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        state.raw -= self.raw;
        state.workspace -= self.workspace;
        state.active -= 1;
        self.gate.ready.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64;
    use std::sync::Arc;

    const MIB: u64 = 1024 * 1024;

    #[test]
    fn concurrent_budget_never_exceeded_by_normal_items() {
        let cap = 128 * MIB;
        let gate = Arc::new(InflightRawGate::new(cap));
        let max_seen = Arc::new(AtomicU64::new(0));
        std::thread::scope(|scope| {
            for tid in 0..8u64 {
                let gate = Arc::clone(&gate);
                let max_seen = Arc::clone(&max_seen);
                scope.spawn(move || {
                    for iter in 0..32u64 {
                        let size = ((tid + iter) % 4 + 1) * 16 * MIB;
                        let _permit = gate.acquire(size).unwrap();
                        let cur = gate.inflight_bytes();
                        assert!(cur <= cap, "inflight {cur} exceeded cap {cap}");
                        max_seen.fetch_max(cur, Ordering::Relaxed);
                        std::thread::yield_now();
                    }
                });
            }
        });
        assert_eq!(gate.inflight_bytes(), 0);
        assert_eq!(gate.active_workers(), 0);
        assert!(max_seen.load(Ordering::Relaxed) <= cap);
    }

    #[test]
    fn oversized_items_run_exclusively_without_deadlock_or_starvation() {
        let cap = 128 * MIB;
        let gate = Arc::new(InflightRawGate::new(cap));
        let oversized_done = Arc::new(AtomicU64::new(0));
        std::thread::scope(|scope| {
            // 6 threads hammering normal 16 MiB items + 2 threads requesting 300 MiB oversized items.
            for tid in 0..8usize {
                let gate = Arc::clone(&gate);
                let oversized_done = Arc::clone(&oversized_done);
                scope.spawn(move || {
                    if tid < 2 {
                        for _ in 0..8 {
                            let _permit = gate.acquire(240 * MIB).unwrap();
                            assert_eq!(
                                gate.active_workers(),
                                1,
                                "oversized item must run exclusively"
                            );
                            assert_eq!(gate.inflight_bytes(), 240 * MIB);
                            oversized_done.fetch_add(1, Ordering::Relaxed);
                            std::thread::sleep(Duration::from_millis(2));
                        }
                    } else {
                        for _ in 0..40 {
                            let _permit = gate.acquire(16 * MIB).unwrap();
                            assert!(gate.inflight_bytes() <= cap);
                            std::thread::yield_now();
                        }
                    }
                });
            }
        });
        assert_eq!(oversized_done.load(Ordering::Relaxed), 16);
        assert_eq!(gate.inflight_bytes(), 0);
        assert_eq!(gate.active_workers(), 0);
    }

    #[test]
    fn live_workspace_drop_is_checked_after_backpressure() {
        let limit = Arc::new(AtomicU64::new(64));
        let live = limit.clone();
        let gate = InflightRawGate::with_workspace_limit(32, move || live.load(Ordering::Relaxed));
        std::thread::scope(|scope| {
            let holder = gate.acquire(32).unwrap();
            let waiter = scope.spawn(|| gate.acquire(40).map(drop));
            while gate.state.lock().unwrap().waiting.is_empty() {
                std::thread::yield_now();
            }
            limit.store(39, Ordering::Relaxed);
            drop(holder);
            assert_eq!(waiter.join().unwrap(), Err(GateError::Limit));
        });
        assert_eq!(gate.inflight_bytes(), 0);
        assert_eq!(gate.active_workers(), 0);
        assert!(gate.acquire(u64::MAX).is_err());
    }

    #[test]
    fn panic_while_holding_permit_releases_gate_cleanly() {
        let gate = InflightRawGate::new(64 * MIB);
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _permit = gate.acquire(64 * MIB).unwrap();
            assert_eq!(gate.inflight_bytes(), 64 * MIB);
            panic!("simulated decode panic");
        }));
        assert!(res.is_err());
        assert_eq!(gate.inflight_bytes(), 0);
        assert_eq!(gate.active_workers(), 0);
        let _next = gate.acquire(64 * MIB).unwrap();
        assert_eq!(gate.inflight_bytes(), 64 * MIB);
    }

    #[test]
    fn cancelled_exclusive_waiter_exits_and_unblocks_normal_waiters() {
        let gate = Arc::new(InflightRawGate::new(64 * MIB));
        let holder = gate.acquire(32 * MIB).unwrap();
        let cancel = Arc::new(AtomicBool::new(false));
        let gate2 = Arc::clone(&gate);
        let cancel2 = Arc::clone(&cancel);
        let handle =
            std::thread::spawn(move || gate2.acquire_cancellable(200 * MIB, &cancel2).map(drop));
        while gate.state.lock().unwrap().waiting.is_empty() {
            std::thread::yield_now();
        }
        cancel.store(true, Ordering::Relaxed);
        assert!(matches!(handle.join().unwrap(), Err(GateError::Cancelled)));
        // Normal waiter must not remain blocked after exclusive waiter cancels.
        let p2 = gate.acquire(32 * MIB).unwrap();
        assert_eq!(gate.inflight_bytes(), 64 * MIB);
        drop(p2);
        drop(holder);
        assert_eq!(gate.inflight_bytes(), 0);
    }
}
