//! 安装任务共享的范围和写入并发额度。

use std::collections::VecDeque;
use std::sync::atomic::AtomicBool;
use std::sync::{Condvar, Mutex, PoisonError};
use std::time::Instant;

use super::{request_time, FetchError, CANCEL_POLL};

// 安装任务共享两组独立额度。每组允许四路并发，超过各自阈值的单件独占。
pub(super) const MAX_SLOTS: usize = 4;
pub(super) const RANGE_BYTES: u64 = 16 * 1024 * 1024;
pub(super) const MIN_PARALLEL_FILES: usize = 16;
pub(super) const SMALL_FILE_BYTES: u64 = 4 * 1024 * 1024;
pub(super) static RANGES: SlotBudget = SlotBudget::new();
pub(super) static WRITERS: SlotBudget = SlotBudget::new();

pub(super) struct SlotBudget {
    pub(super) state: Mutex<SlotState>,
    ready: Condvar,
}

pub(super) struct SlotState {
    pub(super) free: usize,
    pub(super) waiting: VecDeque<std::thread::ThreadId>,
}

pub(super) struct Slots<'a> {
    budget: &'a SlotBudget,
    pub(super) count: usize,
}

impl SlotBudget {
    pub(super) const fn new() -> Self {
        Self {
            state: Mutex::new(SlotState {
                free: MAX_SLOTS,
                waiting: VecDeque::new(),
            }),
            ready: Condvar::new(),
        }
    }

    pub(super) fn acquire_range(
        &self,
        len: u64,
        cancel: &AtomicBool,
    ) -> Result<Slots<'_>, FetchError> {
        self.acquire(1, len > RANGE_BYTES, cancel)
    }

    /// 按到达顺序分配。独占请求排到队首后，后续小件不能抢走归还的槽位。
    pub(super) fn acquire(
        &self,
        requested: usize,
        exclusive: bool,
        cancel: &AtomicBool,
    ) -> Result<Slots<'_>, FetchError> {
        self.acquire_until(requested, exclusive, cancel, None)
    }

    pub(super) fn acquire_until(
        &self,
        requested: usize,
        exclusive: bool,
        cancel: &AtomicBool,
        deadline: Option<Instant>,
    ) -> Result<Slots<'_>, FetchError> {
        // 同步等待，同一线程在队列中至多有一项。
        let id = std::thread::current().id();
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.waiting.push_back(id);
        let needed = if exclusive { MAX_SLOTS } else { 1 };
        loop {
            let wait = match request_time(cancel, deadline) {
                Ok(remaining) => remaining.unwrap_or(CANCEL_POLL).min(CANCEL_POLL),
                Err(error) => {
                    state.waiting.retain(|&waiter| waiter != id);
                    self.ready.notify_all();
                    return Err(error);
                }
            };
            if state.waiting.front() == Some(&id) && state.free >= needed {
                state.waiting.pop_front();
                let count = requested.clamp(needed, state.free);
                state.free -= count;
                if state.free > 0 && !state.waiting.is_empty() {
                    self.ready.notify_all();
                }
                return Ok(Slots {
                    budget: self,
                    count,
                });
            }
            state = self
                .ready
                .wait_timeout(state, wait)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }
}

impl Drop for Slots<'_> {
    fn drop(&mut self) {
        self.budget
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .free += self.count;
        self.budget.ready.notify_all();
    }
}
