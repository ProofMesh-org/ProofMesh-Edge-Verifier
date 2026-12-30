use std::collections::{HashMap, VecDeque};

/// Believed untrusted reports per member and window.
pub const REPORT_QUOTA: usize = 6;
pub const REPORT_WINDOW_MS: u64 = 60 * 60 * 1_000;
const MAX_TRACKED_MEMBERS: usize = 16_384;

/// Sliding-window budget of believed reports per member, shared by all jobs.
#[derive(Debug, Default)]
pub struct ReportBudget {
    spent: HashMap<String, VecDeque<u64>>,
}

impl ReportBudget {
    pub fn new() -> Self {
        Self::default()
    }

    fn expire(times: &mut VecDeque<u64>, now_ms: u64) {
        while times
            .front()
            .is_some_and(|&t| now_ms.saturating_sub(t) >= REPORT_WINDOW_MS)
        {
            times.pop_front();
        }
    }

    /// Whether `member_id` has an available report slot at `now_ms` without mutating state.
    pub fn can_spend(&self, member_id: &str, now_ms: u64) -> bool {
        if let Some(times) = self.spent.get(member_id) {
            let active = times
                .iter()
                .filter(|&&t| now_ms.saturating_sub(t) < REPORT_WINDOW_MS)
                .count();
            return active < REPORT_QUOTA;
        }
        if self.spent.len() < MAX_TRACKED_MEMBERS {
            return true;
        }
        let active_members = self
            .spent
            .values()
            .filter(|times| {
                times
                    .iter()
                    .any(|&t| now_ms.saturating_sub(t) < REPORT_WINDOW_MS)
            })
            .count();
        active_members < MAX_TRACKED_MEMBERS
    }

    /// Record one spent report slot for `member_id` at `now_ms`.
    pub fn record_spend(&mut self, member_id: &str, now_ms: u64) -> bool {
        self.spend(member_id, now_ms)
    }

    pub(super) fn spend(&mut self, member_id: &str, now_ms: u64) -> bool {
        if !self.spent.contains_key(member_id) && self.spent.len() >= MAX_TRACKED_MEMBERS {
            self.spent.retain(|_, times| {
                Self::expire(times, now_ms);
                !times.is_empty()
            });
            if self.spent.len() >= MAX_TRACKED_MEMBERS {
                return false;
            }
        }
        let times = self.spent.entry(member_id.to_owned()).or_default();
        Self::expire(times, now_ms);
        if times.len() >= REPORT_QUOTA {
            return false;
        }
        times.push_back(now_ms);
        true
    }
}
