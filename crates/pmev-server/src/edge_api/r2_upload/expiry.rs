//! An observed expiration survives a wall-clock rollback in this listener.
use super::EdgeError;
use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

#[cfg(test)]
mod tests;

#[derive(Default)]
pub(in crate::edge_api) struct ExpiryFence {
    // At most one authenticated, rejected deadline per lease. A jump in
    // wall time must never advance the fence to the observed time itself.
    rejected: Mutex<HashMap<String, u64>>,
}

impl ExpiryFence {
    fn rejected(&self) -> MutexGuard<'_, HashMap<String, u64>> {
        self.rejected.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(in crate::edge_api) fn reject(&self, lease_id: &str, deadline: u64) {
        self.rejected()
            .entry(lease_id.to_owned())
            .and_modify(|last| *last = (*last).max(deadline))
            .or_insert(deadline);
    }

    pub(in crate::edge_api) fn check_completion(
        &self,
        lease_id: &str,
        deadline: u64,
        clock: impl FnOnce() -> u64,
    ) -> Result<(), EdgeError> {
        let mut rejected = self.rejected();
        if rejected.get(lease_id).is_some_and(|&last| deadline <= last) {
            return Err(EdgeError::INCOMPLETE);
        }
        if clock() >= deadline {
            rejected.insert(lease_id.to_owned(), deadline);
            return Err(EdgeError::INCOMPLETE);
        }
        Ok(())
    }

    /// Keep the signer's exact deadline. An unusable URL was never issued
    /// and cannot advance the fence.
    pub(super) fn check_issue(
        &self,
        lease_id: &str,
        deadline: u64,
        clock: impl FnOnce() -> u64,
    ) -> Result<(), EdgeError> {
        let rejected = self.rejected();
        if clock() >= deadline || rejected.get(lease_id).is_some_and(|&last| deadline <= last) {
            return Err(EdgeError::busy(5));
        }
        Ok(())
    }

    pub(in crate::edge_api) fn sweep(&self, alive: impl Fn(&str) -> bool) {
        // The Store lookup can block. Drop the guard first and leave any
        // deadlines advanced during the lookup for a subsequent sweep.
        let snapshot = self.rejected().clone();
        for (lease_id, deadline) in snapshot {
            if alive(&lease_id) {
                continue;
            }
            let mut rejected = self.rejected();
            if rejected.get(&lease_id) == Some(&deadline) {
                rejected.remove(&lease_id);
            }
        }
    }
}
