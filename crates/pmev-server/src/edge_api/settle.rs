//! Signs verdicts that need no kernel run: failures confirmed by a second member or
//! by the central text guard, and faults without attempts left.
//!
//! A reported pass is never settled here. It stays in `verifying_central` until the
//! central review decides. Canaries are not among the pending verdicts.

mod decision;
mod verdict;

#[cfg(test)]
mod tests;

use crate::app::lane_signer;
use crate::config::LaneConfig;
use crate::http_util::{stopped, ApiError, BlockingGate};
use crate::internal_api::StatusWaiters;
use pmev_arbiter::receipt_signer::{ReceiptSigner, SignerError};
use pmev_contract::lane::LeanLane;
use pmev_contract::pm_v1::Request;
use pmev_store::{Store, StoreError};
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{watch, Notify};

const INTERVAL: Duration = Duration::from_secs(5);
/// Small in tests, which then need several batches.
const BATCH: u32 = if cfg!(test) { 2 } else { 1_000 };
const RECOVERY_RETRY: Duration = Duration::from_secs(1);
/// A verdict that still cannot be signed then must not keep all nodes waiting. It stays
/// recorded, and `run` tries again.
const RECOVERY_ROUNDS: u32 = 10;

pub(crate) struct LaneKeys {
    pub pilot: bool,
    pub signer: ReceiptSigner,
    pub canonical_worker: Option<String>,
    pub environment: String,
}

pub(crate) fn lane_keys(
    state_dir: &Path,
    lanes: &[LaneConfig],
) -> Result<HashMap<String, LaneKeys>, SignerError> {
    let load = |lane: &LaneConfig| {
        let keys = LaneKeys {
            pilot: lane.capability == "lean4:l1",
            signer: lane_signer(state_dir, lane)?,
            canonical_worker: lane.canonical_worker_id.clone(),
            environment: lane.environment.clone(),
        };
        Ok((lane.id.clone(), keys))
    };
    lanes.iter().map(load).collect()
}

/// Nothing may be signed for these jobs before the DAG lanes are enabled.
pub(crate) fn is_dag(request: &Request) -> bool {
    LeanLane::from_scope(&request.capability, &request.environment_id).is_some_and(LeanLane::is_dag)
}

pub struct Settler {
    callback: Option<crate::config::CallbackConfig>,
    store: Store,
    lanes: HashMap<String, Arc<LaneKeys>>,
    status_waiters: Option<Arc<StatusWaiters>>,
}

impl Settler {
    pub fn new(store: Store, state_dir: &Path, lanes: &[LaneConfig]) -> Result<Self, SignerError> {
        Ok(Self {
            callback: None,
            store,
            lanes: lane_keys(state_dir, lanes)?
                .into_iter()
                .map(|(name, lane)| (name, Arc::new(lane)))
                .collect(),
            status_waiters: None,
        })
    }

    pub fn with_status_waiters(mut self, waiters: Option<Arc<StatusWaiters>>) -> Self {
        self.status_waiters = waiters;
        self
    }

    pub(super) fn with_formal_callback(
        mut self,
        callback: Option<crate::config::CallbackConfig>,
    ) -> Self {
        self.callback = callback;
        self
    }

    /// Sign what an earlier process left unsigned, before leases may expire and jobs be
    /// handed out. Does not return while the store cannot even list the verdicts.
    pub async fn recover(self: Arc<Self>, mut shutdown: watch::Receiver<bool>) {
        let gate = BlockingGate::new(1, Duration::from_secs(5));
        let mut rounds = 0;
        loop {
            match self.clone().pass_on(&gate).await {
                Some(0) => return,
                Some(left) => {
                    rounds += 1;
                    if rounds == RECOVERY_ROUNDS {
                        tracing::error!(left, "verdicts of an earlier run are still unsigned");
                        return;
                    }
                }
                None => {}
            }
            tokio::select! {
                () = stopped(&mut shutdown) => return,
                () = tokio::time::sleep(RECOVERY_RETRY) => {}
            }
        }
    }

    async fn pass_on(self: Arc<Self>, gate: &BlockingGate) -> Option<u32> {
        let left: Result<_, ApiError> = gate.run(move || Ok(self.pass().ok())).await;
        left.ok().flatten()
    }

    /// Settle whatever is due now and again whenever `poke` fires.
    pub async fn run(self: Arc<Self>, poke: Arc<Notify>, mut shutdown: watch::Receiver<bool>) {
        let gate = BlockingGate::new(1, Duration::from_secs(5));
        loop {
            self.clone().pass_on(&gate).await;
            tokio::select! {
                () = stopped(&mut shutdown) => return,
                () = poke.notified() => {}
                () = tokio::time::sleep(INTERVAL) => {}
            }
        }
    }

    /// Go through all pending verdicts. Those waiting for the central review stay, so a
    /// single batch could consist of nothing else. Returns how many could not be settled;
    /// they stay as they are. An error means that the pass is incomplete.
    pub(crate) fn pass(&self) -> Result<u32, StoreError> {
        let mut last: Option<String> = None;
        let mut failed = 0;
        loop {
            let batch = self
                .store
                .pending_verifications(last.as_deref(), BATCH)
                .inspect_err(|_| tracing::warn!("cannot list pending verdicts"))?;
            let Some(end) = batch.last() else {
                return Ok(failed);
            };
            last = Some(end.lease.lease_id.clone());
            for item in batch {
                match self.settle(&item) {
                    // Someone else settled it meanwhile.
                    Ok(()) | Err(StoreError::StaleLease(_) | StoreError::AlreadySettled) => {}
                    // Nothing can be settled any more, nor should it be.
                    Err(error @ StoreError::DatabaseCorrupt(_)) => return Err(error),
                    Err(_) => {
                        tracing::error!(lane = %item.lane_id, "cannot settle a job");
                        failed += 1;
                    }
                }
            }
        }
    }
}
