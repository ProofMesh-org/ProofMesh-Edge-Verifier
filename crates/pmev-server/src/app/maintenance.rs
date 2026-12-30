//! Background lease expiry and retention tasks.

use super::LOG_TARGET;
use crate::http_util::{stopped, BlockingGate};
use crate::internal_api::{store_error, StatusWaiters};
use crate::metrics::Metrics;
use crate::now_ms;
use pmev_arbiter::receipt_signer::ReceiptSigner;
use pmev_store::Store;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{watch, Notify};

const REAP_INTERVAL: Duration = Duration::from_secs(1);
const REAP_BATCH: u32 = 256;
const PRUNE_INTERVAL: Duration = Duration::from_secs(600);
// 128 rows keeps each prune transaction under ~20 ms p50 on 100k+ row DBs while still
// draining >1,900,000 settled rows/hour under catch-up pacing.
const PRUNE_BATCH: u32 = 128;
const PRUNE_PACE: Duration = Duration::from_millis(15);

/// End expired leases once per second. Also the one place that reports a damaged
/// database: from then on the store refuses every call, while the process stays up so
/// that it is not restarted into the same damage over and over.
pub(super) async fn run_reaper(
    store: Store,
    gate: BlockingGate,
    metrics: Arc<Metrics>,
    wake: Arc<Notify>,
    status_waiters: Arc<StatusWaiters>,
    mut shutdown: watch::Receiver<bool>,
) {
    loop {
        if store.is_damaged() {
            tracing::error!(
                target: LOG_TARGET,
                "the database is damaged; all work has stopped until it is restored from a backup"
            );
            return stopped(&mut shutdown).await;
        }
        let pass = {
            let store = store.clone();
            gate.run(move || {
                store
                    .reap_expired(now_ms(), REAP_BATCH)
                    .map_err(store_error)
            })
            .await
        };
        if let Ok(summary) = pass {
            let ended = summary.requeued.len() + summary.exhausted.len() + summary.timed_out.len();
            metrics.leases_reaped.add(ended as u64);
            if !summary.requeued.is_empty() {
                wake.notify_waiters();
            }
            for (_, request_id) in summary.exhausted.iter().chain(&summary.timed_out) {
                status_waiters.notify_request(request_id);
            }
            if ended >= REAP_BATCH as usize && !*shutdown.borrow() {
                continue;
            }
        }
        tokio::select! {
            () = stopped(&mut shutdown) => return,
            () = tokio::time::sleep(REAP_INTERVAL) => {}
        }
    }
}

/// Delete jobs settled longer ago than `retention`, with their receipt files.
pub(super) async fn run_pruner(
    store: Store,
    signers: Vec<(String, ReceiptSigner)>,
    retention: Option<Duration>,
    gate: BlockingGate,
    mut shutdown: watch::Receiver<bool>,
) {
    let signers = Arc::new(signers);
    {
        let store = store.clone();
        let _ = gate
            .run(move || store.sweep_payloads().map_err(store_error))
            .await;
    }
    let Some(retention) = retention else {
        stopped(&mut shutdown).await;
        return;
    };
    let retention_ms = u64::try_from(retention.as_millis()).unwrap_or(u64::MAX);
    let mut pruned_this_cycle = false;
    loop {
        let pass = {
            let (store, signers) = (store.clone(), signers.clone());
            gate.run(move || {
                let before = now_ms().saturating_sub(retention_ms);
                let pruned = store
                    .prune_settled(before, PRUNE_BATCH)
                    .map_err(store_error)?;
                for (lane, request_id) in &pruned {
                    let Some((_, signer)) = signers.iter().find(|(id, _)| id == lane) else {
                        continue; // The lane is no longer configured.
                    };
                    if let Err(error) = signer.remove(request_id) {
                        tracing::warn!(target: LOG_TARGET, lane, %error, "cannot remove an expired receipt");
                    }
                }
                Ok(pruned.len())
            })
            .await
        };
        if let Ok(n) = pass {
            if n > 0 {
                pruned_this_cycle = true;
            }
            if n >= PRUNE_BATCH as usize && !*shutdown.borrow() {
                // Pace catch-up batches so live enqueue/renew traffic keeps the writer
                // responsive during a large retention backlog drain.
                tokio::select! {
                    () = stopped(&mut shutdown) => return,
                    () = tokio::time::sleep(PRUNE_PACE) => {}
                }
                continue;
            }
        }
        if pruned_this_cycle && !*shutdown.borrow() {
            pruned_this_cycle = false;
            let store = store.clone();
            if let Err(error) = gate
                .run(move || store.optimize().map_err(store_error))
                .await
            {
                tracing::warn!(target: LOG_TARGET, ?error, "PRAGMA optimize failed after prune cycle");
            }
        }
        tokio::select! {
            () = stopped(&mut shutdown) => return,
            () = tokio::time::sleep(PRUNE_INTERVAL) => {}
        }
    }
}
