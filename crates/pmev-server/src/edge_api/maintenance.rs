//! Manifest refresh, verified index synchronization and periodic cleanup.

use super::leases::upload_pending;
use super::r2_upload::ExpiryFence;
use super::{
    sync_module_indexes, Chunks, EdgeEnvironment, P2pDirectory, PackIndex, StrategyBIndexDoc,
    Vault, LOG_TARGET, SLOT_WAIT,
};
use crate::http_util::{stopped, ApiError, BlockingGate};
use crate::now_ms;
use pmev_store::{Store, StoreError};
use std::collections::{BTreeMap, HashSet};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};
use tokio::sync::{watch, Notify};

/// Vault & dead-chunk sweep interval. Running every 5 minutes (down from 60 minutes)
/// closes the 59-minute unbounded Vault burst overshoot window so `MAX_VAULT_BYTES`
/// (512 MiB) actively protects a shared 6 GiB tmpfs during submission spikes.
const SWEEP_INTERVAL: Duration = Duration::from_secs(5 * 60);
/// Frequent eviction of stale in-memory P2P peer IPs (Audit MEDIUM #7).
const P2P_EVICT_INTERVAL: Duration = Duration::from_secs(60);
const PACK_RETRY: Duration = Duration::from_secs(300);

/// Load the manifests once, repeating those that fail, and synchronize any configured
/// Strategy-B module indexes into `store` once their signed `.ltoc` manifests are
/// verified by `packs`. When trust root rotation polling is enabled, continues polling
/// periodically after manifests are loaded.
pub(super) async fn load_packs(
    packs: Arc<PackIndex>,
    store: Store,
    environments: BTreeMap<String, EdgeEnvironment>,
    module_indexes: Arc<Vec<StrategyBIndexDoc>>,
    wake: Arc<Notify>,
    mut shutdown: watch::Receiver<bool>,
) {
    let gate = BlockingGate::new(1, SLOT_WAIT);
    let environments = Arc::new(environments);
    // A blocking network refresh can outlive the task after shutdown. Let
    // this task own the database handle until an import actually needs it,
    // so a pending download cannot keep the old store locked on restart.
    let store = Arc::new(store);
    let poll_rotations = packs.polls_trust_root();
    let sync_state = Arc::new(Mutex::new((
        packs.trust_root_version(),
        HashSet::<(String, String)>::new(),
        HashSet::<String>::new(),
    )));
    loop {
        // Dropping a spawn_blocking handle doesn't stop a manifest download or
        // its retries. Keep the store entirely out of that cancellable phase,
        // so a dead mirror cannot hold the database lock through a restart.
        let (index, wanted) = (packs.clone(), environments.clone());
        let refresh = gate.run(move || Ok::<_, ApiError>(index.refresh(&wanted)));
        let refreshed = tokio::select! {
            () = stopped(&mut shutdown) => return,
            result = refresh => result,
        };
        let (index, wanted, store_ref, docs, state_ref) = (
            packs.clone(),
            environments.clone(),
            Arc::downgrade(&store),
            module_indexes.clone(),
            sync_state.clone(),
        );
        // Finish any local write transaction before releasing the store.
        let outcome = gate
            .run(move || {
                let failed = refreshed?;
                let mut guard = state_ref.lock().unwrap_or_else(PoisonError::into_inner);
                let current_version = index.trust_root_version();
                if current_version != guard.0 {
                    guard.0 = current_version;
                    guard.1.clear();
                    guard.2.clear();
                }
                let (imported_now, pending) = if docs.is_empty() {
                    (0, 0)
                } else {
                    let store_ref = store_ref.upgrade().ok_or(ApiError::BUSY)?;
                    let (_, ref mut synced, ref mut reconciled) = *guard;
                    sync_module_indexes(&index, &store_ref, &wanted, &docs, synced, reconciled)
                };
                Ok::<_, ApiError>((failed, imported_now, pending))
            })
            .await;
        if let Ok((failed, imported_now, pending)) = outcome {
            if imported_now > 0 {
                wake.notify_waiters();
            }
            if failed == 0 && pending == 0 && !poll_rotations {
                return stopped(&mut shutdown).await;
            }
        }
        tokio::select! {
            () = stopped(&mut shutdown) => return,
            () = tokio::time::sleep(PACK_RETRY) => {}
        }
    }
}

pub(super) async fn sweep_files(
    store: Store,
    vault: Vault,
    chunks: Arc<Chunks>,
    expiry: Option<Arc<ExpiryFence>>,
    p2p: Arc<P2pDirectory>,
    mut shutdown: watch::Receiver<bool>,
) {
    let gate = BlockingGate::new(1, SLOT_WAIT);
    loop {
        p2p.evict_stale(now_ms());
        let (store, vault, chunks) = (store.clone(), vault.clone(), chunks.clone());
        let expiry = expiry.clone();
        let _: Result<(), ApiError> = gate
            .run(move || {
                // A wall-clock jump must not erase progress or a rejected ticket.
                let alive = |lease_id: &str| upload_pending(&store, lease_id).unwrap_or(true);
                chunks.sweep(alive);
                if let Some(expiry) = expiry {
                    expiry.sweep(alive);
                }
                // An incomplete list would make needed files look unused.
                let Ok(wanted) = needed_certificates(&store) else {
                    return Ok(());
                };
                if let Err(error) = vault.sweep(&wanted, SystemTime::now(), |sha| {
                    store.certificate_is_needed(sha)
                }) {
                    tracing::warn!(target: LOG_TARGET, kind = ?error.kind(), "cannot remove old attachments");
                }
                Ok(())
            })
            .await;
        tokio::select! {
            () = stopped(&mut shutdown) => return,
            () = tokio::time::sleep(SWEEP_INTERVAL) => {}
        }
    }
}

/// Periodically evict stale P2P peer IP entries from memory so disconnected volunteers'
/// addresses are not retained for up to an hour (D37 §4 / Audit MEDIUM #7).
pub(super) async fn evict_p2p_peers(p2p: Arc<P2pDirectory>, mut shutdown: watch::Receiver<bool>) {
    loop {
        tokio::select! {
            () = stopped(&mut shutdown) => return,
            () = tokio::time::sleep(P2P_EVICT_INTERVAL) => {}
        }
        p2p.evict_stale(now_ms());
    }
}

/// Certificates the center has not decided on.
pub(super) fn needed_certificates(store: &Store) -> Result<HashSet<String>, StoreError> {
    const PAGE: u32 = if cfg!(test) { 2 } else { 1_000 };
    let mut wanted = HashSet::new();
    let mut last: Option<String> = None;
    loop {
        let page = store.pending_verifications(last.as_deref(), PAGE)?;
        let Some(end) = page.last() else {
            return Ok(wanted);
        };
        last = Some(end.lease.lease_id.clone());
        wanted.extend(page.into_iter().filter_map(|p| p.kproof_sha256));
    }
}
