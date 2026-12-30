//! Background refresh of the scheduler's in-memory custody references.

use super::{
    hash_of, Duration, FetchError, Ordering, ReferenceLoad, Scheduler, LOG_TARGET,
    REFERENCES_PER_PACK,
};
use crate::edge_api::PackIndex;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use tokio::sync::watch;

const REFERENCE_INTERVAL: Duration = Duration::from_secs(600);

impl Scheduler {
    /// Keep the references of all packs filled and changing until shutdown.
    pub(crate) async fn keep_references(
        self: Arc<Self>,
        index: Arc<PackIndex>,
        mut shutdown: watch::Receiver<bool>,
    ) {
        let Some(refs) = &self.references else { return };
        let mut periodic = true;
        let mut next = tokio::time::Instant::now() + REFERENCE_INTERVAL;
        let cancel = Arc::new(AtomicBool::new(false));
        loop {
            let (this, index, stop) = (self.clone(), index.clone(), cancel.clone());
            let mut work = tokio::task::spawn_blocking(move || {
                this.refresh_references(&index, stop, periodic)
            });
            tokio::select! {
                () = crate::http_util::stopped(&mut shutdown) => {
                    cancel.store(true, Ordering::Relaxed);
                    // Scheduler owns a Store. A detached refresh would keep
                    // SQLite locked even after graceful shutdown has finished.
                    let _ = work.await;
                    return;
                }
                _ = &mut work => {}
            }
            periodic = tokio::select! {
                () = crate::http_util::stopped(&mut shutdown) => return,
                () = tokio::time::sleep_until(next) => {next=tokio::time::Instant::now()+REFERENCE_INTERVAL;true},
                () = refs.wake.notified()=>false,
            };
        }
    }

    fn refresh_references(&self, index: &PackIndex, cancel: Arc<AtomicBool>, periodic: bool) {
        let Some(references) = &self.references else {
            return;
        };
        let fetcher = index.fetcher().with_cancel(cancel.clone());
        // Rotate the first pack on periodic passes, including after a
        // deferred admission. Low-water wakeups do not reset the cursor.
        let start = if periodic {
            references.next_start(self.packs.len())
        } else {
            0
        };
        for pack in self.packs[start..].iter().chain(&self.packs[..start]) {
            if cancel.load(Ordering::Relaxed) {
                break;
            }
            let Some(manifest) = index.manifest(&pack.bao_root) else {
                if let Some(root) = hash_of(&pack.bao_root) {
                    references.retire(root);
                }
                continue;
            };
            let root = *manifest.lcas_root.as_bytes();
            let mut held = references.count(root);
            for _ in 0..if periodic {
                REFERENCES_PER_PACK.saturating_sub(held).max(1)
            } else {
                held
            } {
                if cancel.load(Ordering::Relaxed) || (!periodic && !references.needs_refresh(root))
                {
                    break;
                }
                let Some(pack) = index.for_read(pack) else {
                    references.retire(root);
                    tracing::warn!(target: LOG_TARGET, pack = %pack.pack_id, "cannot authorize custody read");
                    break;
                };
                match self.load_reference(&fetcher, &pack, &manifest) {
                    Ok(ReferenceLoad::Installed) => {
                        let current = references.count(root);
                        // Once at the effective sample capacity a rotation
                        // does not grow coverage. Move on to the next pack.
                        if periodic && current <= held {
                            break;
                        }
                        held = current;
                    }
                    Ok(ReferenceLoad::Skipped | ReferenceLoad::Deferred) => break,
                    Err(error) => {
                        if matches!(
                            error,
                            FetchError::Status {
                                status: 401 | 403,
                                ..
                            }
                        ) {
                            references.retire(root);
                        }
                        tracing::warn!(target: LOG_TARGET, kind = ?error.kind(), pack = %pack.pack_id, "no custody reference");
                        break;
                    }
                }
            }
        }
    }
}
