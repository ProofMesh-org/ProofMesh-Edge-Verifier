//! Contents of the configured packs, among them the compressed file sizes.
//!
//! The only source is the signed `.ltoc` manifest of a pack, checked against the trust
//! root and against what the center announces to nodes. A manifest is bound to the Bao
//! root of its pack, so an entry never goes stale and is loaded once per process.

mod rotation;
mod trust;

use rotation::build_rotation_client;
pub(super) use trust::read_trust_root;
use trust::TrustState;

use super::assign::EdgeEnvironment;
use crate::metrics::Metrics;
use pmev_cas::packfile::{
    ExpectedPack, TrustRootLedger, TrustRootLedgerError, TrustStore, VerifiedManifest,
};
use pmev_cas::r2_fetcher::HttpFetcher;
use pmev_cas::Hash;
use pmev_contract::edge_v2::PackRef;
use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};

const LOG_TARGET: &str = module_path!();

pub struct PackIndex {
    trust: Mutex<TrustState>,
    r2: Option<super::PrivateR2>,
    fetcher: HttpFetcher,
    trust_root_base_url: Option<String>,
    rotation_http: Option<reqwest::Client>,
    metrics: Option<Arc<Metrics>>,
    /// By Bao root.
    known: Mutex<HashMap<String, Arc<VerifiedManifest>>>,
}

impl PackIndex {
    pub fn new(trust: TrustStore, fetcher: HttpFetcher) -> Self {
        Self {
            trust: Mutex::new(TrustState::InMemory(trust)),
            r2: None,
            fetcher,
            trust_root_base_url: None,
            rotation_http: None,
            metrics: None,
            known: Mutex::default(),
        }
    }

    /// Creates a pack index backed by [`TrustRootLedger`] when `trust_roots_dir` is set,
    /// strictly replaying persisted `v<N>.pmroot` files on startup (failing closed on
    /// corruption, symlinks, or version gaps) and optionally polling `trust_root_base_url`.
    pub fn with_rotation(
        trust: TrustStore,
        fetcher: HttpFetcher,
        trust_roots_dir: Option<PathBuf>,
        trust_root_base_url: Option<String>,
        metrics: Option<Arc<Metrics>>,
    ) -> Result<Self, TrustRootLedgerError> {
        let state = match trust_roots_dir {
            Some(dir) => TrustState::Persisted(TrustRootLedger::open(trust.root().clone(), dir)?),
            None => TrustState::InMemory(trust),
        };
        if let Some(metrics) = &metrics {
            metrics.set_trust_root_version(state.version());
        }
        let allow_loopback_http = trust_root_base_url
            .as_deref()
            .is_some_and(|url| url.starts_with("http://"));
        let rotation_http = trust_root_base_url
            .as_ref()
            .and_then(|_| build_rotation_client(allow_loopback_http).ok());
        Ok(Self {
            trust: Mutex::new(state),
            r2: None,
            fetcher,
            trust_root_base_url,
            rotation_http,
            metrics,
            known: Mutex::default(),
        })
    }

    /// Current active trust root version.
    pub fn trust_root_version(&self) -> u64 {
        self.trust
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .version()
    }

    /// Snapshot of the current trust store.
    pub fn trust_store(&self) -> TrustStore {
        self.trust
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .store()
            .clone()
    }

    pub fn polls_trust_root(&self) -> bool {
        self.trust_root_base_url.is_some()
    }

    /// `None` while the manifest is not loaded.
    pub fn manifest(&self, bao_root: &str) -> Option<Arc<VerifiedManifest>> {
        let known = self.known.lock().unwrap_or_else(PoisonError::into_inner);
        known.get(bao_root).cloned()
    }

    pub fn fetcher(&self) -> &HttpFetcher {
        &self.fetcher
    }

    pub(super) fn set_r2(&mut self, r2: Option<super::PrivateR2>) {
        self.r2 = r2;
    }

    /// Do not retain bearer URLs in the index. Mint a fresh grant for each
    /// manifest refresh and each custody read, including after a long outage.
    pub(crate) fn for_read<'a>(&self, pack: &'a PackRef) -> Option<std::borrow::Cow<'a, PackRef>> {
        if let Some(r2) = self.r2.as_ref().filter(|r2| r2.is_private(pack)) {
            let mut owned = pack.clone();
            r2.sign_pack(&mut owned).ok()?;
            Some(std::borrow::Cow::Owned(owned))
        } else {
            Some(std::borrow::Cow::Borrowed(pack))
        }
    }

    /// Poll trust root rotations (when configured), then load the manifests still missing
    /// and return how many manifests could not be loaded. Blocks on the network.
    pub fn refresh(&self, environments: &BTreeMap<String, EdgeEnvironment>) -> usize {
        if self.poll_trust_root() > 0 {
            // Audit MEDIUM #13: after O1 trust-root rotation (possible key revocation),
            // drop previously cached manifests so every pack is re-verified under the new root.
            self.known
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clear();
        }
        // Collect missing manifests (deduped by bao_root) and fetch them with bounded
        // concurrency (C=6, Pareto-optimal knee across 1-200ms WAN RTTs) instead of
        // 46 sequential WAN round-trips on server startup.
        let mut missing: Vec<(&PackRef, &str)> = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for environment in environments.values() {
            for pack in environment
                .base_packs
                .iter()
                .chain(&environment.extension_packs)
            {
                if self.manifest(&pack.bao_root).is_some()
                    || !seen.insert((pack.bao_root.as_str(), environment.toolchain.as_str()))
                {
                    continue;
                }
                missing.push((pack, environment.toolchain.as_str()));
            }
        }
        if missing.is_empty() {
            return 0;
        }
        const MAX_REFRESH_CONCURRENCY: usize = 6;
        let workers = missing.len().min(MAX_REFRESH_CONCURRENCY);
        let next = std::sync::atomic::AtomicUsize::new(0);
        let failed = std::sync::atomic::AtomicUsize::new(0);
        std::thread::scope(|scope| {
            for _ in 0..workers {
                scope.spawn(|| loop {
                    let idx = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let Some(&(pack, toolchain)) = missing.get(idx) else {
                        break;
                    };
                    match self.load(pack, toolchain) {
                        Some(manifest) => {
                            self.known
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner)
                                .insert(pack.bao_root.clone(), Arc::new(manifest));
                        }
                        None => {
                            failed.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        }
                    }
                });
            }
        });
        failed.load(std::sync::atomic::Ordering::Relaxed)
    }

    fn load(&self, pack: &PackRef, toolchain: &str) -> Option<VerifiedManifest> {
        let private = self.r2.as_ref().is_some_and(|r2| r2.is_private(pack));
        let pack = self.for_read(pack)?;
        let expected = ExpectedPack {
            pack_id: &pack.pack_id,
            bao_root: Hash::from_hex(&pack.bao_root).ok()?,
            lcas_len: pack.size,
            toolchain,
            modules: &[],
        };
        let trust = self.trust_store();
        let result = if private {
            self.fetcher.fetch_manifest_bounded(
                &pack.manifest_url,
                &trust,
                &expected,
                pack.manifest_size,
            )
        } else {
            self.fetcher
                .fetch_manifest(&pack.manifest_url, &trust, &expected)
        };
        match result {
            Ok(manifest) => Some(manifest),
            Err(error) => {
                tracing::warn!(pack = %pack.pack_id, kind = ?error.kind(), "cannot use a pack manifest");
                None
            }
        }
    }
}

#[cfg(test)]
mod tests;
