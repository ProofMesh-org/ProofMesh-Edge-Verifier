//! 校验和复用只读基座，合并每个任务的增量依赖。

use std::collections::{BTreeMap, BTreeSet, HashMap};
#[cfg(not(target_os = "linux"))]
use std::fs;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, PoisonError};

use pmev_cas::local_store::{LocalStore, ResolvedFile, StoreError};
use pmev_cas::packfile::TrustStore;
use pmev_cas::r2_fetcher::{is_presigned_pack, FetchError, HttpFetcher};
use pmev_cas::Hash;
use pmev_contract::edge_v2::{DependencyPlan, PackRef};

#[cfg(target_os = "linux")]
use super::base_integrity;
use super::{base_gate, CachedBaseView, FetchFailure, LeanEngine};
use crate::loop_runner::{JobControl, JobEngine};

const BASE_VIEW_PREFIX: &str = "base-";
/// Default to 1 active base view so a base-pack upgrade on 10-16 GiB edge nodes
/// never pins multiple 8 GiB sets simultaneously and deadlocks CAS capacity.
const MAX_CACHED_BASE_VIEWS: usize = 1;
/// Globally unique generation counter for base-view directory names (`base-<hex>-<gen>`),
/// preventing concurrent rebuilds from clobbering a directory still mounted by an active job.
static NEXT_BASE_VIEW_GEN: AtomicU64 = AtomicU64::new(1);

impl CachedBaseView {
    fn intact(&self, store: &LocalStore, control: &JobControl) -> Result<bool, FetchFailure> {
        for (root, expected) in &self.manifests {
            if control.cancelled() {
                return Err(FetchError::Cancelled.into());
            }
            if !store
                .cached_manifest(root)
                .is_some_and(|signed| blake3::hash(&signed) == *expected)
            {
                return Ok(false);
            }
        }
        #[cfg(target_os = "linux")]
        {
            match self
                .snapshot
                .intact(&self.workspace, &self._files, store, control)
            {
                Ok(valid) => Ok(valid),
                Err(_) if control.cancelled() => Err(FetchError::Cancelled.into()),
                Err(_) => Ok(false),
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            Ok(fs::symlink_metadata(self.workspace.lib_dir()).is_ok_and(|m| m.is_dir()))
        }
    }
}

impl LeanEngine {
    /// URLs can be renewed without invalidating verified content. A changed manifest
    /// byte limit or a switch between public and private inputs still requires a fresh check.
    fn pack_identity(pack: &PackRef) -> (&str, &str, u64, u32, bool, bool) {
        (
            &pack.pack_id,
            &pack.bao_root,
            pack.size,
            pack.manifest_size,
            pack.dictionary_url.is_some(),
            is_presigned_pack(pack),
        )
    }

    /// Computes a canonical cache key for `base_packs` bound to the active trust root
    /// version and toolchain so any trust-root rotation or pack change invalidates immediately.
    pub(super) fn base_view_key(
        trust_version: u64,
        toolchain: &str,
        base_packs: &[PackRef],
    ) -> Hash {
        let mut sorted: Vec<_> = base_packs.iter().map(Self::pack_identity).collect();
        sorted.sort_unstable();
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"pmev-base-view-v2\0");
        hasher.update(&trust_version.to_le_bytes());
        hasher.update(&(toolchain.len() as u64).to_le_bytes());
        hasher.update(toolchain.as_bytes());
        hasher.update(&(sorted.len() as u64).to_le_bytes());
        for (id, root, size, manifest_size, dictionary, private) in sorted {
            hasher.update(&(id.len() as u64).to_le_bytes());
            hasher.update(id.as_bytes());
            hasher.update(root.as_bytes());
            hasher.update(&size.to_le_bytes());
            hasher.update(&manifest_size.to_le_bytes());
            hasher.update(&[dictionary as u8, private as u8]);
        }
        hasher.finalize()
    }

    /// Purges cached base views built under any trust root older than `min_version`,
    /// dropping evicted `Arc<CachedBaseView>` outside the mutex so workspace unlink
    /// never blocks other threads.
    pub(super) fn purge_stale_base_views(&self, min_version: u64) {
        let mut dropped = Vec::new();
        {
            let mut guard = self
                .base_views
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            guard.retain(|_, view| {
                if view.trust_version < min_version {
                    dropped.push(Arc::clone(view));
                    false
                } else {
                    true
                }
            });
        }
        drop(dropped);
    }

    /// Evicts idle (`Arc::strong_count == 1`) cached base views and drops them outside
    /// the lock so their hard links and CAS pins are immediately released for reclamation.
    /// Returns `true` if at least one idle view was freed.
    pub(super) fn evict_idle_base_views(&self) -> bool {
        let mut dropped = Vec::new();
        {
            let mut guard = self
                .base_views
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            guard.retain(|_, view| {
                if Arc::strong_count(view) == 1 {
                    dropped.push(Arc::clone(view));
                    false
                } else {
                    true
                }
            });
        }
        let freed = !dropped.is_empty();
        drop(dropped);
        freed
    }

    /// Installs a whole pack, automatically evicting idle cached base views and retrying
    /// once on `StoreError::CapacityExceeded` (prevents permanent CAS pin deadlock during
    /// base-pack upgrades on 10-16 GiB edge nodes).
    pub(super) fn install_whole_pack_with_reclaim(
        &self,
        fetcher: &HttpFetcher,
        pack: &PackRef,
        toolchain: &str,
        trust: &TrustStore,
    ) -> Result<(Vec<pmev_cas::r2_fetcher::InstalledModule>, Hash), FetchError> {
        match fetcher.install_whole_pack_with_digest(pack, toolchain, trust, &self.store) {
            Err(FetchError::Store(StoreError::CapacityExceeded { .. }))
                if self.evict_idle_base_views() =>
            {
                let _ = self.store.shrink_to(0);
                fetcher.install_whole_pack_with_digest(pack, toolchain, trust, &self.store)
            }
            other => other,
        }
    }

    /// Returns or builds the persistent read-only `base_packs` hard-link view.
    /// Hardened invariants:
    /// - BUG 9-BV-1: unique monotonic directory name (`base-<hex>-<gen>`) + LRU idle-first
    ///   single-entry eviction (dropped outside lock); active jobs are never clobbered.
    /// - BUG 9-BV-2: re-verifies latest `trust_store_snapshot()` BEFORE caching/returning so
    ///   an O1 trust-root rotation during download can never cache or expose revoked keys.
    /// - BUG 9-BV-3: `MAX_CACHED_BASE_VIEWS = 1` + auto-evict-and-retry on `CapacityExceeded`.
    fn acquire_base_view(
        &self,
        base_packs: &[PackRef],
        toolchain: &str,
        control: &JobControl,
        base_fetcher: &HttpFetcher,
    ) -> Result<Option<Arc<CachedBaseView>>, FetchFailure> {
        if base_packs.is_empty() {
            return Ok(None);
        }
        for _attempt in 0..2 {
            let trust = self
                .trust_store_snapshot()
                .ok_or(FetchFailure::NoTrustRoot)?;
            let trust_version = trust.root().version();
            self.purge_stale_base_views(trust_version);

            let key = Self::base_view_key(trust_version, toolchain, base_packs);
            let access = self.base_gate.acquire(key, control, || {
                let view = self
                    .base_views
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .get(&key)
                    .cloned();
                let Some(view) = view else { return Ok(None) };
                if view.trust_version == trust_version && view.intact(&self.store, control)? {
                    return Ok(Some(view));
                }
                let mut views = self
                    .base_views
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                if views.get(&key).is_some_and(|item| Arc::ptr_eq(item, &view)) {
                    // The local Arc keeps directory teardown outside this lock.
                    views.remove(&key);
                }
                Ok(None)
            })?;
            if self.trust_root_version() != Some(trust_version) {
                continue;
            }
            let _building = match access {
                base_gate::Access::Hit(view) => {
                    let tick = self.base_view_tick.fetch_add(1, Ordering::Relaxed);
                    view.last_used.store(tick, Ordering::Relaxed);
                    return Ok(Some(view));
                }
                base_gate::Access::Build(permit) => permit,
            };

            // Cold build: single-pass `install_whole_pack` (1x verify instead of 3x).
            let mut files: Vec<ResolvedFile> = Vec::new();
            let mut manifests = Vec::with_capacity(base_packs.len());
            let mut modules = HashMap::with_capacity(base_packs.len());
            for pack in base_packs {
                let fetcher = match self.p2p.source_for(pack) {
                    Some(source) => base_fetcher.with_source(source),
                    None => base_fetcher.clone(),
                };
                let (installed, digest) =
                    self.install_whole_pack_with_reclaim(&fetcher, pack, toolchain, &trust)?;
                let root = Hash::from_hex(&pack.bao_root).map_err(|_| FetchFailure::Conflict)?;
                manifests.push((root, digest));
                let mut names = BTreeSet::new();
                for module in installed {
                    names.insert(module.name);
                    files.extend(module.files);
                }
                modules.insert(pack.pack_id.clone(), names);
                if self.p2p.is_enabled() && !is_presigned_pack(pack) {
                    if let Some(latest) = self.trust_store_snapshot() {
                        self.p2p.refresh_shared(latest);
                    }
                }
            }

            // O1 revocation guard (BUG 9-BV-2): confirm trust root did not rotate while
            // downloading/verifying the 46 base packs. If it rotated, discard and retry
            // under the newer trust root without caching or returning stale artifacts.
            let latest_version = self
                .trust_store_snapshot()
                .ok_or(FetchFailure::NoTrustRoot)?
                .root()
                .version();
            if latest_version != trust_version {
                self.purge_stale_base_views(latest_version);
                continue;
            }

            // Key by case-folded target path so case-insensitive filesystems (Windows/macOS)
            // also catch conflicting overlay or SourceBuild collisions.
            let mut file_hashes: HashMap<String, Hash> = HashMap::with_capacity(files.len());
            let mut unique = Vec::with_capacity(files.len());
            for file in files {
                let folded = file.target.to_ascii_lowercase();
                match file_hashes.insert(folded, file.file.hash()) {
                    None => unique.push(file),
                    Some(hash) if hash == file.file.hash() => {}
                    Some(_) => return Err(FetchFailure::Conflict),
                }
            }

            // Unique monotonic directory name (BUG 9-BV-1): never collides with or deletes
            // a directory still mounted by an in-flight sandbox job.
            let short = &key.to_hex()[..16];
            let generation = NEXT_BASE_VIEW_GEN.fetch_add(1, Ordering::Relaxed);
            let view_name = format!("{BASE_VIEW_PREFIX}{short}-{generation}");
            let mut workspace = self
                .assemble(&view_name, &unique)
                .map_err(|_| FetchFailure::Conflict)?;
            workspace.seal_library();
            if control.cancelled() {
                return Err(FetchError::Cancelled.into());
            }
            #[cfg(target_os = "linux")]
            let snapshot = base_integrity::Snapshot::capture(&workspace, &unique)
                .map_err(|_| FetchFailure::Conflict)?;
            if control.cancelled() {
                return Err(FetchError::Cancelled.into());
            }

            // Final O1 trust-root check immediately before publishing to cache.
            let commit_version = self
                .trust_store_snapshot()
                .ok_or(FetchFailure::NoTrustRoot)?
                .root()
                .version();
            if commit_version != trust_version {
                drop(workspace);
                self.purge_stale_base_views(commit_version);
                continue;
            }

            let tick = self.base_view_tick.fetch_add(1, Ordering::Relaxed);
            let candidate = Arc::new(CachedBaseView {
                key,
                workspace,
                _files: unique,
                manifests,
                modules,
                #[cfg(target_os = "linux")]
                snapshot,
                file_hashes,
                trust_version,
                last_used: AtomicU64::new(tick),
            });

            let mut dropped: Vec<Arc<CachedBaseView>> = Vec::new();
            let chosen = {
                let mut guard = self
                    .base_views
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                // Purge any views superseded by newer trust root version.
                guard.retain(|_, v| {
                    if v.trust_version < trust_version {
                        dropped.push(Arc::clone(v));
                        false
                    } else {
                        true
                    }
                });
                // The per-key permit excludes a competing builder. Eviction
                // removes the cache reference only. Active jobs own their views.
                while guard.len() >= MAX_CACHED_BASE_VIEWS {
                    let victim = guard
                        .iter()
                        .min_by_key(|(_, v)| {
                            (
                                Arc::strong_count(v) > 1,
                                v.last_used.load(Ordering::Relaxed),
                            )
                        })
                        .map(|(k, _)| *k);
                    let Some(victim) = victim else { break };
                    if let Some(old) = guard.remove(&victim) {
                        dropped.push(old);
                    }
                }
                if let Some(old) = guard.insert(key, Arc::clone(&candidate)) {
                    dropped.push(old);
                }
                candidate
            };
            drop(dropped);
            if self.trust_root_version() != Some(trust_version) {
                continue;
            }
            return Ok(Some(chosen));
        }
        Err(FetchFailure::Conflict)
    }

    /// 取齐计划中的全部预编译文件，返回时每个文件都已校验并固定。
    /// `base_packs` 走持久化只读 `BaseViewCache`；本方法仅返回需写入每任务覆盖层的增量文件。
    pub(super) fn fetch_overlay(
        &self,
        plan: &DependencyPlan,
        toolchain: &str,
        control: &JobControl,
    ) -> Result<(Option<Arc<CachedBaseView>>, Vec<ResolvedFile>), FetchFailure> {
        if plan.base_packs.is_empty() && plan.precompiled_modules.is_empty() {
            return Ok((None, Vec::new()));
        }
        let mut base_by_id: HashMap<&str, &PackRef> = HashMap::with_capacity(plan.base_packs.len());
        let mut unique_base_packs: Vec<PackRef> = Vec::with_capacity(plan.base_packs.len());
        for pack in &plan.base_packs {
            if let Some(prev) = base_by_id.get(pack.pack_id.as_str()) {
                if Self::pack_identity(prev) != Self::pack_identity(pack) {
                    return Err(FetchFailure::Conflict);
                }
                continue;
            }
            base_by_id.insert(pack.pack_id.as_str(), pack);
            unique_base_packs.push(pack.clone());
        }
        let mut extra_wanted: BTreeMap<&str, (&PackRef, BTreeSet<&str>)> = BTreeMap::new();
        for module in &plan.precompiled_modules {
            if let Some(base) = base_by_id.get(module.pack.pack_id.as_str()) {
                if Self::pack_identity(base) != Self::pack_identity(&module.pack) {
                    return Err(FetchFailure::Conflict);
                }
                continue;
            }
            let entry = extra_wanted
                .entry(&module.pack.pack_id)
                .or_insert_with(|| (&module.pack, BTreeSet::new()));
            if Self::pack_identity(entry.0) != Self::pack_identity(&module.pack) {
                return Err(FetchFailure::Conflict);
            }
            entry.1.insert(&module.module);
        }
        let base_fetcher = self
            .fetcher
            .for_preparation(Arc::clone(control.cancel_flag()));
        let base_view =
            self.acquire_base_view(&unique_base_packs, toolchain, control, &base_fetcher)?;
        // An explicit request for a module from a full base still needs
        // membership in that pack, including on a warm cache hit.
        if let Some(base) = &base_view {
            for module in &plan.precompiled_modules {
                if base
                    .modules
                    .get(&module.pack.pack_id)
                    .is_some_and(|names| !names.contains(&module.module))
                {
                    return Err(FetchFailure::Conflict);
                }
            }
        }
        if extra_wanted.is_empty() {
            return Ok((base_view, Vec::new()));
        }
        let trust = self
            .trust_store_snapshot()
            .ok_or(FetchFailure::NoTrustRoot)?;
        let store = &self.store;
        let mut files: Vec<ResolvedFile> = Vec::new();
        for (pack, names) in extra_wanted.into_values() {
            let fetcher = match self.p2p.source_for(pack) {
                Some(source) => base_fetcher.with_source(source),
                None => base_fetcher.clone(),
            };
            let names: Vec<&str> = names.into_iter().collect();
            let installed = match fetcher.install_pack(pack, toolchain, &names, &trust, store) {
                Err(FetchError::Store(StoreError::CapacityExceeded { .. }))
                    if self.evict_idle_base_views() =>
                {
                    let _ = store.shrink_to(0);
                    fetcher.install_pack(pack, toolchain, &names, &trust, store)?
                }
                other => other?,
            };
            for module in installed {
                files.extend(module.files);
            }
            if self.p2p.is_enabled() && !is_presigned_pack(pack) {
                if let Some(latest) = self.trust_store_snapshot() {
                    self.p2p.refresh_shared(latest);
                }
            }
        }
        let mut seen: HashMap<String, Hash> = HashMap::new();
        let mut unique = Vec::with_capacity(files.len());
        for file in files {
            let folded = file.target.to_ascii_lowercase();
            if let Some(base) = &base_view {
                if let Some(base_hash) = base.file_hashes.get(&folded) {
                    if *base_hash != file.file.hash() {
                        return Err(FetchFailure::Conflict);
                    }
                    continue;
                }
            }
            match seen.insert(folded, file.file.hash()) {
                None => unique.push(file),
                Some(hash) if hash == file.file.hash() => {}
                Some(_) => return Err(FetchFailure::Conflict),
            }
        }
        Ok((base_view, unique))
    }
}
