// @author 署名：406464 — 大肥鱼 @ DeepSeek Harness
//! Operator-only hot registration of self-contained, signed public extensions.
//! Independent of the static strategy-B catalog. No management endpoint or URL fetch.
//! A lease gets a complete immutable pack reference, never a mutable alias.

mod journal;
mod verification;

#[cfg(test)]
mod tests;

use super::{strategy_b, EdgeConfig, EdgeEnvironment, PackIndex};
use journal::{activate, read, Journal, LIMIT};
use pmev_cas::packfile::VerifiedManifest;
use pmev_contract::edge_v2::{PackRef, PrecompiledModule};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use verification::PublicScope;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Release {
    environment: String,
    pack: PackRef,
    signed_ltoc_b64: String,
}

struct Snapshot {
    pack: PackRef,
    manifest: VerifiedManifest,
    manifest_digest: blake3::Hash,
    trust_version: u64,
}

fn in_base(index: &PackIndex, env: &EdgeEnvironment, name: &str) -> bool {
    env.base_packs.iter().any(|base| {
        index
            .manifest(&base.bao_root)
            .is_some_and(|m| m.module(name).is_some())
    })
}

pub(super) struct Extensions {
    root: PathBuf,
    scope: PublicScope,
    active: Mutex<HashMap<String, Arc<Snapshot>>>,
    // Heartbeats must not wait for disk I/O, fsync or signature verification.
    pinned: Mutex<HashMap<String, (u64, Arc<Snapshot>)>>,
}

impl Extensions {
    pub(super) fn new(state_dir: &Path, config: &EdgeConfig) -> Self {
        Self::with_scope(
            state_dir,
            PublicScope::new(config.r2.as_ref(), config.environments.values()),
        )
    }

    fn with_scope(state_dir: &Path, scope: PublicScope) -> Self {
        Self {
            root: state_dir.join("edge/extensions"),
            scope,
            active: Mutex::default(),
            pinned: Mutex::default(),
        }
    }

    pub(super) fn renew(&self, id: &str, expires: u64) {
        let mut pins = self.pinned.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((until, _)) = pins.get_mut(id) {
            *until = (*until).max(expires);
        }
    }

    /// Called on the blocking read pool, never on the async executor.
    pub(super) fn plan(
        &self,
        index: Option<&PackIndex>,
        env: &EdgeEnvironment,
        payload: &pmev_contract::pm_v1::LeanPayload,
        lease: &pmev_store::JobLease,
        now: u64,
    ) -> Result<Option<strategy_b::ResolvedDependencies>, ()> {
        let id = &payload.request.environment_id;
        if lease.request_id != payload.request.request_id || lease.expires_at_ms <= now {
            return Err(());
        }
        let folder = self.root.join(hex::encode(id.as_bytes()));
        let mut active = self.active.lock().unwrap_or_else(PoisonError::into_inner);
        let existing = {
            let mut pins = self.pinned.lock().unwrap_or_else(PoisonError::into_inner);
            pins.retain(|_, (until, _)| *until > now);
            pins.get(&lease.lease_id)
                .map(|(_, snapshot)| snapshot.clone())
        };
        let snapshot = if let Some(pinned) = existing {
            pinned
        } else {
            match std::fs::symlink_metadata(&folder) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound && !active.contains_key(id) => {
                    return Ok(None)
                }
                Ok(m)
                    if m.is_dir()
                        && std::fs::symlink_metadata(&self.root).is_ok_and(|m| m.is_dir()) => {}
                _ => return Err(()),
            }
            let index = index.ok_or(())?;
            // A broken extension must not block a base-only job.
            if payload
                .required_modules
                .iter()
                .all(|name| in_base(index, env, name))
            {
                return Ok(None);
            }
            let snapshot = match activate(&folder, index, id, env, active.get(id), &self.scope) {
                Ok(snapshot) => snapshot,
                Err(()) => {
                    tracing::warn!("extension registration refused, retaining verified release");
                    match active.get(id) {
                        Some(snapshot) => snapshot.clone(),
                        None => {
                            let bytes =
                                read(&folder.join("active.json"), 2 * LIMIT + 4096)?.ok_or(())?;
                            let journal: Journal =
                                serde_json::from_slice(&bytes).map_err(|_| ())?;
                            journal.current.verify(index, id, env, &self.scope)?
                        }
                    }
                }
            };
            active.insert(id.clone(), snapshot.clone());
            snapshot
        };
        let index = index.ok_or(())?;
        if snapshot.trust_version != index.trust_root_version() {
            return Err(());
        }
        let mut used = false;
        for name in &payload.required_modules {
            if snapshot.manifest.module(name).is_some() {
                used = true;
            } else if !in_base(index, env, name) {
                return Err(());
            }
        }
        if !used {
            return Ok(None);
        }
        self.pinned
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(lease.lease_id.clone())
            .or_insert_with(|| (lease.expires_at_ms, snapshot.clone()));
        drop(active);
        // A signed extension is one closed release. No unsigned dependency list
        // or rows of a different release can change the files in this plan.
        let precompiled_modules = snapshot
            .manifest
            .modules
            .iter()
            .map(|m| PrecompiledModule {
                module: m.name.clone(),
                pack: snapshot.pack.clone(),
            })
            .collect();
        Ok(Some(strategy_b::ResolvedDependencies {
            precompiled_modules,
            ..Default::default()
        }))
    }
}
