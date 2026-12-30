//! Reconcile configured module indexes with the store as signed manifests become available.

use super::{strategy_b, EdgeEnvironment, PackIndex, StrategyBIndexDoc, LOG_TARGET};
use pmev_store::Store;
use std::collections::{BTreeMap, HashSet};

pub(crate) fn sync_module_indexes(
    packs: &PackIndex,
    store: &Store,
    environments: &BTreeMap<String, EdgeEnvironment>,
    module_indexes: &[StrategyBIndexDoc],
    synced: &mut HashSet<(String, String)>,
    reconciled_envs: &mut HashSet<String>,
) -> (usize, usize) {
    let mut by_env: BTreeMap<&str, Vec<&StrategyBIndexDoc>> = BTreeMap::new();
    for doc in module_indexes {
        by_env
            .entry(doc.environment_id.as_str())
            .or_default()
            .push(doc);
    }

    let mut imported_now = 0usize;
    let mut pending = 0usize;

    for (env_id, docs) in by_env {
        let fallback_url = |pack_id: &str| -> Option<&str> {
            environments.get(env_id).and_then(|env| {
                env.base_packs
                    .iter()
                    .chain(&env.extension_packs)
                    .find(|p| p.pack_id == pack_id)
                    .map(|p| p.r2_url.as_str())
            })
        };

        let all_manifests_ready = docs
            .iter()
            .all(|doc| packs.manifest(&doc.bao_root_hash).is_some());

        if all_manifests_ready && !reconciled_envs.contains(env_id) {
            let mut env_modules = 0usize;
            let mut env_ok = true;
            for (idx, doc) in docs.iter().enumerate() {
                let Some(manifest) = packs.manifest(&doc.bao_root_hash) else {
                    env_ok = false;
                    pending += 1;
                    break;
                };
                match strategy_b::import_index_into_store(
                    store,
                    doc,
                    &manifest,
                    fallback_url(&doc.pack_id),
                    idx == 0,
                ) {
                    Ok(count) => {
                        env_modules += count;
                        synced.insert((doc.environment_id.clone(), doc.pack_id.clone()));
                        imported_now += 1;
                    }
                    Err(error) => {
                        tracing::warn!(target: LOG_TARGET,
                            environment = %doc.environment_id,
                            pack = %doc.pack_id,
                            %error,
                            "cannot import Strategy-B module index into store"
                        );
                        env_ok = false;
                        pending += 1;
                    }
                }
            }
            if env_ok {
                reconciled_envs.insert(env_id.to_owned());
                tracing::info!(target: LOG_TARGET,
                    environment = %env_id,
                    packs = docs.len(),
                    modules = env_modules,
                    "reconciled verified Strategy-B module indexes"
                );
            }
            continue;
        }

        for doc in docs {
            let key = (doc.environment_id.clone(), doc.pack_id.clone());
            if synced.contains(&key) {
                continue;
            }
            let Some(manifest) = packs.manifest(&doc.bao_root_hash) else {
                pending += 1;
                continue;
            };
            match strategy_b::import_index_into_store(
                store,
                doc,
                &manifest,
                fallback_url(&doc.pack_id),
                false,
            ) {
                Ok(count) => {
                    synced.insert(key);
                    imported_now += 1;
                    tracing::info!(target: LOG_TARGET,
                        environment = %doc.environment_id,
                        pack = %doc.pack_id,
                        modules = count,
                        "imported verified Strategy-B module index"
                    );
                }
                Err(error) => {
                    tracing::warn!(target: LOG_TARGET,
                        environment = %doc.environment_id,
                        pack = %doc.pack_id,
                        %error,
                        "cannot import Strategy-B module index into store"
                    );
                    pending += 1;
                }
            }
        }
    }

    (imported_now, pending)
}
