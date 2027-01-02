// @author 署名：406464 — 大肥鱼 @ DeepSeek Harness
//! Reconstruct a dispatch from immutable sources and the current D39 order.
//! The reverse index locates a parent without scanning all open DAGs.

use super::compiler::encode_source_module;
use super::files::{
    ensure_dir_no_symlink, read_regular, read_verified_kproof, sha256_hex, write_atomic,
};
use super::{
    generate_seal_source, module_relative_base, transitive_upstream_modules, DagDriver,
    DagDriverError, DispatchBundle, ModuleArtifactMeta, MAX_META_BYTES,
};

use pmev_contract::kproof_meta::MAX_KPROOF_BYTES;
use pmev_contract::pm_v1::{InternalJobState, LeanPayload};
use pmev_scheduler::dag_l2::{
    module_payload, Plan, Progress, Role, DAG_CAPABILITY, MODULE_CAPABILITY,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    parent: String,
    scope: Option<String>,
    bundle_sha256: String,
}

fn mismatch() -> DagDriverError {
    DagDriverError::CorruptArtifact("DAG dispatch does not match active order".into())
}

pub(super) fn digests(files: &BTreeMap<String, Vec<u8>>) -> BTreeMap<String, String> {
    files
        .iter()
        .map(|(name, bytes)| (name.clone(), blake3::hash(bytes).to_hex().to_string()))
        .collect()
}

/// Each artifact directory belongs to exactly one module. Check every path component,
/// including unlisted files (Lean will implicitly open private and server sidecars).
pub(super) fn verify_tree(root: &Path, meta: &ModuleArtifactMeta) -> Result<(), DagDriverError> {
    let stem = module_relative_base(&meta.module_name).map_err(|_| mismatch())?;
    let primary = format!("{stem}.olean");
    if meta.public_olean_blake3.is_none()
        || meta.olean_digests.get(&primary) != meta.public_olean_blake3.as_ref()
        || !meta.olean_digests.keys().eq(meta.olean_rel_paths.iter())
    {
        return Err(mismatch());
    }
    let mut dir = root.to_owned();
    let mut parts = stem.split('/').peekable();
    while let Some(part) = parts.next() {
        if !fs::symlink_metadata(&dir).is_ok_and(|m| m.is_dir()) {
            return Err(mismatch());
        }
        let entries = fs::read_dir(&dir).map_err(|_| mismatch())?;
        let mut count = 0;
        for entry in entries {
            let entry = entry.map_err(|_| mismatch())?;
            count += 1;
            if parts.peek().is_some() {
                if entry.file_name() != part || count > 1 {
                    return Err(mismatch());
                }
            } else {
                let file = entry.file_name().into_string().map_err(|_| mismatch())?;
                let suffix = file.strip_prefix(part).ok_or_else(mismatch)?;
                if !matches!(suffix, ".olean" | ".olean.private" | ".olean.server") {
                    return Err(mismatch());
                }
                let hash = meta
                    .olean_digests
                    .get(&format!("{stem}{suffix}"))
                    .ok_or_else(mismatch)?;
                let bytes =
                    read_regular(&entry.path(), MAX_KPROOF_BYTES).map_err(|_| mismatch())?;
                if blake3::hash(&bytes).to_hex().as_str() != hash {
                    return Err(mismatch());
                }
            }
        }
        if count == 0 || (parts.peek().is_none() && count != meta.olean_digests.len()) {
            return Err(mismatch());
        }
        dir.push(part);
    }
    Ok(())
}

impl DagDriver {
    /// Bind the whole operation before the first definition is compiled.
    /// A per-module binding alone cannot fence a restart between two orders.
    /// A pristine DAG (store revision 1) has no outputs to reinterpret.
    pub(super) fn check_order_scope(
        &self,
        payload: &LeanPayload,
        revision: u64,
        initialize: bool,
    ) -> Result<(), DagDriverError> {
        let Some(scope) = &self.config.dispatch_scope else {
            // Standalone compiler tests have no edge environment.
            return Ok(());
        };
        let root = self.artifact_dir(&payload.request.request_id)?;
        ensure_dir_no_symlink(&root)?;
        let path = root.join("order-scope.json");
        let expected = serde_json::to_vec(&(
            &payload.request.content_sha256,
            &self.config.environment_id,
            scope,
        ))
        .map_err(|_| mismatch())?;
        match fs::symlink_metadata(&path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound && revision == 1 => {
                if initialize {
                    write_atomic(&path, &expected)
                        .map_err(|err| DagDriverError::Io("write DAG order scope".into(), err))?;
                }
            }
            Ok(meta)
                if meta.is_file() && read_regular(&path, 4096).is_ok_and(|v| v == expected) => {}
            _ => {
                return Err(DagDriverError::Config(
                    "pending DAG changed toolchain or base packs",
                ))
            }
        }
        Ok(())
    }

    fn legacy_binding_path(&self, module_id: &str) -> PathBuf {
        self.lane_dir()
            .join("bindings")
            .join(sha256_hex(module_id.as_bytes()))
    }

    pub(super) fn bind_dispatch(
        &self,
        parent: &str,
        module_id: &str,
        bytes: &[u8],
    ) -> Result<(), DagDriverError> {
        if bytes.len() as u64 > MAX_META_BYTES {
            return Err(mismatch());
        }
        let binding = Binding {
            parent: parent.into(),
            scope: self.config.dispatch_scope.clone(),
            bundle_sha256: sha256_hex(bytes),
        };
        let encoded = serde_json::to_vec(&binding).map_err(|_| mismatch())?;
        self.store
            .bind_dag_module(self.lane_id(), parent, module_id, encoded)?;
        Ok(())
    }

    /// Called after lease authentication. A stale binding alone never authorizes a job.
    pub fn checked_dispatch(
        &self,
        payload: &LeanPayload,
        scope: &str,
    ) -> Result<DispatchBundle, DagDriverError> {
        let id = &payload.request.request_id;
        let lane = &self.config.lane_id;
        if payload.request.capability != MODULE_CAPABILITY
            || payload.request.environment_id != self.config.environment_id
            || self.config.dispatch_scope.as_deref() != Some(scope)
        {
            return Err(mismatch());
        }
        let binding: Binding = match self.store.dag_module_binding(lane, id)? {
            Some(bytes) => serde_json::from_slice(&bytes).map_err(|_| mismatch())?,
            None => {
                let bytes =
                    read_regular(&self.legacy_binding_path(id), 4096).map_err(|_| mismatch())?;
                let legacy: Binding = serde_json::from_slice(&bytes).map_err(|_| mismatch())?;
                if self.store.dag_generation(lane, &legacy.parent)?.is_some() {
                    return Err(mismatch());
                }
                legacy
            }
        };
        let parent = &binding.parent;
        // Check the unredacted row before comparing the worker payload.
        if !self.store.owns_dag_module(lane, parent, id)? {
            return Err(mismatch());
        }
        let bundle = self
            .load_dispatch_bundle(parent, id)?
            .ok_or_else(mismatch)?;
        let name = &bundle.module_name;
        if binding.scope != self.config.dispatch_scope
            || bundle.parent_request_id != *parent
            || payload.target_module.as_ref() != Some(name)
            || sha256_hex(&serde_json::to_vec(&bundle).map_err(|_| mismatch())?)
                != binding.bundle_sha256
        {
            return Err(mismatch());
        }
        let record = self.store.dag(lane, parent)?.ok_or_else(mismatch)?;
        if matches!(
            record.state,
            InternalJobState::Completed | InternalJobState::Exhausted
        ) || record.payload.request.capability != DAG_CAPABILITY
        {
            return Err(mismatch());
        }
        let plan = Plan::parse_stored(&record.payload.source).map_err(|_| mismatch())?;
        let progress = Progress::from_json(&plan, &record.progress).map_err(|_| mismatch())?;
        if progress.outcome(&plan).is_some()
            || !progress.running(&plan).contains(&name.as_str())
            || progress
                .started_at_ms()
                .is_some_and(|start| self.now() >= start.saturating_add(self.config.deadline_ms))
        {
            return Err(mismatch());
        }
        let order = progress.order(&plan, name).ok_or_else(mismatch)?;
        let target = plan.module(name).ok_or_else(mismatch)?;
        let raw = self.store.dag_source(lane, parent, &target.source_sha256)?;
        let mut expected =
            module_payload(&plan, &record.payload, &order, &raw).ok_or_else(mismatch)?;
        // Store::leased_payload strips this field after the scheduler has excluded the
        // submitter. Require the same redacted representation, including absence on wire.
        expected.submitter_member_id = None;
        if expected != *payload || order.dependencies.len() != bundle.source_modules.len() {
            return Err(mismatch());
        }
        let upstream = transitive_upstream_modules(&plan, name);
        if upstream.len() != bundle.source_modules.len() {
            return Err(mismatch());
        }
        for (module, sent) in upstream.into_iter().zip(&bundle.source_modules) {
            let key = &module.module_name;
            let meta = self.load_module_meta(parent, key)?;
            let dir = self.module_dir(parent, key)?;
            if meta.role != module.role
                || order.dependencies.get(key) != Some(&meta.artifact_sha256)
            {
                return Err(mismatch());
            }
            verify_tree(&dir.join("olean"), &meta)?;
            let (artifact, source) = match module.role {
                Role::Definitions => {
                    let raw = self.store.dag_source(lane, parent, &module.source_sha256)?;
                    ("raw.kproof", plan.assemble(key, &raw).ok_or_else(mismatch)?)
                }
                Role::Proof => (
                    "seal.kproof",
                    generate_seal_source(&module.imports, &module.deps, &module.signatures)
                        .map_err(|_| mismatch())?,
                ),
            };
            read_verified_kproof(&dir.join(artifact), &meta.artifact_sha256)
                .map_err(|_| mismatch())?;
            let digest = meta.public_olean_blake3.as_deref().ok_or_else(mismatch)?;
            if encode_source_module(key, &source, digest).map_err(|_| mismatch())? != *sent {
                return Err(mismatch());
            }
        }
        Ok(bundle)
    }
}

#[cfg(test)]
mod tests;
