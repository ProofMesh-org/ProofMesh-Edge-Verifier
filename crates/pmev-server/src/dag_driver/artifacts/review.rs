//! Reconstruct closure review inputs from the dispatched order and verified artifacts.

use crate::dag_driver::files::read_verified_kproof;
use crate::dag_driver::{
    dispatch, signature_constant_name, transitive_upstream_modules, ClosureReviewRequest,
    DagDriver, DagDriverError, UpstreamDefinition, UpstreamProof,
};
use crate::edge_api::certificate_dir;
use pmev_contract::pm_v1::LeanPayload;
use pmev_scheduler::dag_l2::{module_payload, Module, Order, Plan, Progress, Role};
use std::collections::BTreeMap;
use std::fs;

impl DagDriver {
    #[allow(clippy::too_many_arguments)]
    pub(in crate::dag_driver) fn build_closure_review_request(
        &self,
        request_id: &str,
        parent: &LeanPayload,
        plan: &Plan,
        module: &Module,
        order: &Order,
        progress: &Progress,
        worker_id: &str,
        submitted_kproof_sha256: &str,
    ) -> Result<ClosureReviewRequest, DagDriverError> {
        let raw_source =
            self.store
                .dag_source(&self.config.lane_id, request_id, &module.source_sha256)?;
        let Some(mod_payload) = module_payload(plan, parent, order, &raw_source) else {
            return Err(DagDriverError::CorruptArtifact(format!(
                "cannot reconstruct payload for {}",
                module.module_name
            )));
        };
        let expected_upstream_theorems: BTreeMap<String, String> = progress
            .assumptions(plan, &module.module_name)
            .ok_or_else(|| {
                DagDriverError::CorruptArtifact(format!(
                    "upstream assumptions unavailable for {}",
                    module.module_name
                ))
            })?
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect();

        let mut upstream_definitions = Vec::new();
        let mut upstream_proofs = Vec::new();
        let mut upstream_olean_dirs = Vec::new();
        for upstream in transitive_upstream_modules(plan, &module.module_name) {
            let dir = self.module_dir(request_id, &upstream.module_name)?;
            let meta = self.load_module_meta(request_id, &upstream.module_name)?;
            // The driver may have restarted since dispatch. A local file and its
            // metadata can agree with each other but belong to a different order.
            let artifact = match upstream.role {
                Role::Definitions => Some(&meta.raw_kproof_sha256),
                Role::Proof => meta.seal_kproof_sha256.as_ref(),
            };
            if meta.role != upstream.role
                || artifact != Some(&meta.artifact_sha256)
                || order.dependencies.get(&upstream.module_name) != Some(&meta.artifact_sha256)
            {
                return Err(DagDriverError::CorruptArtifact(format!(
                    "upstream revision mismatch for {}",
                    upstream.module_name
                )));
            }
            dispatch::verify_tree(&dir.join("olean"), &meta)?;
            let raw_kproof_bytes =
                read_verified_kproof(&dir.join("raw.kproof"), &meta.raw_kproof_sha256)
                    .map_err(DagDriverError::CorruptArtifact)?;
            let olean_dir = dir.join("olean");
            let olean_meta = fs::symlink_metadata(&olean_dir).map_err(|err| {
                DagDriverError::Io(
                    format!("inspect olean dir of {}", upstream.module_name),
                    err,
                )
            })?;
            if !olean_meta.is_dir() {
                return Err(DagDriverError::CorruptArtifact(format!(
                    "upstream olean dir of {} is not a directory",
                    upstream.module_name
                )));
            }
            upstream_olean_dirs.push(olean_dir);
            match upstream.role {
                Role::Definitions => {
                    upstream_definitions.push(UpstreamDefinition {
                        module_name: upstream.module_name.clone(),
                        deps: upstream.deps.clone(),
                        imports: upstream.imports.clone(),
                        raw_kproof_bytes,
                    });
                }
                Role::Proof => {
                    let seal_sha = meta.seal_kproof_sha256.ok_or_else(|| {
                        DagDriverError::CorruptArtifact(format!(
                            "upstream proof {} is missing seal_kproof_sha256",
                            upstream.module_name
                        ))
                    })?;
                    let seal_kproof_bytes =
                        read_verified_kproof(&dir.join("seal.kproof"), &seal_sha)
                            .map_err(DagDriverError::CorruptArtifact)?;
                    let theorems: Vec<String> = upstream
                        .signatures
                        .iter()
                        .filter_map(|sig| signature_constant_name(sig).map(str::to_owned))
                        .collect();
                    upstream_proofs.push(UpstreamProof {
                        module_name: upstream.module_name.clone(),
                        deps: upstream.deps.clone(),
                        imports: upstream.imports.clone(),
                        theorems,
                        raw_kproof_bytes,
                        seal_kproof_bytes,
                    });
                }
            }
        }

        Ok(ClosureReviewRequest {
            environment_id: self.config.environment_id.clone(),
            parent_request_id: request_id.to_owned(),
            module_name: module.module_name.clone(),
            module_payload: mod_payload,
            worker_id: worker_id.to_owned(),
            submitted_kproof_path: certificate_dir(&self.state_dir).join(submitted_kproof_sha256),
            submitted_kproof_sha256: submitted_kproof_sha256.to_owned(),
            direct_deps: module.deps.clone(),
            external_imports: module.imports.clone(),
            upstream_definitions,
            upstream_proofs,
            upstream_olean_dirs,
            expected_upstream_theorems,
        })
    }
}
