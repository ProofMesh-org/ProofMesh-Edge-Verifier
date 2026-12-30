//! Persist and load module artifacts, dispatch bundles and review inputs.

use super::compiler::encode_source_module;
use super::files::{
    ensure_dir_no_symlink, read_regular, read_verified_kproof, safe_segment, sha256_hex,
    validate_rel_path, write_atomic, write_atomic_nested,
};
use super::{
    dispatch, signature_constant_name, transitive_upstream_modules, ClosureReviewRequest,
    CompiledModule, CompiledSeal, DagDriver, DagDriverError, DispatchBundle, ModuleArtifactMeta,
    UpstreamDefinition, UpstreamProof, MAX_META_BYTES,
};

use crate::edge_api::certificate_dir;
use pmev_contract::pm_v1::LeanPayload;
use pmev_scheduler::dag_l2::{module_payload, Module, Order, Plan, Progress, Role};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

const MAX_EDGE_SOURCE_FILE_BYTES: u64 = 8 * 1024 * 1024;

impl DagDriver {
    pub(super) fn lane_dir(&self) -> PathBuf {
        self.state_dir
            .join("dag")
            .join(safe_segment(self.lane_id()))
    }

    pub(super) fn generation_dir(&self, request_id: &str, generation: Option<u64>) -> PathBuf {
        let hash = sha256_hex(request_id.as_bytes());
        self.lane_dir().join(match generation {
            Some(id) => format!("{hash}-{id}"),
            None => hash,
        })
    }

    /// Inspect the current directory. Production I/O always uses the fallible
    /// lookup below and never falls back to legacy files on a database error.
    pub fn dag_dir(&self, request_id: &str) -> PathBuf {
        self.artifact_dir(request_id)
            .unwrap_or_else(|_| self.generation_dir(request_id, None))
    }

    pub(super) fn artifact_dir(&self, request_id: &str) -> Result<PathBuf, DagDriverError> {
        let generation = self.store.dag_generation(self.lane_id(), request_id)?;
        Ok(self.generation_dir(request_id, generation))
    }

    /// Loads the persisted edge dispatch bundle (`SourceModule` list) for a `lean4:dag-module`
    /// job, if present.
    pub fn load_dispatch_bundle(
        &self,
        parent_request_id: &str,
        module_request_id: &str,
    ) -> Result<Option<DispatchBundle>, DagDriverError> {
        let path = self
            .artifact_dir(parent_request_id)?
            .join("dispatch")
            .join(format!("{}.json", sha256_hex(module_request_id.as_bytes())));
        if fs::symlink_metadata(&path).is_err() {
            return Ok(None);
        }
        let bytes = read_regular(&path, MAX_META_BYTES)
            .map_err(|err| DagDriverError::Io("read dispatch bundle".into(), err))?;
        let bundle = serde_json::from_slice(&bytes)
            .map_err(|err| DagDriverError::CorruptArtifact(format!("dispatch bundle: {err}")))?;
        Ok(Some(bundle))
    }

    pub(super) fn module_dir(
        &self,
        request_id: &str,
        module_name: &str,
    ) -> Result<PathBuf, DagDriverError> {
        Ok(self
            .artifact_dir(request_id)?
            .join("modules")
            .join(sha256_hex(module_name.as_bytes())))
    }

    fn create_module_dir(
        &self,
        request_id: &str,
        module_name: &str,
    ) -> Result<PathBuf, DagDriverError> {
        let root = self.artifact_dir(request_id)?;
        let modules = root.join("modules");
        let dir = modules.join(sha256_hex(module_name.as_bytes()));
        ensure_dir_no_symlink(&root)?;
        ensure_dir_no_symlink(&modules)?;
        ensure_dir_no_symlink(&dir)?;
        Ok(dir)
    }

    pub(super) fn persist_definition_artifact(
        &self,
        request_id: &str,
        module_name: &str,
        artifact_sha256: &str,
        compiled: &CompiledModule,
    ) -> Result<(), DagDriverError> {
        let dir = self.create_module_dir(request_id, module_name)?;
        let olean_dir = dir.join("olean");
        ensure_dir_no_symlink(&olean_dir)?;

        let mut olean_rel_paths = Vec::with_capacity(compiled.olean_files.len());
        for (rel, bytes) in &compiled.olean_files {
            validate_rel_path(rel)?;
            let target = olean_dir.join(rel);
            write_atomic_nested(&olean_dir, &target, bytes)
                .map_err(|err| DagDriverError::Io(format!("write definition {rel}"), err))?;
            olean_rel_paths.push(rel.clone());
        }
        write_atomic(&dir.join("raw.kproof"), &compiled.raw_kproof_bytes)
            .map_err(|err| DagDriverError::Io("write definition raw.kproof".into(), err))?;
        write_atomic(
            &dir.join("edge_source.lean"),
            compiled.source_for_edge.as_bytes(),
        )
        .map_err(|err| DagDriverError::Io("write definition edge_source.lean".into(), err))?;

        let meta = ModuleArtifactMeta {
            module_name: module_name.to_owned(),
            role: Role::Definitions,
            artifact_sha256: artifact_sha256.to_owned(),
            public_olean_blake3: Some(compiled.public_olean_blake3.clone()),
            raw_kproof_sha256: sha256_hex(&compiled.raw_kproof_bytes),
            seal_kproof_sha256: None,
            olean_digests: dispatch::digests(&compiled.olean_files),
            olean_rel_paths,
        };
        let meta_bytes = serde_json::to_vec(&meta)
            .map_err(|err| DagDriverError::CorruptArtifact(err.to_string()))?;
        write_atomic(&dir.join("meta.json"), &meta_bytes)
            .map_err(|err| DagDriverError::Io("write definition meta.json".into(), err))?;
        Ok(())
    }

    pub(super) fn persist_proof_seal_artifact(
        &self,
        request_id: &str,
        module_name: &str,
        artifact_sha256: &str,
        raw_kproof_sha256: &str,
        raw_kproof_bytes: &[u8],
        seal: &CompiledSeal,
    ) -> Result<(), DagDriverError> {
        let dir = self.create_module_dir(request_id, module_name)?;
        let olean_dir = dir.join("olean");
        ensure_dir_no_symlink(&olean_dir)?;

        let mut olean_rel_paths = Vec::with_capacity(seal.olean_files.len());
        for (rel, bytes) in &seal.olean_files {
            validate_rel_path(rel)?;
            let target = olean_dir.join(rel);
            write_atomic_nested(&olean_dir, &target, bytes)
                .map_err(|err| DagDriverError::Io(format!("write seal {rel}"), err))?;
            olean_rel_paths.push(rel.clone());
        }
        write_atomic(&dir.join("raw.kproof"), raw_kproof_bytes)
            .map_err(|err| DagDriverError::Io("write proof raw.kproof".into(), err))?;
        write_atomic(&dir.join("seal.kproof"), &seal.seal_kproof_bytes)
            .map_err(|err| DagDriverError::Io("write proof seal.kproof".into(), err))?;
        write_atomic(&dir.join("edge_source.lean"), seal.seal_source.as_bytes())
            .map_err(|err| DagDriverError::Io("write seal edge_source.lean".into(), err))?;

        let meta = ModuleArtifactMeta {
            module_name: module_name.to_owned(),
            role: Role::Proof,
            artifact_sha256: artifact_sha256.to_owned(),
            public_olean_blake3: Some(seal.public_olean_blake3.clone()),
            raw_kproof_sha256: raw_kproof_sha256.to_owned(),
            seal_kproof_sha256: Some(sha256_hex(&seal.seal_kproof_bytes)),
            olean_digests: dispatch::digests(&seal.olean_files),
            olean_rel_paths,
        };
        let meta_bytes = serde_json::to_vec(&meta)
            .map_err(|err| DagDriverError::CorruptArtifact(err.to_string()))?;
        write_atomic(&dir.join("meta.json"), &meta_bytes)
            .map_err(|err| DagDriverError::Io("write proof meta.json".into(), err))?;
        Ok(())
    }

    pub(super) fn persist_root_proof_artifact(
        &self,
        request_id: &str,
        module_name: &str,
        closure_sha256: &str,
        raw_kproof_sha256: &str,
        raw_kproof_bytes: &[u8],
    ) -> Result<(), DagDriverError> {
        let dir = self.create_module_dir(request_id, module_name)?;

        write_atomic(&dir.join("raw.kproof"), raw_kproof_bytes)
            .map_err(|err| DagDriverError::Io("write root raw.kproof".into(), err))?;
        let meta = ModuleArtifactMeta {
            module_name: module_name.to_owned(),
            role: Role::Proof,
            artifact_sha256: closure_sha256.to_owned(),
            public_olean_blake3: None,
            raw_kproof_sha256: raw_kproof_sha256.to_owned(),
            seal_kproof_sha256: None,
            olean_rel_paths: Vec::new(),
            olean_digests: BTreeMap::new(),
        };
        let meta_bytes = serde_json::to_vec(&meta)
            .map_err(|err| DagDriverError::CorruptArtifact(err.to_string()))?;
        write_atomic(&dir.join("meta.json"), &meta_bytes)
            .map_err(|err| DagDriverError::Io("write root meta.json".into(), err))?;
        Ok(())
    }

    pub(super) fn load_module_meta(
        &self,
        request_id: &str,
        module_name: &str,
    ) -> Result<ModuleArtifactMeta, DagDriverError> {
        let path = self.module_dir(request_id, module_name)?.join("meta.json");
        let bytes = read_regular(&path, MAX_META_BYTES)
            .map_err(|err| DagDriverError::Io(format!("read meta.json of {module_name}"), err))?;
        let meta: ModuleArtifactMeta = serde_json::from_slice(&bytes).map_err(|err| {
            DagDriverError::CorruptArtifact(format!("meta.json of {module_name}: {err}"))
        })?;
        if meta.module_name != module_name {
            return Err(DagDriverError::CorruptArtifact(format!(
                "meta.json module mismatch for {module_name}"
            )));
        }
        Ok(meta)
    }

    pub(super) fn upstream_olean_dirs(
        &self,
        request_id: &str,
        plan: &Plan,
        module_name: &str,
    ) -> Result<Vec<PathBuf>, DagDriverError> {
        let mut dirs = Vec::new();
        for upstream in transitive_upstream_modules(plan, module_name) {
            let olean_dir = self
                .module_dir(request_id, &upstream.module_name)?
                .join("olean");
            let meta = fs::symlink_metadata(&olean_dir).map_err(|err| {
                DagDriverError::Io(
                    format!("inspect upstream olean dir for {}", upstream.module_name),
                    err,
                )
            })?;
            if !meta.is_dir() {
                return Err(DagDriverError::CorruptArtifact(format!(
                    "upstream olean dir for {} is not a regular directory",
                    upstream.module_name
                )));
            }
            let artifact = self.load_module_meta(request_id, &upstream.module_name)?;
            dispatch::verify_tree(&olean_dir, &artifact)?;
            dirs.push(olean_dir);
        }
        Ok(dirs)
    }

    pub(super) fn persist_dispatch_bundle(
        &self,
        request_id: &str,
        plan: &Plan,
        module_name: &str,
        module_request_id: &str,
    ) -> Result<(), DagDriverError> {
        let mut source_modules = Vec::new();
        for upstream in transitive_upstream_modules(plan, module_name) {
            let meta = self.load_module_meta(request_id, &upstream.module_name)?;
            let Some(blake3) = meta.public_olean_blake3 else {
                return Err(DagDriverError::CorruptArtifact(format!(
                    "upstream {} has no public_olean_blake3",
                    upstream.module_name
                )));
            };
            let source_path = self
                .module_dir(request_id, &upstream.module_name)?
                .join("edge_source.lean");
            let source_bytes =
                read_regular(&source_path, MAX_EDGE_SOURCE_FILE_BYTES).map_err(|err| {
                    DagDriverError::Io(
                        format!("read edge_source.lean for {}", upstream.module_name),
                        err,
                    )
                })?;
            let source = String::from_utf8(source_bytes).map_err(|_| {
                DagDriverError::CorruptArtifact(format!(
                    "edge_source.lean for {} is not UTF-8",
                    upstream.module_name
                ))
            })?;
            let sm = encode_source_module(&upstream.module_name, &source, &blake3)
                .map_err(DagDriverError::CorruptArtifact)?;
            source_modules.push(sm);
        }
        let bundle = DispatchBundle {
            parent_request_id: request_id.to_owned(),
            module_name: module_name.to_owned(),
            source_modules,
        };
        let root = self.artifact_dir(request_id)?;
        let dispatch_dir = root.join("dispatch");
        ensure_dir_no_symlink(&root)?;
        ensure_dir_no_symlink(&dispatch_dir)?;
        let bytes = serde_json::to_vec(&bundle)
            .map_err(|err| DagDriverError::CorruptArtifact(err.to_string()))?;
        let path = dispatch_dir.join(format!("{}.json", sha256_hex(module_request_id.as_bytes())));
        write_atomic(&path, &bytes)
            .map_err(|err| DagDriverError::Io("write dispatch bundle".into(), err))?;
        self.bind_dispatch(request_id, module_request_id, &bytes)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn build_closure_review_request(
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
