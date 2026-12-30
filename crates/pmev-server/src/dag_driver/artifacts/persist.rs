//! Persist compiled definitions, sealed proofs and root proof artifacts.

use crate::dag_driver::files::{
    ensure_dir_no_symlink, sha256_hex, validate_rel_path, write_atomic, write_atomic_nested,
};
use crate::dag_driver::{
    dispatch, CompiledModule, CompiledSeal, DagDriver, DagDriverError, ModuleArtifactMeta,
};
use pmev_scheduler::dag_l2::Role;
use std::collections::BTreeMap;
use std::path::PathBuf;

impl DagDriver {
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

    pub(in crate::dag_driver) fn persist_definition_artifact(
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

    pub(in crate::dag_driver) fn persist_proof_seal_artifact(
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

    pub(in crate::dag_driver) fn persist_root_proof_artifact(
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
}
