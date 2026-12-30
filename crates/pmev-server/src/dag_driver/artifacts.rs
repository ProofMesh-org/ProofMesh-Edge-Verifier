//! Persist and load module artifacts, dispatch bundles and review inputs.

mod bundle;
mod persist;
mod review;

use super::files::{read_regular, safe_segment, sha256_hex};
use super::{
    dispatch, transitive_upstream_modules, DagDriver, DagDriverError, ModuleArtifactMeta,
    MAX_META_BYTES,
};
use pmev_scheduler::dag_l2::Plan;
use std::fs;
use std::path::PathBuf;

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
}
