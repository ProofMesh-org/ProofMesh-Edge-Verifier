//! Read and write the source bundle for a dispatched module.

use crate::dag_driver::compiler::encode_source_module;
use crate::dag_driver::files::{ensure_dir_no_symlink, read_regular, sha256_hex, write_atomic};
use crate::dag_driver::{
    transitive_upstream_modules, DagDriver, DagDriverError, DispatchBundle, MAX_META_BYTES,
};
use pmev_scheduler::dag_l2::Plan;
use std::fs;

const MAX_EDGE_SOURCE_FILE_BYTES: u64 = 8 * 1024 * 1024;

impl DagDriver {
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

    pub(in crate::dag_driver) fn persist_dispatch_bundle(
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
}
