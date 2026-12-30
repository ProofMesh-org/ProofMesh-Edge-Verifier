//! Retention detaches generations in SQLite. Filesystem removal is retryable
//! and must never prevent unrelated orders from recovering or making progress.

use super::{files::sha256_hex, DagDriver, DagDriverError, LOG_TARGET};
use pmev_contract::pm_v1::is_valid_sha256_hex;
use std::{fs, io, path::Path};

impl DagDriver {
    // Before generation tracking, pruning left no tombstone. Only the old
    // hash-only namespace can contain such orphans. New enqueues never use it.
    pub(super) fn clean_legacy_orphans(&self) -> Result<(), DagDriverError> {
        let owned: std::collections::HashSet<_> = self
            .store
            .legacy_dag_requests(self.lane_id())?
            .iter()
            .map(|id| sha256_hex(id.as_bytes()))
            .collect();
        let entries = match fs::read_dir(self.lane_dir()) {
            Ok(entries) => entries,
            Err(err) => {
                tracing::warn!(target: LOG_TARGET, %err, "cannot inspect legacy DAG directories");
                return Ok(());
            }
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(hash) = name.to_str().filter(|s| is_valid_sha256_hex(s)) else {
                continue;
            };
            if !owned.contains(hash) {
                if let Err(err) = remove_generation(&entry.path(), true) {
                    tracing::warn!(target: LOG_TARGET, %err, "cannot remove legacy DAG directory");
                }
            }
        }
        Ok(())
    }

    pub(super) fn clean_retired_dags(&self) -> Result<(), DagDriverError> {
        let mut after = 0;
        loop {
            let page = self.store.retired_dags(self.lane_id(), after, 64)?;
            for (generation, parent, legacy) in &page {
                after = *generation;
                let root = self.generation_dir(parent, (!legacy).then_some(*generation));
                match remove_generation(&root, *legacy) {
                    Ok(()) => self.store.forget_retired_dag(*generation)?,
                    Err(err) => tracing::warn!(target: LOG_TARGET, generation, %err,
                        "cannot remove retired DAG artifacts; will retry"),
                }
            }
            if page.len() < 64 {
                return Ok(());
            }
        }
    }
}

fn remove_generation(root: &Path, legacy: bool) -> io::Result<()> {
    let Some(lane) = root.parent() else {
        return Err(io::ErrorKind::InvalidInput.into());
    };
    if !directory_exists(root)? {
        return Ok(());
    }
    // Only pre-upgrade jobs wrote file bindings. Dispatch filenames carry
    // the same module hash. Remove bindings first so retries retain the index.
    if legacy {
        let bindings = lane.join("bindings");
        let dispatch = root.join("dispatch");
        if directory_exists(&bindings)? && directory_exists(&dispatch)? {
            for entry in fs::read_dir(dispatch)? {
                let name = entry?.file_name();
                if let Some(hash) = name
                    .to_str()
                    .and_then(|v| v.strip_suffix(".json"))
                    .filter(|v| is_valid_sha256_hex(v))
                {
                    match fs::remove_file(bindings.join(hash)) {
                        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
                        _ => {}
                    }
                }
            }
            #[cfg(unix)]
            fs::File::open(bindings)?.sync_all()?;
        }
    }
    fs::remove_dir_all(root)?;
    #[cfg(unix)]
    fs::File::open(lane)?.sync_all()?;
    Ok(())
}

fn directory_exists(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() => Ok(true),
        Ok(_) => Err(io::Error::other("expected a DAG directory")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}
