//! Bounded reads, verified proof bytes and atomic writes for DAG artifacts.

use super::DagDriverError;
#[cfg(unix)]
use std::fs::File;

use pmev_contract::kproof_meta::MAX_KPROOF_BYTES;
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, Path};
use std::sync::atomic::{AtomicU64, Ordering};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

pub(super) fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

pub(super) fn safe_segment(value: &str) -> String {
    let safe = (1..=64).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if safe {
        value.to_owned()
    } else {
        sha256_hex(value.as_bytes())
    }
}

pub(super) fn validate_rel_path(rel: &str) -> Result<(), DagDriverError> {
    let path = Path::new(rel);
    if path.is_absolute()
        || path.components().next().is_none()
        || !path.components().all(|c| matches!(c, Component::Normal(_)))
    {
        return Err(DagDriverError::CorruptArtifact(format!(
            "unsafe relative artifact path: {rel}"
        )));
    }
    Ok(())
}

pub(super) fn ensure_dir_no_symlink(dir: &Path) -> Result<(), DagDriverError> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(DagDriverError::CorruptArtifact(format!(
                    "refusing symlink or non-directory at {}",
                    dir.display()
                )));
            }
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            if let Some(parent) = dir.parent() {
                if !parent.as_os_str().is_empty() && fs::symlink_metadata(parent).is_err() {
                    ensure_dir_no_symlink(parent)?;
                }
            }
            let builder = fs::DirBuilder::new();
            #[cfg(unix)]
            let mut builder = builder;
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            match builder.create(dir) {
                Ok(()) => Ok(()),
                Err(create_err) if create_err.kind() == io::ErrorKind::AlreadyExists => {
                    let meta = fs::symlink_metadata(dir)
                        .map_err(|e| DagDriverError::Io(format!("inspect {}", dir.display()), e))?;
                    if meta.file_type().is_symlink() || !meta.is_dir() {
                        return Err(DagDriverError::CorruptArtifact(format!(
                            "refusing symlink or non-directory at {}",
                            dir.display()
                        )));
                    }
                    Ok(())
                }
                Err(create_err) => Err(DagDriverError::Io(
                    format!("create directory {}", dir.display()),
                    create_err,
                )),
            }
        }
        Err(err) => Err(DagDriverError::Io(
            format!("inspect {}", dir.display()),
            err,
        )),
    }
}

pub(super) fn write_atomic_nested(base_dir: &Path, target: &Path, bytes: &[u8]) -> io::Result<()> {
    if let Some(parent) = target.parent() {
        let mut cursor = base_dir.to_path_buf();
        let rel = parent
            .strip_prefix(base_dir)
            .map_err(|_| io::Error::other("nested artifact escaped base directory"))?;
        for component in rel.components() {
            match component {
                Component::Normal(part) => {
                    cursor.push(part);
                    ensure_dir_no_symlink(&cursor).map_err(io::Error::other)?;
                }
                _ => return Err(io::Error::other("invalid nested artifact component")),
            }
        }
    }
    write_atomic(target, bytes)
}

/// Atomically writes `bytes` to `target` via a same-directory temp file + `sync_all` + `rename`,
/// refusing symlinks on Unix (`O_NOFOLLOW | O_NONBLOCK`) and non-Unix.
pub(super) fn write_atomic(target: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = target
        .parent()
        .ok_or_else(|| io::Error::other("artifact path has no parent directory"))?;
    let name = target
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| io::Error::other("artifact path has invalid filename"))?;
    if let Ok(meta) = fs::symlink_metadata(target) {
        if meta.file_type().is_symlink() || meta.is_dir() {
            return Err(io::Error::other(
                "refusing to overwrite symlink or directory",
            ));
        }
    }
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".{name}.{}.{seq}.tmp", std::process::id()));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let mut file = options.open(&tmp)?;
    let write_res = file.write_all(bytes).and_then(|()| file.sync_all());
    drop(file);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp, target) {
        // On Windows, `rename` may fail if another reader holds the destination open and
        // it already has identical bytes; otherwise propagate the error.
        let same = cfg!(windows)
            && read_regular(target, (bytes.len() as u64).saturating_add(1))
                .is_ok_and(|existing| existing == bytes);
        let _ = fs::remove_file(&tmp);
        if !same {
            return Err(err);
        }
    }
    #[cfg(unix)]
    {
        if let Ok(dir_file) = File::open(parent) {
            let _ = dir_file.sync_all();
        }
    }
    Ok(())
}

/// Reads a regular file safely, refusing symlinks, special files, and oversized files.
pub(super) fn read_regular(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(not(unix))]
    if !fs::symlink_metadata(path)?.is_file() {
        return Err(io::Error::other("not a regular file"));
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("not a regular file"));
    }
    let mut bytes = Vec::new();
    file.take(limit.saturating_add(1)).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(io::Error::other("file is too large"));
    }
    Ok(bytes)
}

pub(super) fn read_verified_kproof(path: &Path, expected_sha256: &str) -> Result<Vec<u8>, String> {
    let bytes = read_regular(path, MAX_KPROOF_BYTES)
        .map_err(|err| format!("cannot read .kproof {}: {err}", path.display()))?;
    if sha256_hex(&bytes) != expected_sha256 {
        return Err("persisted .kproof digest mismatch".into());
    }
    Ok(bytes)
}
