//! Attachments of accepted results, named by the SHA-256 of their content.

mod sweep;
#[cfg(test)]
mod tests;

use super::upload::StoredPart;
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
#[cfg(windows)]
use std::time::SystemTime;

#[derive(Debug, Default)]
struct InflightState {
    active: HashMap<String, usize>,
    generation: u64,
}

#[derive(Debug, Clone)]
pub struct Vault {
    dir: PathBuf,
    inflight: Arc<Mutex<InflightState>>,
}

/// RAII guard pinning an uploaded certificate digest as in-flight between
/// [`Vault::keep_guarded`] and `store.submit`, preventing concurrent failed-submission
/// cleanup from deleting a file needed by another active upload.
pub(super) struct VaultHold {
    vault: Vault,
    sha256: String,
}

impl VaultHold {
    pub(super) fn into_sha256(self) -> String {
        let sha256 = self.sha256.clone();
        drop(self);
        sha256
    }
}

impl Drop for VaultHold {
    fn drop(&mut self) {
        let mut state = self
            .vault
            .inflight
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = state.active.get_mut(&self.sha256) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                state.active.remove(&self.sha256);
            }
        }
    }
}

impl Vault {
    pub fn open(dir: PathBuf) -> io::Result<Self> {
        fs::create_dir_all(&dir)?;
        Ok(Self {
            dir,
            inflight: Arc::new(Mutex::new(InflightState::default())),
        })
    }

    fn path(&self, sha256: &str) -> Option<PathBuf> {
        pmev_contract::pm_v1::is_valid_sha256_hex(sha256).then(|| self.dir.join(sha256))
    }

    /// Persist a verified attachment and hold an in-flight pin on `sha256` until the
    /// caller commits or discards it.
    pub(super) fn keep_guarded(&self, part: StoredPart, sha256: &str) -> io::Result<VaultHold> {
        if self.path(sha256).is_none() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let hold = {
            let mut state = self.inflight.lock().unwrap_or_else(PoisonError::into_inner);
            state.generation = state.generation.wrapping_add(1);
            *state.active.entry(sha256.to_owned()).or_default() += 1;
            VaultHold {
                vault: self.clone(),
                sha256: sha256.to_owned(),
            }
        };
        self.keep(part, sha256)?;
        Ok(hold)
    }

    /// Remove `sha256` during a sweep or after a failed submit when no concurrent upload
    /// holds it and `is_needed()` reports no unsettled lease referencing it.
    pub(super) fn remove_if_unused<E>(
        &self,
        sha256: &str,
        is_needed: impl FnOnce() -> Result<bool, E>,
    ) -> Result<bool, E> {
        let Some(path) = self.path(sha256) else {
            return Ok(false);
        };
        let gen_before = {
            let state = self.inflight.lock().unwrap_or_else(PoisonError::into_inner);
            if state.active.contains_key(sha256) {
                return Ok(false);
            }
            state.generation
        };
        if is_needed()? {
            return Ok(false);
        }
        let state = self.inflight.lock().unwrap_or_else(PoisonError::into_inner);
        if state.active.contains_key(sha256) || state.generation != gen_before {
            return Ok(false);
        }
        // A new keep_guarded must not pin and persist between the check and unlink.
        let removed = fs::remove_file(path).is_ok();
        drop(state);
        Ok(removed)
    }

    /// Keep a verified attachment. The digest was checked while receiving it.
    pub(super) fn keep(&self, part: StoredPart, sha256: &str) -> io::Result<()> {
        let path = self.path(sha256).ok_or(io::ErrorKind::InvalidInput)?;
        if let Err(failed) = part.file.persist(&path) {
            #[cfg(not(windows))]
            return Err(failed.error);
            // Windows may refuse replacement during another read. Reuse only
            // a regular file whose actual bytes equal this checked upload.
            #[cfg(windows)]
            {
                use sha2::{Digest, Sha256};
                use std::io::Read;
                let existing = open_checked(&path, true)?;
                let len = failed.file.as_file().metadata()?.len();
                if existing.metadata()?.len() != len {
                    return Err(failed.error);
                }
                let mut digest = Sha256::new();
                if io::copy(&mut (&existing).take(len.saturating_add(1)), &mut digest)? != len
                    || hex::encode(digest.finalize()) != sha256
                {
                    return Err(failed.error);
                }
                existing.set_modified(SystemTime::now())?;
            }
        }
        #[cfg(unix)]
        File::open(&self.dir)?.sync_all()?;
        Ok(())
    }

    /// Open an attachment for the central review. The bytes were written by this
    /// process, but the reader must hash what it checks again.
    pub fn read(&self, sha256: &str) -> io::Result<File> {
        let path = self.path(sha256).ok_or(io::ErrorKind::InvalidInput)?;
        open_regular(&path)
    }

    pub fn directory(&self) -> &Path {
        &self.dir
    }
}

/// Open a file for reading that is neither a link nor a device.
pub(super) fn open_regular(path: &Path) -> io::Result<File> {
    open_checked(path, false)
}

fn open_checked(path: &Path, _refresh_mtime: bool) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(0x0020_0000); // FILE_FLAG_OPEN_REPARSE_POINT
        if _refresh_mtime {
            // GENERIC_READ | FILE_WRITE_ATTRIBUTES, without allowing data writes.
            options.access_mode(0x8000_0000 | 0x0100);
        }
    }
    let file = options.open(path)?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if file.metadata()?.file_attributes() & 0x0400 != 0 {
            return Err(io::ErrorKind::InvalidData.into());
        }
    }
    if !file.metadata()?.is_file() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(file)
}
