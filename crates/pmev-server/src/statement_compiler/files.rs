use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use super::{install::resolved, WORK_PREFIX};

/// Creates the directory if needed and removes leftovers with `prefix`.
pub(crate) fn prepare_work_dir(work: &Path, prefix: &str) -> io::Result<PathBuf> {
    fs::create_dir_all(work)?;
    let work = resolved(work).map_err(io::Error::other)?;
    for entry in fs::read_dir(&work)? {
        let entry = entry?;
        let ours = entry
            .file_name()
            .to_str()
            .is_some_and(|name| name.starts_with(prefix));
        if ours && entry.file_type()?.is_dir() {
            fs::remove_dir_all(entry.path())?;
        }
    }
    Ok(work)
}

/// Creates the directory if needed and removes leftovers of this module.
pub(super) fn prepare_work(work: &Path) -> io::Result<PathBuf> {
    prepare_work_dir(work, WORK_PREFIX)
}

/// Reads a file that sandboxed code wrote. Links, special and oversized files are refused.
pub(super) fn read_regular(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    // Elsewhere there is no O_NOFOLLOW, so look at the entry itself first.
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

/// Opens a sandbox-written file with `O_NOFOLLOW` / regular-file checks, streams at most `limit`
/// non-empty bytes into `tmp`, makes it read-only, fsyncs it, and atomically renames `tmp -> dst`.
pub(super) fn copy_regular_atomic_readonly(
    src: &Path,
    tmp: &Path,
    dst: &Path,
    limit: u64,
) -> io::Result<()> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(not(unix))]
    if !fs::symlink_metadata(src)?.is_file() {
        return Err(io::Error::other("not a regular file"));
    }
    let src_file = options.open(src)?;
    if !src_file.metadata()?.is_file() {
        return Err(io::Error::other("not a regular file"));
    }

    let _ = fs::remove_file(tmp);
    let write_res: io::Result<()> = (|| {
        let mut dst_file = OpenOptions::new().write(true).create_new(true).open(tmp)?;
        let copied = io::copy(&mut src_file.take(limit.saturating_add(1)), &mut dst_file)?;
        if copied == 0 || copied > limit {
            return Err(io::Error::other("header snapshot file size out of bounds"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            dst_file.set_permissions(fs::Permissions::from_mode(0o444))?;
        }
        dst_file.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(tmp);
        return Err(err);
    }
    if let Err(err) = fs::rename(tmp, dst) {
        let _ = fs::remove_file(tmp);
        return Err(err);
    }
    Ok(())
}
