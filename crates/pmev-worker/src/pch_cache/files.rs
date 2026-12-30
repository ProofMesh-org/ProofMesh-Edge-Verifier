use std::fs::{self, File};
use std::io::{self, Read};
use std::path::Path;

use pmev_cas::Hash;

pub(super) fn is_regular_non_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|meta| !meta.file_type().is_symlink() && meta.is_file())
}

#[cfg(unix)]
pub(super) fn open_regular_nofollow(path: &Path) -> io::Result<File> {
    use rustix::fs::OFlags;
    use std::os::unix::fs::OpenOptionsExt;
    let flags = OFlags::NOFOLLOW | OFlags::NONBLOCK;
    let file = File::options()
        .read(true)
        .custom_flags(flags.bits() as i32)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("path is not a regular file"));
    }
    Ok(file)
}

#[cfg(not(unix))]
pub(super) fn open_regular_nofollow(path: &Path) -> io::Result<File> {
    if !is_regular_non_symlink(path) {
        return Err(io::Error::other("path is not a regular non-symlink file"));
    }
    File::open(path)
}

pub(super) fn hash_regular_file(path: &Path, max_bytes: u64) -> io::Result<Hash> {
    let mut file = open_regular_nofollow(path)?;
    let len = file.metadata()?.len();
    if len > max_bytes {
        return Err(io::Error::other("file exceeds maximum allowed hash size"));
    }
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > max_bytes {
            return Err(io::Error::other("file grew beyond maximum allowed size"));
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize())
}

pub(super) fn copy_regular_nofollow(src: &Path, dst: &Path, max_bytes: u64) -> io::Result<u64> {
    let input = open_regular_nofollow(src)?;
    let meta = input.metadata()?;
    if meta.len() > max_bytes {
        return Err(io::Error::other("PCH artifact exceeds cache size budget"));
    }
    let mut dst_file = File::create_new(dst)?;
    let copied = io::copy(&mut input.take(max_bytes.saturating_add(1)), &mut dst_file)?;
    if copied > max_bytes {
        drop(dst_file);
        remove_cached_file(dst);
        return Err(io::Error::other(
            "PCH artifact grew beyond cache size budget",
        ));
    }
    dst_file.sync_all()?;
    Ok(copied)
}

pub(super) fn set_file_read_only(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o444))
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(())
    }
}

pub(super) fn remove_cached_file(path: &Path) {
    #[cfg(not(windows))]
    let _ = fs::remove_file(path);
    #[cfg(windows)]
    if fs::remove_file(path).is_err_and(|error| error.kind() == io::ErrorKind::PermissionDenied) {
        let Ok(meta) = fs::symlink_metadata(path) else {
            return;
        };
        let mut perms = meta.permissions();
        if meta.is_file() && perms.readonly() {
            // Windows uses a file attribute. Never change Unix mode bits here.
            #[allow(clippy::permissions_set_readonly_false)]
            perms.set_readonly(false);
            if fs::set_permissions(path, perms).is_ok() && fs::remove_file(path).is_err() {
                let _ = fs::set_permissions(path, meta.permissions());
            }
        }
    }
}

/// 启动时清理上次进程异常退出残留的 `*.tmp` 与不配对的 `.snap` / `.deps` 文件。
pub(super) fn clean_stale_files(root: &Path) -> io::Result<()> {
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        let path = entry.path();
        if entry.file_type()?.is_file() {
            // 本地缓存不跨进程持久化句柄映射，重启后统一清空旧快照文件，避免脏状态残留。
            remove_cached_file(&path);
        }
    }
    Ok(())
}
