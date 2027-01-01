//! CAS 目录布局、文件操作与启动扫描。

use std::fs;
#[cfg(unix)]
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

use blake3::Hash;

use super::StoreError;
use crate::packfile::open_no_follow;

pub(crate) fn hex_name(name: &str) -> Option<Hash> {
    let hash = Hash::from_hex(name).ok()?;
    // from_hex 也接受大写，正式名称只用小写。
    (hash.to_hex().as_str() == name).then_some(hash)
}

pub(super) fn relative_path(hash: &Hash) -> String {
    let hex = hash.to_hex();
    format!("{}/{}", &hex[..2], hex)
}

pub(crate) fn ensure_dir(path: &Path) -> Result<(), StoreError> {
    match fs::create_dir(path) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error.into()),
    }
    // 不跟随符号链接和联接。
    if fs::symlink_metadata(path)?.is_dir() {
        Ok(())
    } else {
        Err(StoreError::UnsafeLayout(path.to_owned()))
    }
}

#[cfg(unix)]
pub(crate) fn set_read_only(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o444))
}

#[cfg(not(unix))]
pub(crate) fn set_read_only(path: &Path) -> io::Result<()> {
    let mut permissions = fs::metadata(path)?.permissions();
    permissions.set_readonly(true);
    fs::set_permissions(path, permissions)
}

#[cfg(target_os = "linux")]
pub(crate) fn sync_dir(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;

    // O_DIRECTORY | O_NOFOLLOW 在打开时检查末级目录，架构范围同 packfile::open_no_follow。
    #[cfg(any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "riscv64",
        target_arch = "riscv32",
        target_arch = "s390x",
        target_arch = "loongarch64",
    ))]
    const FLAGS: i32 = 0o200_000 | 0o400_000;
    #[cfg(any(
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "powerpc",
        target_arch = "powerpc64",
    ))]
    const FLAGS: i32 = 0o40_000 | 0o100_000;

    File::options()
        .read(true)
        .custom_flags(FLAGS)
        .open(path)?
        .sync_all()?;
    #[cfg(test)]
    super::tests::DIR_SYNCS.with(|n| n.set(n.get() + 1));
    Ok(())
}

#[cfg(all(unix, not(target_os = "linux")))]
pub(crate) fn sync_dir(path: &Path) -> io::Result<()> {
    File::open(path)?.sync_all()
}

/// Windows 不能对目录句柄 fsync，改名由 NTFS 日志保证。
#[cfg(not(unix))]
pub(crate) fn sync_dir(_path: &Path) -> io::Result<()> {
    Ok(())
}

#[cfg(unix)]
pub(crate) fn has_other_links(metadata: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    metadata.nlink() > 1
}

#[cfg(not(unix))]
pub(crate) fn has_other_links(_metadata: &fs::Metadata) -> bool {
    false
}

/// 删除文件，文件本来就不存在也算成功。
pub(crate) fn remove(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        #[cfg(windows)]
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
            // 旧标准库或 FAT 卷不能直接删除只读文件。
            let mut permissions = fs::metadata(path)?.permissions();
            if !permissions.readonly() {
                return Err(error);
            }
            #[allow(clippy::permissions_set_readonly_false)]
            permissions.set_readonly(false);
            fs::set_permissions(path, permissions)?;
            fs::remove_file(path).inspect_err(|_| {
                // 文件正在使用，恢复只读位；恢复失败时下次打开会重新校验。
                let _ = set_read_only(path);
            })
        }
        result => result,
    }
}

pub(super) fn hash_file(path: &Path) -> io::Result<Hash> {
    hash_reader(open_no_follow(path, false)?)
}

pub(super) fn hash_reader(mut reader: impl Read) -> io::Result<Hash> {
    let mut hasher = blake3::Hasher::new();
    io::copy(&mut reader, &mut hasher)?;
    Ok(hasher.finalize())
}
