//! 体检只读本地普通文件。内核不支持 openat2 时不降级为按路径直接打开。

use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path};

use rustix::fs::{
    fstatfs, fstatvfs, openat, openat2, Mode, OFlags, ResolveFlags, ABS, PROC_SUPER_MAGIC,
};

fn denied() -> io::Error {
    io::ErrorKind::PermissionDenied.into()
}

fn pin(path: &Path, extra: OFlags) -> io::Result<File> {
    if !path.is_absolute() || path.components().any(|c| c == Component::ParentDir) {
        return Err(denied());
    }
    let flags = OFlags::PATH | OFlags::CLOEXEC;
    let root = openat2(
        ABS,
        "/",
        flags | OFlags::DIRECTORY,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS,
    )?;
    // Linux magic.h：ext、XFS、Btrfs、F2FS、tmpfs、overlayfs。未知根文件系统不探测。
    if !matches!(
        fstatfs(&root)?.f_type as u32,
        0xef53 | 0x5846_5342 | 0x9123_683e | 0xf2f5_2010 | 0x0102_1994 | 0x794c_7630
    ) {
        return Err(denied());
    }
    // 不跨挂载点（含单独挂载的本地目录），不跟随任意一级符号链接。
    let resolve = ResolveFlags::IN_ROOT | ResolveFlags::NO_XDEV | ResolveFlags::NO_SYMLINKS;
    Ok(openat2(&root, path, flags | extra, Mode::empty(), resolve)?.into())
}

pub(super) fn open_local(path: &Path) -> io::Result<File> {
    if path
        .file_name()
        .is_some_and(|name| name.as_encoded_bytes().eq_ignore_ascii_case(b"token"))
    {
        return Err(denied());
    }
    // O_PATH 先固定目标，不触发设备驱动的 open，也不等待 FIFO 的另一端。
    let pinned = pin(path, OFlags::empty())?;
    let before = pinned.metadata()?;
    if !before.is_file()
        || before.nlink() != 1
        || (before.uid() != 0 && before.uid() != rustix::process::geteuid().as_raw())
    {
        return Err(denied());
    }

    // 只跟随内核为该句柄创建的链接。原路径即使被替换，也不再解析。
    let file = reopen(&pinned).map_err(|_| denied())?;
    let after = file.metadata()?;
    if !after.is_file()
        || after.nlink() != 1
        || after.dev() != before.dev()
        || after.ino() != before.ino()
        || after.uid() != before.uid()
    {
        return Err(denied());
    }
    Ok(file)
}

fn reopen(pinned: &File) -> io::Result<File> {
    let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC;
    let procfs = openat2(
        ABS,
        "/proc",
        flags,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS,
    )?;
    if fstatfs(&procfs)?.f_type != PROC_SUPER_MAGIC {
        return Err(denied());
    }
    // 由 procfs 在自身 PID 命名空间内定位当前线程，不拼接外部命名空间的进程号。
    let dir = openat2(
        &procfs,
        "thread-self/fd",
        flags,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_XDEV | ResolveFlags::NO_MAGICLINKS,
    )?;
    let read = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK | OFlags::NOCTTY;
    let fd = pinned.as_raw_fd().to_string();
    Ok(openat(&dir, fd, read, Mode::empty())?.into())
}

pub(super) fn available_bytes(path: &Path) -> io::Result<u64> {
    let dir = pin(path, OFlags::DIRECTORY)?;
    let stat = fstatvfs(&dir)?;
    stat.f_bavail
        .checked_mul(stat.f_frsize)
        .filter(|_| stat.f_frsize != 0)
        .ok_or_else(|| io::ErrorKind::InvalidData.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::symlink;

    #[test]
    fn reads_only_the_pinned_file_and_existing_directory() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sample");
        assert!(available_bytes(&path).is_err());
        assert!(!path.exists());
        fs::write(&path, "original").unwrap();
        let pinned = pin(&path, OFlags::empty()).unwrap();
        fs::rename(&path, dir.path().join("moved")).unwrap();
        fs::write(&path, "replacement").unwrap();
        assert_eq!(
            io::read_to_string(reopen(&pinned).unwrap()).unwrap(),
            "original"
        );
        assert_eq!(
            io::read_to_string(open_local(&path).unwrap()).unwrap(),
            "replacement"
        );
        assert!(available_bytes(dir.path()).is_ok());
        assert!(available_bytes(&path).is_err());
        assert!(open_local(dir.path()).is_err());
    }

    #[test]
    fn rejects_links_fifo_and_untrusted_paths() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sample");
        fs::write(&path, "data").unwrap();
        let alias = dir.path().join("alias");
        symlink(&path, &alias).unwrap();
        assert!(open_local(&alias).is_err());
        let parent = dir.path().join("parent");
        symlink(dir.path(), &parent).unwrap();
        assert!(open_local(&parent.join("sample")).is_err());
        assert!(available_bytes(&parent).is_err());
        fs::hard_link(&path, dir.path().join("hard")).unwrap();
        assert!(open_local(&path).is_err());
        let fifo = dir.path().join("pipe");
        rustix::fs::mkfifoat(ABS, &fifo, Mode::RUSR | Mode::WUSR).unwrap();
        assert!(open_local(&fifo).is_err());
        let token = dir.path().join("token");
        fs::write(&token, "synthetic").unwrap();
        assert!(open_local(&token).is_err());
        assert!(open_local(Path::new("relative")).is_err());
        assert!(open_local(Path::new("/proc/version")).is_err());
    }
}
