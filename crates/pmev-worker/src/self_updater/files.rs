use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::path::Path;
use std::time::Duration;

use sha2::{Digest, Sha256};

use super::{io_err, Result};

// ---------------------------------------------------------------- 文件工具

pub(super) fn hash_file(path: &Path) -> Result<String> {
    let mut file = File::open(path).map_err(io_err("open executable"))?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0; 64 * 1024];
    loop {
        match file.read(&mut buffer).map_err(io_err("read executable"))? {
            0 => return Ok(hex::encode(hasher.finalize())),
            read => hasher.update(&buffer[..read]),
        }
    }
}

pub(super) fn create_private_dir(path: &Path) -> Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder
        .create(path)
        .map_err(io_err("create state directory"))
}

/// 备份当前程序并返回备份内容的哈希。
pub(super) fn copy_synced(from: &Path, to: &Path) -> Result<String> {
    fs::copy(from, to).map_err(io_err("back up executable"))?;
    OpenOptions::new()
        .write(true)
        .open(to)
        .and_then(|file| file.sync_all())
        .map_err(io_err("sync executable backup"))?;
    hash_file(to)
}

/// 用 `source` 替换 `target`。Unix 上是一次原子改名。
/// Windows 不能覆盖正在运行的 exe，但允许给它改名，所以退回到两步改名；第二步失败时恢复原状。
/// 只改名。成功后调用方必须单独同步父目录，不能把同步失败当作未替换。
pub(super) fn rename_executable(source: &Path, target: &Path, displaced: &Path) -> Result<()> {
    let direct = fs::rename(source, target);
    if !cfg!(windows) || direct.is_ok() {
        return direct.map_err(io_err("replace executable"));
    }
    let _ = fs::remove_file(displaced);
    rename_retrying(target, displaced)?;
    if let Err(e) = rename_retrying(source, target) {
        rename_retrying(displaced, target)?;
        return Err(e);
    }
    Ok(())
}

pub(super) fn remove_dir(path: &Path) -> Result<()> {
    match fs::remove_dir_all(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(io_err("remove old components")(e)),
        _ => Ok(()),
    }
}

/// 杀毒软件扫描新文件时会短暂占用，稍后重试。
pub(super) fn rename_retrying(from: &Path, to: &Path) -> Result<()> {
    let mut attempts = 0;
    loop {
        match fs::rename(from, to) {
            Err(_) if attempts < 20 => {
                attempts += 1;
                std::thread::sleep(Duration::from_millis(100));
            }
            result => return result.map_err(io_err("replace executable")),
        }
    }
}

pub(super) fn sync_parent(path: &Path) -> Result<()> {
    #[cfg(unix)]
    if let Some(parent) = path.parent() {
        File::open(parent)
            .and_then(|directory| directory.sync_all())
            .map_err(io_err("sync directory"))?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}
