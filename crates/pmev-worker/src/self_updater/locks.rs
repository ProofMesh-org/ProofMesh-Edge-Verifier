use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};

use super::files::create_private_dir;
use super::{io_err, Result, UpdateError};

// ---------------------------------------------------------------- 任务互斥

/// 任务与升级之间的跨进程互斥。锁由内核持有，进程崩溃后自动释放。
#[derive(Debug, Clone)]
pub struct ActivityGate {
    path: PathBuf,
}

/// 任务执行期间持有；存在任意一个守卫时不会替换程序。
#[derive(Debug)]
pub struct TaskGuard {
    pub(super) _lock: FileLock,
}

/// 持有的 flock。必须显式解锁：其他线程正在拉起的子进程在 `exec` 之前也持有这个描述符，
/// 只关闭文件的话，锁会多留一段时间，下一次加锁会误报占用。
#[derive(Debug)]
pub(super) struct FileLock(pub(super) File);

impl Drop for FileLock {
    fn drop(&mut self) {
        let _ = fs4::FileExt::unlock(&self.0);
    }
}

impl ActivityGate {
    pub fn new(state_dir: &Path) -> Result<Self> {
        create_private_dir(state_dir)?;
        Ok(Self {
            path: state_dir.join("activity.lock"),
        })
    }

    /// 返回 `None` 表示正在换版，此时不应领取任务。
    pub fn begin_task(&self) -> Result<Option<TaskGuard>> {
        let file = open_lock(&self.path)?;
        match fs4::FileExt::try_lock_shared(&file) {
            Ok(()) => Ok(Some(TaskGuard {
                _lock: FileLock(file),
            })),
            Err(fs4::TryLockError::WouldBlock) => Ok(None),
            Err(fs4::TryLockError::Error(e)) => Err(io_err("lock activity file")(e)),
        }
    }

    pub(super) fn exclusive(&self) -> Result<FileLock> {
        try_exclusive(&self.path, UpdateError::Busy)
    }
}

fn open_lock(path: &Path) -> Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
        .map_err(io_err("open lock file"))
}

pub(super) fn try_exclusive(path: &Path, busy: UpdateError) -> Result<FileLock> {
    let file = open_lock(path)?;
    match fs4::FileExt::try_lock(&file) {
        Ok(()) => Ok(FileLock(file)),
        Err(fs4::TryLockError::WouldBlock) => Err(busy),
        Err(fs4::TryLockError::Error(e)) => Err(io_err("lock update file")(e)),
    }
}
