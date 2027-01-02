//! 分组校验、断点续传与提交。

use std::fs::{self, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::PathBuf;

use super::filesystem::hash_reader;
use super::{
    has_other_links, remove, verification_stamp, Begin, LocalStore, Partial, PartialEntry, Pinned,
    StoreError,
};
use crate::bao_verify::{Outboard, VerifiedGroup, GROUP_LEN};
use crate::packfile::open_no_follow;

impl LocalStore {
    /// 开始或续传一个以 bao 根为键的大对象。磁盘上的前缀会重新校验，只保留完好的整组。
    pub fn begin_partial(&self, outboard: &Outboard) -> Result<Begin, StoreError> {
        let hash = outboard.root();
        let len = outboard.object_len();
        if let Some(pinned) = self.get_verified(&hash)? {
            if pinned.len() != len {
                return Err(StoreError::HashMismatch);
            }
            return Ok(Begin::Cached(pinned));
        }
        {
            let mut state = self.0.lock();
            // 上次检查后并发下载刚完成的对象已在入库时通过校验。
            if let Some(pinned) = self.pin(&mut state, &hash) {
                return Ok(Begin::Cached(pinned));
            }
            let on_disk = match state.partials.get_mut(&hash) {
                Some(partial) if partial.active => return Err(StoreError::Busy),
                Some(partial) => {
                    // 先标记为活动，下面腾空间时才不会把它自己删掉。
                    partial.active = true;
                    partial.len
                }
                None => 0,
            };
            state.used -= on_disk;
            if let Err(error) = self.0.reserve(&mut state, len) {
                state.used += on_disk;
                if let Some(partial) = state.partials.get_mut(&hash) {
                    partial.active = false;
                }
                return Err(error);
            }
            state
                .partials
                .insert(hash, PartialEntry { len, active: true });
        }
        let mut partial = Partial {
            store: self.clone(),
            hash,
            len,
            position: 0,
            file: None,
            done: false,
        };
        partial.resume(outboard)?;
        Ok(Begin::Partial(partial))
    }
}

impl std::fmt::Debug for Partial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Partial")
            .field("hash", &self.hash)
            .field("position", &self.position)
            .field("len", &self.len)
            .finish_non_exhaustive()
    }
}

impl Partial {
    pub(super) fn path(&self) -> PathBuf {
        self.store.0.partial_path(&self.hash)
    }

    fn resume(&mut self, outboard: &Outboard) -> Result<(), StoreError> {
        let path = self.path();
        // 只续用普通文件；链接或改名前崩溃留下的只读文件一律删掉重来。
        let reusable = fs::symlink_metadata(&path)
            .is_ok_and(|m| m.is_file() && !m.permissions().readonly() && !has_other_links(&m));
        let mut file = if reusable {
            open_no_follow(&path, true)?
        } else {
            remove(&path)?;
            OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .open(&path)?
        };
        if has_other_links(&file.metadata()?) {
            return Err(StoreError::UnsafeLayout(path));
        }
        let mut group = Vec::with_capacity(GROUP_LEN);
        while self.position < self.len {
            group.clear();
            (&mut file).take(GROUP_LEN as u64).read_to_end(&mut group)?;
            if outboard.verify_group(self.position, &group).is_err() {
                break;
            }
            self.position += group.len() as u64;
        }
        file.set_len(self.position)?;
        self.file = Some(file);
        Ok(())
    }

    /// 已校验并写入的字节数，也是下一次请求的起点。
    pub fn position(&self) -> u64 {
        self.position
    }

    pub fn append(&mut self, group: &VerifiedGroup<'_>) -> Result<(), StoreError> {
        if group.root() != self.hash {
            return Err(StoreError::WrongObject);
        }
        if group.offset() != self.position {
            return Err(StoreError::OutOfOrder {
                expected: self.position,
                got: group.offset(),
            });
        }
        let Some(file) = &mut self.file else {
            return Err(StoreError::Io(io::Error::other("partial file is closed")));
        };
        // 上次写入可能中途失败，每次都从已确认的位置写起。
        file.seek(SeekFrom::Start(self.position))?;
        file.write_all(group.data())?;
        self.position += group.data().len() as u64;
        Ok(())
    }

    /// 全部字节到齐后转为正式对象。
    pub fn commit(mut self) -> Result<Pinned, StoreError> {
        if self.position != self.len {
            return Err(StoreError::Incomplete {
                have: self.position,
                need: self.len,
            });
        }
        let path = self.path();
        let mut file = self
            .file
            .take()
            .ok_or_else(|| io::Error::other("partial file is closed"))?;
        // 续传期间，已校验的前缀可能损坏，或路径被换成了别的文件。
        let metadata = fs::symlink_metadata(&path)?;
        if !metadata.is_file() || has_other_links(&metadata) {
            return Err(StoreError::UnsafeLayout(path));
        }
        if verification_stamp(&metadata) != verification_stamp(&file.metadata()?) {
            return Err(StoreError::HashMismatch);
        }
        file.rewind()?;
        if hash_reader(&mut file)? != self.hash {
            return Err(StoreError::HashMismatch);
        }
        let store = self.store.clone();
        let (pinned, consumed) = store.writer().publish(self.hash, self.len, &path, file)?;
        let mut state = store.0.lock();
        state.partials.remove(&self.hash);
        if !consumed {
            state.used -= self.len;
        }
        drop(state);
        self.done = true;
        Ok(pinned)
    }
}

impl Drop for Partial {
    fn drop(&mut self) {
        if self.done {
            return;
        }
        if let Some(file) = self.file.take() {
            let _ = file.set_len(self.position);
        }
        let path = self.path();
        let mut state = self.store.0.lock();
        state.used -= self.len;
        if self.position == 0 && remove(&path).is_ok() {
            state.partials.remove(&self.hash);
            return;
        }
        let len = fs::symlink_metadata(&path).map_or(0, |m| m.len());
        state.used = state.used.saturating_add(len);
        state
            .partials
            .insert(self.hash, PartialEntry { len, active: false });
    }
}
