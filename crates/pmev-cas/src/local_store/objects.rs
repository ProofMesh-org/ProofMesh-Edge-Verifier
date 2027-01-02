//! 对象的固定、校验与原子发布。

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::sync::Arc;

use blake3::Hash;

use super::filesystem::hash_file;
#[cfg(target_os = "linux")]
use super::link_identity;
#[cfg(not(target_os = "linux"))]
use super::set_read_only;
use super::{
    ensure_dir, relative_path, remove, sync_dir, verification_stamp, FileStamp, Inner, LocalStore,
    Pinned, State, StoreError, TMP_DIR,
};
use crate::packfile::open_no_follow;

/// 失败时归还预留的空间。
struct Reservation<'a> {
    inner: &'a Inner,
    len: u64,
}

/// 每个解包线程在一批内复用。不缓存文件内容，每件仍先同步临时文件再改名。
/// 单件写入的临时 writer 在返回给调用方前即销毁。
pub(crate) struct ObjectWriter<'a> {
    store: &'a LocalStore,
    #[cfg(target_os = "linux")]
    pending: [u8; ObjectWriter::DIR_BATCH],
    #[cfg(target_os = "linux")]
    pending_len: usize,
}

#[cfg(target_os = "linux")]
impl ObjectWriter<'_> {
    pub(super) const DIR_BATCH: usize = 16;

    fn sync_dirs(&mut self) {
        if self.pending_len == 0 {
            return;
        }
        let mut directory = self.store.root().to_path_buf();
        for shard in &self.pending[..self.pending_len] {
            // 分片名即哈希的头两个十六进制位。每次改名尝试一次同步，
            // 单个目录打开或同步失败时仍处理余项，缺件由重新安装补齐。
            directory.push(format!("{shard:02x}"));
            let _ = sync_dir(&directory);
            directory.pop();
        }
        self.pending_len = 0;
    }
}

#[cfg(target_os = "linux")]
impl Drop for ObjectWriter<'_> {
    fn drop(&mut self) {
        // 批次正常结束、取消、提前返回或线程退栈都同步剩余改名。
        self.sync_dirs();
    }
}

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        if self.len != 0 {
            self.inner.lock().used -= self.len;
        }
    }
}

impl LocalStore {
    /// 固定并返回对象。文件丢失、长度不符或不再只读时移除该条目并返回 `None`。
    /// Linux 还要求设备、inode 和修改时间与扫描或发布时一致。
    pub fn get(&self, hash: &Hash) -> Option<Pinned> {
        self.pin_inner(&mut self.0.lock(), hash, true)
    }

    /// 与 [`Self::get`] 相同，但不刷新最近使用时间，免得远端的请求影响本机淘汰哪些对象。
    #[cfg(feature = "p2p")]
    pub(crate) fn peek(&self, hash: &Hash) -> Option<Pinned> {
        self.pin_inner(&mut self.0.lock(), hash, false)
    }

    pub(super) fn pin(&self, state: &mut State, hash: &Hash) -> Option<Pinned> {
        self.pin_inner(state, hash, true)
    }

    /// 核对正式路径，不改变固定计数或 LRU。旧句柄不得使后来重建的对象失效。
    fn checked_object(
        &self,
        state: &mut State,
        hash: &Hash,
        expected_generation: Option<u64>,
    ) -> Option<(FileStamp, u64)> {
        let object = state.objects.get(hash)?;
        let generation = object.generation;
        if expected_generation.is_some_and(|expected| expected != generation) {
            return None;
        }
        let stamp = object.stamp;
        let path = self.0.object_path(hash);
        if !fs::symlink_metadata(&path).is_ok_and(|m| stamp.matches(&m)) {
            state.forget(hash);
            // 分片目录本身被替换为链接时，不要沿着它删除别处的同名文件。
            let real_dir = |dir: &Path| fs::symlink_metadata(dir).is_ok_and(|m| m.is_dir());
            if real_dir(self.root()) && path.parent().is_some_and(real_dir) {
                let _ = remove(&path);
            }
            return None;
        }
        Some((stamp, generation))
    }

    fn pin_inner(&self, state: &mut State, hash: &Hash, touch_lru: bool) -> Option<Pinned> {
        let (stamp, generation) = self.checked_object(state, hash, None)?;
        let next_tick = if touch_lru { Some(state.touch()) } else { None };
        let old_use = {
            let object = state.objects.get_mut(hash)?;
            let old_use = object.last_use;
            if let Some(tick) = next_tick {
                object.last_use = tick;
            }
            object.pins += 1;
            old_use
        };
        if let Some(tick) = next_tick {
            state.lru_order.remove(&(old_use, *hash.as_bytes()));
            state.lru_order.insert((tick, *hash.as_bytes()));
        }
        Some(self.pinned(*hash, stamp, generation))
    }

    fn pinned(&self, hash: Hash, stamp: FileStamp, generation: u64) -> Pinned {
        Pinned {
            store: self.clone(),
            hash,
            stamp,
            generation,
        }
    }

    /// 核对哈希后原子落盘。对象已存在时直接返回它。
    pub fn put_bytes(&self, expected: Hash, data: &[u8]) -> Result<Pinned, StoreError> {
        self.writer().put_bytes(expected, data)
    }

    pub(crate) fn writer(&self) -> ObjectWriter<'_> {
        ObjectWriter {
            store: self,
            #[cfg(target_os = "linux")]
            pending: [0; ObjectWriter::DIR_BATCH],
            #[cfg(target_os = "linux")]
            pending_len: 0,
        }
    }

    /// Return a cached object, or copy a bounded input into the CAS. On a
    /// cache hit the reader is left untouched. On a miss recheck the exact
    /// bytes written before publishing, even if the caller hashed the input.
    pub fn get_or_put_reader(
        &self,
        expected: Hash,
        len: u64,
        mut input: impl Read,
    ) -> Result<Pinned, StoreError> {
        self.writer().get_or_insert(expected, len, |file| {
            let mut hash = blake3::Hasher::new();
            let mut buf = vec![0; 128 * 1024];
            while hash.count() < len {
                let n = (len - hash.count()).min(buf.len() as u64) as usize;
                input.read_exact(&mut buf[..n])?;
                hash.update(&buf[..n]);
                file.write_all(&buf[..n])?;
            }
            if input.read(&mut [0])? != 0 || hash.finalize() != expected {
                return Err(StoreError::HashMismatch);
            }
            Ok(())
        })
    }
}

impl ObjectWriter<'_> {
    pub(crate) fn put_bytes(&mut self, expected: Hash, data: &[u8]) -> Result<Pinned, StoreError> {
        if blake3::hash(data) != expected {
            return Err(StoreError::HashMismatch);
        }
        self.get_or_insert(expected, data.len() as u64, |file| {
            file.write_all(data)?;
            Ok(())
        })
    }

    fn get_or_insert(
        &mut self,
        expected: Hash,
        len: u64,
        write: impl FnOnce(&mut File) -> Result<(), StoreError>,
    ) -> Result<Pinned, StoreError> {
        let store = self.store;
        let inner = &*store.0;
        let serial = {
            let mut state = inner.lock();
            if let Some(pinned) = store.pin(&mut state, &expected) {
                drop(state);
                if pinned.len() != len {
                    return Err(StoreError::HashMismatch);
                }
                return Ok(pinned);
            }
            inner.reserve(&mut state, len)?;
            state.touch()
        };
        let mut reservation = Reservation { inner, len };
        let path = inner
            .root
            .join(TMP_DIR)
            .join(format!("{serial}-{}", expected.to_hex()));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)?;
        let written = (|| {
            write(&mut file)?;
            self.publish(expected, len, &path, file)
        })();
        match written {
            Ok((pinned, consumed)) => {
                if consumed {
                    reservation.len = 0;
                }
                Ok(pinned)
            }
            Err(error) => {
                let _ = remove(&path);
                Err(error)
            }
        }
    }

    /// 返回对象，以及调用方预留的空间是否已转给它；并发写入者抢先时后者为 false。
    pub(super) fn publish(
        &mut self,
        hash: Hash,
        len: u64,
        from: &Path,
        file: File,
    ) -> Result<(Pinned, bool), StoreError> {
        file.sync_all()?;
        // 从已写入的句柄记录身份，不在首次 get 时采信路径上出现的文件。
        let stamp = FileStamp {
            len,
            #[cfg(target_os = "linux")]
            identity: link_identity(&file.metadata()?),
        };
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o444))?;
        }
        drop(file);
        #[cfg(not(target_os = "linux"))]
        set_read_only(from)?;
        #[cfg(target_os = "linux")]
        if !stamp.matches(&fs::symlink_metadata(from)?) {
            return Err(StoreError::HashMismatch);
        }
        let store = self.store;
        let path = store.0.object_path(&hash);
        let directory = path.parent().unwrap_or(&store.0.root);
        ensure_dir(directory)?;
        let mut state = store.0.lock();
        if let Some(pinned) = store.pin(&mut state, &hash) {
            let _ = remove(from);
            return Ok((pinned, false));
        }
        // 索引里没有它，若磁盘上有同名文件则是残留。复用已检查过分片的目标路径。
        remove(&path)?;
        fs::rename(from, &path)?;
        let generation = state.insert(hash, stamp);
        drop(state);
        let pinned = store.pinned(hash, stamp, generation);
        #[cfg(target_os = "linux")]
        {
            // 同步时不占 CAS 锁。每次改名只记一个分片字节，不保留目录句柄。
            self.pending[self.pending_len] = hash.as_bytes()[0];
            self.pending_len += 1;
            if self.pending_len == Self::DIR_BATCH {
                self.sync_dirs();
            }
        }
        #[cfg(not(target_os = "linux"))]
        let _ = sync_dir(directory);
        Ok((pinned, true))
    }
}

impl LocalStore {
    /// 重算哈希，内容损坏时移除对象并返回 false。对象不存在也返回 false。
    pub fn scrub(&self, hash: &Hash) -> Result<bool, StoreError> {
        Ok(self.check_object(hash, true)?.is_some())
    }

    // Distinguish an absent optional base from a changed generation. The
    // latter is forgotten by pin_inner just like any other damaged hot hit.
    pub(crate) fn delta_base_pin(
        &self,
        hash: &Hash,
    ) -> Result<Option<Pinned>, crate::packfile::PackError> {
        let mut state = self.0.lock();
        if !state.objects.contains_key(hash) {
            return Ok(None);
        }
        self.pin_inner(&mut state, hash, true)
            .map(Some)
            .ok_or(crate::packfile::PackError::ContentMismatch)
    }

    /// 用于签名清单指定的文件。不能只凭文件名、长度与只读位交给 Lean。
    pub(crate) fn get_verified(&self, hash: &Hash) -> Result<Option<Pinned>, StoreError> {
        self.check_object(hash, false)
    }

    fn check_object(&self, hash: &Hash, force: bool) -> Result<Option<Pinned>, StoreError> {
        let Some(pinned) = self.get(hash) else {
            return Ok(None);
        };
        let path = pinned.path();
        let stamp = verification_stamp(&fs::symlink_metadata(&path)?);
        if !force
            && stamp.is_some()
            && self.0.lock().objects.get(hash).is_some_and(|object| {
                object.generation == pinned.generation && object.verified == stamp
            })
        {
            return Ok(Some(pinned));
        }
        // 大文件校验不占全局锁。只更新当前固定的那一代对象。
        let valid = hash_file(&path)? == *hash;
        let mut state = self.0.lock();
        let Some(object) = state
            .objects
            .get_mut(hash)
            .filter(|object| object.generation == pinned.generation)
        else {
            return Ok(None);
        };
        if valid {
            object.verified = stamp;
            return Ok(Some(pinned));
        }
        state.forget(hash);
        let _ = remove(&path);
        Ok(None)
    }
}

impl std::fmt::Debug for Pinned {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pinned")
            .field("hash", &self.hash)
            .field("len", &self.stamp.len)
            .finish_non_exhaustive()
    }
}

impl Pinned {
    /// 复查本代 CAS 正式路径，失效则移出索引。此检查不续期 LRU 或重新计算文件哈希。
    #[cfg(target_os = "linux")]
    pub fn is_current(&self) -> bool {
        self.store
            .checked_object(&mut self.store.0.lock(), &self.hash, Some(self.generation))
            .is_some()
    }

    /// 比较两个固定对象的仓库、代际和文件身份，不访问磁盘。
    #[cfg(target_os = "linux")]
    pub fn same_file(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.store.0, &other.store.0)
            && self.hash == other.hash
            && self.generation == other.generation
            && self.stamp == other.stamp
    }

    /// 核对工作区硬链接。传入 symlink_metadata 的结果，避免跟随末级符号链接。
    #[cfg(target_os = "linux")]
    pub fn matches_link(&self, metadata: &fs::Metadata) -> bool {
        self.stamp.matches(metadata)
    }

    pub fn hash(&self) -> Hash {
        self.hash
    }

    #[allow(clippy::len_without_is_empty)]
    pub fn len(&self) -> u64 {
        self.stamp.len
    }

    pub fn path(&self) -> PathBuf {
        self.store.0.object_path(&self.hash)
    }

    /// 相对 CAS 根的路径，用 `/` 分隔，可直接作为工作区硬链接的来源。
    pub fn relative_path(&self) -> String {
        relative_path(&self.hash)
    }

    pub fn open(&self) -> io::Result<File> {
        let file = open_no_follow(&self.path(), false)?;
        #[cfg(target_os = "linux")]
        {
            // pin 与打开文件之间可能发生失效和重建，旧 pin 不能读到替换物或新代。
            let metadata = file.metadata()?;
            let state = self.store.0.lock();
            if !state.objects.get(&self.hash).is_some_and(|object| {
                object.generation == self.generation && object.stamp.matches(&metadata)
            }) {
                return Err(io::Error::other("CAS object changed since pinning"));
            }
        }
        Ok(file)
    }
}

impl Drop for Pinned {
    fn drop(&mut self) {
        if let Some(object) = self.store.0.lock().objects.get_mut(&self.hash) {
            if object.generation == self.generation {
                object.pins -= 1;
            }
        }
    }
}
