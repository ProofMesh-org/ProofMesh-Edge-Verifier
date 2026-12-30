//! 本地只读 CAS：对象存为 `<前两位十六进制>/<64 位十六进制>`，内容的 BLAKE3 即文件名。
//!
//! 所有写入都先落在根目录内部的临时文件，校验、fsync、设只读之后才改名为正式对象，
//! 因此正式路径上不会出现未校验或不完整的内容。临时文件放在根目录内部，也使 Windows 上的
//! 新文件能继承根目录授予沙箱的只读 ACE。
//!
//! 取出的对象以 [`Pinned`] 持有，持有期间不会被淘汰。沙箱从 CAS 硬链接文件时，
//! 应在工作区销毁之前一直持有对应的 [`Pinned`]。

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::SystemTime;

use blake3::Hash;

use crate::bao_verify::{Outboard, VerifiedGroup, GROUP_LEN};
pub use crate::cold_tier::ColdUsage;
use crate::packfile::{open_no_follow, FileKind, Manifest, ModuleEntry, MAX_TOC_LEN};

const TMP_DIR: &str = ".tmp";
const PARTIAL_DIR: &str = ".partial";
const MANIFEST_DIR: &str = ".ltoc";
const OUTBOARD_DIR: &str = ".obao";
/// 即便原来是公开包，收到私有派单后也不能再自动做种。标记只记根哈希。
const PRIVATE_PACK_DIR: &str = ".private-packs";
/// 清单缓存的总上限，不计入对象容量。
const MAX_MANIFEST_CACHE: u64 = 128 * 1024 * 1024;
/// Bounded cache for `.obao` outboard trees (all 46 packs total ~9.85 MiB).
/// Every cached `.obao` is cryptographically re-verified against `bao_root` on load.
const MAX_OUTBOARD_CACHE: u64 = 64 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("cas i/o: {0}")]
    Io(#[from] io::Error),
    #[error("cas directory is already in use by another process")]
    Locked,
    #[error("cas path is not a plain directory: {0}")]
    UnsafeLayout(PathBuf),
    #[error("content does not match its hash")]
    HashMismatch,
    #[error("{needed} bytes do not fit: capacity {capacity}, {pinned} bytes in use")]
    CapacityExceeded {
        needed: u64,
        capacity: u64,
        pinned: u64,
    },
    #[error("object is already being downloaded")]
    Busy,
    #[error("verified group belongs to a different object")]
    WrongObject,
    #[error("expected data at offset {expected}, got {got}")]
    OutOfOrder { expected: u64, got: u64 },
    #[error("object has {have} of {need} bytes")]
    Incomplete { have: u64, need: u64 },
    /// 清单列出的文件不在本地。属于环境故障，不得当作“该模块没有这个文件”。
    #[error("module file listed in the manifest is missing: {0}")]
    MissingFile(String),
}

/// 与对象代际一起保留，最后一个工作区释放后仍能识别被替换的文件。
/// 硬链接的增删会改变 ctime 和链接数，不应使内容失效。
#[derive(Clone, Copy, PartialEq, Eq)]
struct FileStamp {
    len: u64,
    #[cfg(target_os = "linux")]
    identity: (u64, u64, i64, i64),
}

impl FileStamp {
    fn from_metadata(metadata: &fs::Metadata) -> Self {
        Self {
            len: metadata.len(),
            #[cfg(target_os = "linux")]
            identity: link_identity(metadata),
        }
    }

    fn matches(self, metadata: &fs::Metadata) -> bool {
        metadata.is_file()
            && metadata.permissions().readonly()
            && self == Self::from_metadata(metadata)
    }
}

#[cfg(target_os = "linux")]
fn link_identity(meta: &fs::Metadata) -> (u64, u64, i64, i64) {
    use std::os::unix::fs::MetadataExt;
    (meta.dev(), meta.ino(), meta.mtime(), meta.mtime_nsec())
}

struct Object {
    stamp: FileStamp,
    last_use: u64,
    pins: u64,
    /// 同一哈希被移除后重新放入时编号不同，旧的 [`Pinned`] 不会误减新对象的计数。
    generation: u64,
    /// 只在本进程中记忆校验结果。重启后首次使用、只读文件被替换或改写时必须重算。
    verified: Option<VerificationStamp>,
}

/// 文件内容校验使用更严格的时间戳。即便 mtime 被恢复，也要在状态变更后重算。
#[derive(Clone, Copy, PartialEq, Eq)]
struct VerificationStamp {
    modified: SystemTime,
    #[cfg(unix)]
    identity: (u64, u64, i64, i64),
    #[cfg(not(unix))]
    created: SystemTime,
}

fn verification_stamp(metadata: &fs::Metadata) -> Option<VerificationStamp> {
    #[cfg(unix)]
    use std::os::unix::fs::MetadataExt;
    Some(VerificationStamp {
        modified: metadata.modified().ok()?,
        #[cfg(unix)]
        identity: (
            metadata.dev(),
            metadata.ino(),
            metadata.ctime(),
            metadata.ctime_nsec(),
        ),
        #[cfg(not(unix))]
        created: metadata.created().ok()?,
    })
}

struct PartialEntry {
    /// 活动时为预留的完整长度，否则为磁盘上的长度。
    len: u64,
    active: bool,
}

struct State {
    capacity: u64,
    used: u64,
    tick: u64,
    objects: HashMap<Hash, Object>,
    /// Unpinned/pinned objects ordered by `(last_use, hash)` for O(K) lazy-lstat LRU eviction.
    lru_order: BTreeSet<(u64, [u8; 32])>,
    partials: HashMap<Hash, PartialEntry>,
    private_packs: HashSet<Hash>,
}

struct Inner {
    cold: Option<crate::cold_tier::ColdTier>,
    root: PathBuf,
    /// 持有期间独占整个目录，防止另一个进程淘汰本进程正在用的对象。
    _lock: File,
    state: Mutex<State>,
}

#[derive(Clone)]
pub struct LocalStore(Arc<Inner>);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Usage {
    pub capacity: u64,
    /// 含未完成下载的预留空间。
    pub used: u64,
    pub objects: usize,
}

// ---------------------------------------------------------------- 文件系统辅助

pub(crate) fn hex_name(name: &str) -> Option<Hash> {
    let hash = Hash::from_hex(name).ok()?;
    // from_hex 也接受大写，正式名称只用小写。
    (hash.to_hex().as_str() == name).then_some(hash)
}

fn relative_path(hash: &Hash) -> String {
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

#[cfg(unix)]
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

fn hash_file(path: &Path) -> io::Result<Hash> {
    hash_reader(open_no_follow(path, false)?)
}

fn read_metadata_file(path: &Path, limit: u64) -> Option<Vec<u8>> {
    let file = open_no_follow(path, false).ok()?;
    let len = file.metadata().ok()?.len();
    if len > limit {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(len.saturating_add(1))
        .read_to_end(&mut bytes)
        .ok()?;
    (bytes.len() as u64 == len).then_some(bytes)
}

/// 临时文件名是可预测的本地序号，不能覆盖残留文件或跟随链接。
fn replace_metadata_file(temporary: &Path, target: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(temporary)?;
    file.write_all(bytes)?;
    drop(file);
    fs::rename(temporary, target)
}

fn hash_reader(mut reader: impl Read) -> io::Result<Hash> {
    let mut hasher = blake3::Hasher::new();
    io::copy(&mut reader, &mut hasher)?;
    Ok(hasher.finalize())
}

// ---------------------------------------------------------------- 状态

impl State {
    fn touch(&mut self) -> u64 {
        self.tick += 1;
        self.tick
    }

    fn insert(&mut self, hash: Hash, stamp: FileStamp) -> u64 {
        let tick = self.touch();
        if let Some(prev) = self.objects.insert(
            hash,
            Object {
                stamp,
                last_use: tick,
                pins: 1,
                generation: tick,
                verified: None,
            },
        ) {
            self.lru_order.remove(&(prev.last_use, *hash.as_bytes()));
        }
        self.lru_order.insert((tick, *hash.as_bytes()));
        tick
    }

    fn forget(&mut self, hash: &Hash) {
        if let Some(object) = self.objects.remove(hash) {
            self.lru_order.remove(&(object.last_use, *hash.as_bytes()));
            self.used -= object.stamp.len;
        }
    }
}

impl Inner {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn object_path(&self, hash: &Hash) -> PathBuf {
        self.root.join(relative_path(hash))
    }

    fn partial_path(&self, hash: &Hash) -> PathBuf {
        self.root
            .join(PARTIAL_DIR)
            .join(format!("{}.part", hash.to_hex()))
    }

    /// 淘汰到 `used <= target`：先删不活动的半成品，再按最久未用惰性检查并删除未固定对象。
    /// 仅对最旧的候选对象调用 `lstat`，达到所需空间即停，避免 O(N) 全表 syscall 阻塞全局锁。
    /// 若首轮 `remove()` 遭遇个别映射锁失败，会沿 `lru_order` 继续向后扫描直至达标或耗尽。
    /// 在用对象本身就超过 `target` 时返回 false，且不删除任何东西。
    fn evict(&self, state: &mut State, target: u64) -> bool {
        if state.used <= target {
            return true;
        }
        let needed = state.used - target;
        let mut collected: u64 = 0;
        let mut victims: Vec<(bool, Hash, u64)> = Vec::new();
        let mut cursor: Option<(u64, [u8; 32])> = None;
        for (hash, partial) in &state.partials {
            if !partial.active {
                victims.push((false, *hash, partial.len));
                collected = collected.saturating_add(partial.len);
                if collected >= needed {
                    break;
                }
            }
        }
        if collected < needed {
            for &entry in &state.lru_order {
                cursor = Some(entry);
                let hash = Hash::from_bytes(entry.1);
                let Some(object) = state.objects.get(&hash) else {
                    continue;
                };
                if object.pins > 0 {
                    continue;
                }
                // 仍被工作区硬链接的文件删掉也不释放空间；仅对实际候选对象做 lstat。
                let linked = fs::symlink_metadata(self.object_path(&hash))
                    .is_ok_and(|m| has_other_links(&m));
                if !linked {
                    victims.push((true, hash, object.stamp.len));
                    collected = collected.saturating_add(object.stamp.len);
                    if collected >= needed {
                        break;
                    }
                }
            }
        }
        if collected < needed {
            return false;
        }
        let mut failed_partials: Vec<Hash> = Vec::new();
        for (is_object, hash, len) in victims {
            if state.used <= target {
                break;
            }
            // 删除失败通常是文件正被映射，视为在用。
            if is_object {
                if remove(&self.object_path(&hash)).is_ok() {
                    state.forget(&hash);
                }
            } else if remove(&self.partial_path(&hash)).is_ok() {
                state.partials.remove(&hash);
                state.used -= len;
            } else {
                failed_partials.push(hash);
            }
        }
        if state.used <= target {
            return true;
        }
        // 首轮存在删除失败（如 Windows 文件映射锁）：续扫剩余不活动半成品与 lru_order。
        let extra_partials: Vec<(Hash, u64)> = state
            .partials
            .iter()
            .filter(|(h, p)| !p.active && !failed_partials.contains(h))
            .map(|(h, p)| (*h, p.len))
            .collect();
        for (hash, len) in extra_partials {
            if state.used <= target {
                return true;
            }
            if remove(&self.partial_path(&hash)).is_ok() {
                state.partials.remove(&hash);
                state.used -= len;
            }
        }
        self.evict_lru_after(state, target, cursor);
        state.used <= target
    }

    /// 从 `cursor` 之后按 LRU 顺序尽力删除未固定且无硬链接对象，直到 `used <= target` 或耗尽。
    fn evict_lru_after(&self, state: &mut State, target: u64, mut cursor: Option<(u64, [u8; 32])>) {
        while state.used > target {
            let next = match cursor {
                Some(after) => state
                    .lru_order
                    .range((std::ops::Bound::Excluded(after), std::ops::Bound::Unbounded))
                    .copied()
                    .find(|&(_, raw_hash)| {
                        let hash = Hash::from_bytes(raw_hash);
                        state.objects.get(&hash).is_some_and(|o| o.pins == 0)
                    }),
                None => state.lru_order.iter().copied().find(|&(_, raw_hash)| {
                    let hash = Hash::from_bytes(raw_hash);
                    state.objects.get(&hash).is_some_and(|o| o.pins == 0)
                }),
            };
            let Some(entry) = next else {
                break;
            };
            cursor = Some(entry);
            let hash = Hash::from_bytes(entry.1);
            let linked =
                fs::symlink_metadata(self.object_path(&hash)).is_ok_and(|m| has_other_links(&m));
            if !linked && remove(&self.object_path(&hash)).is_ok() {
                state.forget(&hash);
            }
        }
    }

    /// 尽力收缩到 `target`（不要求必定达标），按 LRU 惰性删除，避免 O(N) 全表 `lstat`。
    fn evict_best_effort(&self, state: &mut State, target: u64) {
        if state.used <= target {
            return;
        }
        let inactive_partials: Vec<(Hash, u64)> = state
            .partials
            .iter()
            .filter(|(_, p)| !p.active)
            .map(|(h, p)| (*h, p.len))
            .collect();
        for (hash, len) in inactive_partials {
            if state.used <= target {
                return;
            }
            if remove(&self.partial_path(&hash)).is_ok() {
                state.partials.remove(&hash);
                state.used -= len;
            }
        }
        self.evict_lru_after(state, target, None);
    }

    fn reserve(&self, state: &mut State, len: u64) -> Result<(), StoreError> {
        let fits = state
            .capacity
            .checked_sub(len)
            .is_some_and(|target| self.evict(state, target));
        if !fits {
            return Err(StoreError::CapacityExceeded {
                needed: len,
                capacity: state.capacity,
                pinned: state.used,
            });
        }
        state.used += len;
        Ok(())
    }

    /// 把已校验、已落盘且只读的临时文件改名为正式对象。空间须已计入 `used`。
    fn publish(
        &self,
        state: &mut State,
        hash: Hash,
        stamp: FileStamp,
        from: &Path,
    ) -> io::Result<u64> {
        let path = self.object_path(&hash);
        // 索引里没有它，若磁盘上有同名文件则是残留。
        remove(&path)?;
        fs::rename(from, &path)?;
        Ok(state.insert(hash, stamp))
    }
}

/// 失败时归还预留的空间。
struct Reservation<'a> {
    inner: &'a Inner,
    len: u64,
}

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        if self.len != 0 {
            self.inner.lock().used -= self.len;
        }
    }
}

// ---------------------------------------------------------------- 对外接口

impl LocalStore {
    /// 打开或创建 CAS。同一目录同时只能由一个 `LocalStore`（及其克隆）使用。
    ///
    /// 已有对象按名称和修改时间重建索引，不重算哈希；只读位丢失的文件说明被改动过，
    /// 会重新校验，不符即删除。
    pub fn open(root: impl AsRef<Path>, capacity: u64) -> Result<Self, StoreError> {
        Self::open_inner(root.as_ref(), capacity, None)
    }

    /// Open both tiers under the same exclusive store lock. Each capacity
    /// is independent, so reclaiming hot objects preserves their cold copy.
    pub fn open_two_tier(
        root: impl AsRef<Path>,
        hot_capacity: u64,
        cold_capacity: u64,
    ) -> Result<Self, StoreError> {
        Self::open_inner(root.as_ref(), hot_capacity, Some(cold_capacity))
    }

    fn open_inner(
        root: &Path,
        capacity: u64,
        cold_capacity: Option<u64>,
    ) -> Result<Self, StoreError> {
        let root = std::path::absolute(root)?;
        if let Some(parent) = root.parent() {
            fs::create_dir_all(parent)?;
        }
        ensure_dir(&root)?;
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(root.join(".lock"))?;
        match fs4::FileExt::try_lock(&lock) {
            Ok(()) => {}
            Err(fs4::TryLockError::WouldBlock) => return Err(StoreError::Locked),
            Err(fs4::TryLockError::Error(error)) => return Err(error.into()),
        }
        ensure_dir(&root.join(TMP_DIR))?;
        ensure_dir(&root.join(PARTIAL_DIR))?;
        ensure_dir(&root.join(MANIFEST_DIR))?;
        ensure_dir(&root.join(OUTBOARD_DIR))?;
        ensure_dir(&root.join(PRIVATE_PACK_DIR))?;
        for entry in fs::read_dir(root.join(TMP_DIR))? {
            let entry = entry?;
            if !entry.file_type()?.is_dir() {
                remove(&entry.path())?;
            }
        }

        let mut state = State {
            capacity,
            used: 0,
            tick: 0,
            objects: HashMap::new(),
            lru_order: BTreeSet::new(),
            partials: HashMap::new(),
            private_packs: HashSet::new(),
        };
        for entry in fs::read_dir(root.join(PRIVATE_PACK_DIR))? {
            if let Some(hash) = entry?.file_name().to_str().and_then(hex_name) {
                state.private_packs.insert(hash);
            }
        }
        let mut found = scan_objects(&root)?;
        found.sort_unstable_by_key(|(_, _, modified)| *modified);
        for (hash, stamp, _) in found {
            state.insert(hash, stamp);
            state.used = state.used.saturating_add(stamp.len);
        }
        for object in state.objects.values_mut() {
            object.pins = 0;
        }
        for entry in fs::read_dir(root.join(PARTIAL_DIR))? {
            let entry = entry?;
            let name = entry.file_name();
            let hash = name
                .to_str()
                .and_then(|name| name.strip_suffix(".part"))
                .and_then(hex_name);
            if let (Some(hash), true) = (hash, entry.file_type()?.is_file()) {
                let len = entry.metadata()?.len();
                state
                    .partials
                    .insert(hash, PartialEntry { len, active: false });
                state.used = state.used.saturating_add(len);
            }
        }
        let inner = Inner {
            cold: cold_capacity
                .map(|cap| crate::cold_tier::ColdTier::open(&root, cap))
                .transpose()?,
            root,
            _lock: lock,
            state: Mutex::new(state),
        };
        // 容量调小后重新打开时立即收缩；此时没有固定对象。
        inner.evict(&mut inner.lock(), capacity);
        Ok(Self(Arc::new(inner)))
    }

    pub(crate) fn cold(&self) -> Option<&crate::cold_tier::ColdTier> {
        self.0.cold.as_ref()
    }

    pub fn cold_usage(&self) -> Option<ColdUsage> {
        self.cold().map(|cold| cold.usage())
    }

    pub fn shrink_cold_to(&self, target: u64) -> u64 {
        self.cold().map_or(0, |cold| cold.shrink_to(target))
    }

    pub fn root(&self) -> &Path {
        &self.0.root
    }

    pub fn usage(&self) -> Usage {
        let state = self.0.lock();
        Usage {
            capacity: state.capacity,
            used: state.used,
            objects: state.objects.len(),
        }
    }

    /// 本地已有的全部对象，按最近使用从新到旧排列，用于上报缓存画像。
    pub fn hashes(&self) -> Vec<Hash> {
        let state = self.0.lock();
        state
            .lru_order
            .iter()
            .rev()
            .map(|&(_, raw_hash)| Hash::from_bytes(raw_hash))
            .collect()
    }

    pub fn contains(&self, hash: &Hash) -> bool {
        self.0.lock().objects.contains_key(hash)
    }

    /// 在安装私有包之前禁止 P2P 使用该根。清单被淘汰、重新授权或重启均不撤销限制。
    pub fn mark_private_pack(&self, root: &Hash) -> Result<(), StoreError> {
        // 即使磁盘故障导致本次安装失败，也先停止对旧副本的分享。
        self.0.lock().private_packs.insert(*root);
        let directory = self.0.root.join(PRIVATE_PACK_DIR);
        let path = directory.join(root.to_hex().as_str());
        match OpenOptions::new().write(true).create_new(true).open(path) {
            Ok(file) => {
                file.sync_all()?;
                sync_dir(&directory)?;
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error.into()),
        }
        Ok(())
    }

    pub(crate) fn is_private_pack(&self, root: &Hash) -> bool {
        self.0.lock().private_packs.contains(root)
    }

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

    fn pin(&self, state: &mut State, hash: &Hash) -> Option<Pinned> {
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
        if blake3::hash(data) != expected {
            return Err(StoreError::HashMismatch);
        }
        self.get_or_insert(expected, data.len() as u64, |file| {
            file.write_all(data)?;
            Ok(())
        })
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
        self.get_or_insert(expected, len, |file| {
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

    fn get_or_insert(
        &self,
        expected: Hash,
        len: u64,
        write: impl FnOnce(&mut File) -> Result<(), StoreError>,
    ) -> Result<Pinned, StoreError> {
        let inner = &*self.0;
        let serial = {
            let mut state = inner.lock();
            if let Some(pinned) = self.pin(&mut state, &expected) {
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
    fn publish(
        &self,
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
        let directory = self.0.object_path(&hash);
        let directory = directory.parent().unwrap_or(&self.0.root);
        ensure_dir(directory)?;
        let mut state = self.0.lock();
        if let Some(pinned) = self.pin(&mut state, &hash) {
            let _ = remove(from);
            return Ok((pinned, false));
        }
        let generation = self.0.publish(&mut state, hash, stamp, from)?;
        drop(state);
        let pinned = self.pinned(hash, stamp, generation);
        // 改名已生效，目录 fsync 失败只影响断电后的持久性，届时重新下载即可。
        let _ = sync_dir(directory);
        Ok((pinned, true))
    }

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

    /// 尽量收缩到 `target` 字节，返回收缩后的用量。在用对象与硬链接对象始终保留。
    pub fn shrink_to(&self, target: u64) -> u64 {
        let mut state = self.0.lock();
        self.0.evict_best_effort(&mut state, target);
        state.used
    }

    fn manifest_path(&self, bao_root: &Hash) -> PathBuf {
        let name = format!("{}.ltoc", bao_root.to_hex());
        self.0.root.join(MANIFEST_DIR).join(name)
    }

    /// 缓存的 `.ltoc` 原文。它不受 CAS 哈希保护，每次使用都必须重新验签。
    pub fn cached_manifest(&self, bao_root: &Hash) -> Option<Vec<u8>> {
        read_metadata_file(&self.manifest_path(bao_root), MAX_TOC_LEN as u64)
    }

    /// 已缓存 `.ltoc` 的各包根哈希，只看文件名，按哈希排序。读不了目录时返回空表。
    ///
    /// 仅供上报：清单在缓存中不代表包内文件都在本地。
    pub fn cached_pack_roots(&self) -> Vec<Hash> {
        let Ok(entries) = fs::read_dir(self.0.root.join(MANIFEST_DIR)) else {
            return Vec::new();
        };
        let mut roots: Vec<_> = entries
            .flatten()
            .filter_map(|entry| {
                let name = entry.file_name();
                hex_name(name.to_str()?.strip_suffix(".ltoc")?)
            })
            .collect();
        roots.sort_unstable_by_key(|root| *root.as_bytes());
        roots
    }

    /// 缓存的清单列出的全部文件哈希，已去重。没有缓存、无法解析或不是这个包的清单时返回 `None`。
    ///
    /// 不验签，仅供上报，不得据此信任任何内容。
    pub fn pack_files(&self, bao_root: &Hash) -> Option<Vec<Hash>> {
        let manifest = Manifest::decode_unverified(&self.cached_manifest(bao_root)?).ok()?;
        if manifest.lcas_root != *bao_root {
            return None;
        }
        let files = manifest.modules.iter().flat_map(|module| &module.files);
        let mut hashes: Vec<_> = files.map(|file| file.hash).collect();
        hashes.sort_unstable_by_key(|hash| *hash.as_bytes());
        hashes.dedup();
        Some(hashes)
    }

    /// 缓存一份 `.ltoc` 原文，总量超限时先删最旧的。
    pub fn cache_manifest(&self, bao_root: &Hash, signed: &[u8]) -> Result<(), StoreError> {
        let mut state = self.0.lock();
        let path = self.manifest_path(bao_root);
        let temporary = self
            .0
            .root
            .join(TMP_DIR)
            .join(format!("{}.ltoc", state.touch()));
        if let Err(error) = replace_metadata_file(&temporary, &path, signed) {
            let _ = remove(&temporary);
            return Err(error.into());
        }
        let mut cached = Vec::new();
        for entry in fs::read_dir(self.0.root.join(MANIFEST_DIR))? {
            let entry = entry?;
            let metadata = entry.metadata()?;
            let modified = metadata.modified().unwrap_or(SystemTime::UNIX_EPOCH);
            cached.push((modified, metadata.len(), entry.path()));
        }
        cached.sort_unstable();
        let mut total: u64 = cached.iter().map(|entry| entry.1).sum();
        for (_, len, old) in cached {
            if total <= MAX_MANIFEST_CACHE {
                break;
            }
            if old != path && remove(&old).is_ok() {
                total -= len;
            }
        }
        Ok(())
    }

    fn outboard_path(&self, bao_root: &Hash) -> PathBuf {
        let name = format!("{}.obao", bao_root.to_hex());
        self.0.root.join(OUTBOARD_DIR).join(name)
    }

    /// Returns cached `.obao` bytes for `bao_root`. Untrusted until parsed and
    /// cryptographically verified via `Outboard::parse(bao_root, object_len, &bytes)`.
    pub fn cached_outboard(&self, bao_root: &Hash, expected_len: u64) -> Option<Vec<u8>> {
        read_metadata_file(
            &self.outboard_path(bao_root),
            expected_len.min(MAX_OUTBOARD_CACHE),
        )
        .filter(|bytes| bytes.len() as u64 == expected_len)
    }

    /// Caches verified `.obao` bytes with bounded LRU eviction so incremental module
    /// installs never re-download the outboard tree over WAN.
    pub fn cache_outboard(&self, bao_root: &Hash, encoded: &[u8]) -> Result<(), StoreError> {
        if encoded.len() as u64 > MAX_OUTBOARD_CACHE {
            return Ok(());
        }
        let mut state = self.0.lock();
        let path = self.outboard_path(bao_root);
        let temporary = self
            .0
            .root
            .join(TMP_DIR)
            .join(format!("{}.obao", state.touch()));
        if let Err(error) = replace_metadata_file(&temporary, &path, encoded) {
            let _ = remove(&temporary);
            return Err(error.into());
        }
        let mut cached = Vec::new();
        for entry in fs::read_dir(self.0.root.join(OUTBOARD_DIR))? {
            let entry = entry?;
            let metadata = entry.metadata()?;
            let modified = metadata.modified().unwrap_or(SystemTime::UNIX_EPOCH);
            cached.push((modified, metadata.len(), entry.path()));
        }
        cached.sort_unstable();
        let mut total: u64 = cached.iter().map(|entry| entry.1).sum();
        for (_, len, old) in cached {
            if total <= MAX_OUTBOARD_CACHE {
                break;
            }
            if old != path && remove(&old).is_ok() {
                total -= len;
            }
        }
        Ok(())
    }

    /// 取出一个模块应有的全部文件。清单所列文件缺任何一个都报错。
    pub fn resolve_module(&self, module: &ModuleEntry) -> Result<Vec<ResolvedFile>, StoreError> {
        module
            .files
            .iter()
            .map(|entry| {
                let target = module.relative_path(entry.kind);
                match self.get_verified(&entry.hash)? {
                    Some(file) if file.len() == entry.raw_len => Ok(ResolvedFile {
                        kind: entry.kind,
                        target,
                        file,
                    }),
                    _ => Err(StoreError::MissingFile(target)),
                }
            })
            .collect()
    }
}

fn scan_objects(root: &Path) -> Result<Vec<(Hash, FileStamp, SystemTime)>, StoreError> {
    let mut found = Vec::new();
    for prefix in fs::read_dir(root)? {
        let prefix = prefix?;
        let prefix_name = prefix.file_name();
        // DirEntry::file_type 不跟随链接，符号链接和联接在这里都不是目录。
        if prefix_name.len() != 2 || !prefix.file_type()?.is_dir() {
            continue;
        }
        for entry in fs::read_dir(prefix.path())? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            let Some(hash) = hex_name(name) else { continue };
            if prefix_name.to_str() != Some(&name[..2]) || !entry.file_type()?.is_file() {
                continue;
            }
            let metadata = entry.metadata()?;
            if !metadata.permissions().readonly() {
                if hash_file(&entry.path())? != hash {
                    remove(&entry.path())?;
                    continue;
                }
                set_read_only(&entry.path())?;
            }
            let modified = metadata.modified().unwrap_or(SystemTime::UNIX_EPOCH);
            found.push((hash, FileStamp::from_metadata(&metadata), modified));
        }
    }
    Ok(found)
}

/// 一个被固定的对象，存在期间不会被淘汰。
pub struct Pinned {
    store: LocalStore,
    hash: Hash,
    stamp: FileStamp,
    generation: u64,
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

/// 模块的一个本地文件及其在 `LEAN_PATH` 下的目标路径。
#[derive(Debug)]
pub struct ResolvedFile {
    pub kind: FileKind,
    pub target: String,
    pub file: Pinned,
}

#[derive(Debug)]
pub enum Begin {
    Cached(Pinned),
    Partial(Partial),
}

/// 正在下载的对象。只接受已校验的整组；未提交就丢弃时，已写入的前缀留作续传。
pub struct Partial {
    store: LocalStore,
    hash: Hash,
    len: u64,
    position: u64,
    file: Option<File>,
    done: bool,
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
    fn path(&self) -> PathBuf {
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
        let (pinned, consumed) = store.publish(self.hash, self.len, &path, file)?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn sample(seed: u8, len: usize) -> Vec<u8> {
        let mut data = vec![0; len];
        blake3::Hasher::new()
            .update(&[seed])
            .finalize_xof()
            .fill(&mut data);
        data
    }

    fn store(capacity: u64) -> (TempDir, LocalStore) {
        let dir = tempfile::tempdir().unwrap();
        let store = LocalStore::open(dir.path().join("cas"), capacity).unwrap();
        (dir, store)
    }

    fn put(store: &LocalStore, data: &[u8]) -> Pinned {
        store.put_bytes(blake3::hash(data), data).unwrap()
    }

    #[test]
    fn streamed_object_has_bounded_reads_exact_length_and_atomic_publication() {
        struct CountReads<'a>(&'a [u8], usize);
        impl Read for CountReads<'_> {
            fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
                assert!(bytes.len() <= 128 * 1024);
                self.1 += 1;
                self.0.read(bytes)
            }
        }
        let raw = sample(7, (1 << 20) + 7);
        let len = raw.len() as u64;
        let hash = blake3::hash(&raw);
        let (_, other) = raw.split_at(1);
        let (_dir, cas) = store(len);
        for bytes in [other, &sample(9, raw.len()), &sample(7, raw.len() + 1)] {
            assert!(cas.get_or_put_reader(hash, len, bytes).is_err());
            assert!(!cas.contains(&hash));
            assert_eq!(cas.usage().used, 0);
            assert_eq!(files_in(&cas.root().join(TMP_DIR)), 0);
        }
        let mut reads = CountReads(&raw, 0);
        let pin = cas.get_or_put_reader(hash, len, &mut reads).unwrap();
        assert!(reads.1 > 8);
        assert_eq!(fs::read(pin.path()).unwrap(), raw);
        assert_eq!(cas.usage().used, len);
        let second = cas.get_or_put_reader(hash, len, io::empty()).unwrap();
        assert_eq!(second.path(), pin.path());
        assert!(matches!(
            cas.get_or_put_reader(hash, len + 1, io::empty()),
            Err(StoreError::HashMismatch)
        ));
        assert_eq!(cas.shrink_to(0), len);
        drop((pin, second));
        assert_eq!(cas.shrink_to(0), 0);
    }

    #[test]
    fn streamed_object_reserves_before_reading_and_rolls_back_on_io_error() {
        struct Fail(bool);
        impl Read for Fail {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                self.0 = true;
                Err(io::Error::other("test read failed"))
            }
        }
        let (_dir, cas) = store(3);
        let hash = blake3::hash(b"abc");
        let mut reader = Fail(false);
        assert!(matches!(
            cas.get_or_put_reader(hash, 4, &mut reader),
            Err(StoreError::CapacityExceeded { .. })
        ));
        assert!(!reader.0);
        assert!(matches!(
            cas.get_or_put_reader(hash, 3, &mut reader),
            Err(StoreError::Io(_))
        ));
        assert!(reader.0);
        assert_eq!(cas.usage().used, 0);
        assert_eq!(files_in(&cas.root().join(TMP_DIR)), 0);
        assert_eq!(put(&cas, b"abc").hash(), hash);
    }

    fn partial(store: &LocalStore, outboard: &Outboard) -> Partial {
        match store.begin_partial(outboard).unwrap() {
            Begin::Partial(partial) => partial,
            Begin::Cached(_) => panic!("object should not be cached"),
        }
    }

    fn append(partial: &mut Partial, outboard: &Outboard, data: &[u8], groups: usize) {
        for _ in 0..groups {
            let start = partial.position() as usize;
            let end = (start + GROUP_LEN).min(data.len());
            let group = outboard
                .verify_group(start as u64, &data[start..end])
                .unwrap();
            partial.append(&group).unwrap();
        }
    }

    fn files_in(path: &Path) -> usize {
        fs::read_dir(path).unwrap().count()
    }

    #[test]
    fn objects_are_read_only_and_named_by_hash() {
        let (_dir, store) = store(1 << 20);
        let data = sample(1, 5000);
        let pinned = put(&store, &data);
        let hex = blake3::hash(&data).to_hex();
        assert_eq!(pinned.relative_path(), format!("{}/{hex}", &hex[..2]));
        assert_eq!(pinned.path(), store.root().join(pinned.relative_path()));
        assert_eq!(fs::read(pinned.path()).unwrap(), data);
        assert!(fs::metadata(pinned.path())
            .unwrap()
            .permissions()
            .readonly());
        assert!(OpenOptions::new().write(true).open(pinned.path()).is_err());
        assert_eq!(files_in(&store.root().join(TMP_DIR)), 0);
    }

    #[test]
    fn hashes_run_from_most_to_least_recently_used() {
        let (dir, store) = store(1 << 20);
        let hashes: Vec<_> = (0..5).map(|n| put(&store, &sample(n, 10)).hash()).collect();
        let order = |indexes: [usize; 5]| indexes.map(|index| hashes[index]).to_vec();
        assert_eq!(store.hashes(), order([4, 3, 2, 1, 0]));
        store.get(&hashes[1]).unwrap();
        assert_eq!(store.hashes(), order([1, 4, 3, 2, 0]));
        assert_eq!(store.hashes(), store.hashes());
        drop(store);
        let store = LocalStore::open(dir.path().join("cas"), 1 << 20).unwrap();
        assert_eq!(store.hashes().len(), 5);
    }

    #[test]
    fn cached_packs_are_listed_without_trusting_them() {
        let fixture = crate::packfile::testing::Fixture::new();
        let manifest = &fixture.pack.manifest;
        let (dir, store) = store(1 << 20);
        assert!(store.cached_pack_roots().is_empty());
        assert_eq!(store.pack_files(&manifest.lcas_root), None);

        let garbage = blake3::hash(b"garbage");
        let renamed = blake3::hash(b"renamed");
        let signed = fixture.signed_toc();
        store.cache_manifest(&manifest.lcas_root, &signed).unwrap();
        store.cache_manifest(&renamed, &signed).unwrap();
        store.cache_manifest(&garbage, b"garbage").unwrap();
        fs::write(store.root().join(MANIFEST_DIR).join("x.ltoc"), b"").unwrap();
        drop(store);
        let store = LocalStore::open(dir.path().join("cas"), 1 << 20).unwrap();
        let mut roots = vec![manifest.lcas_root, renamed, garbage];
        roots.sort_unstable_by_key(|root| *root.as_bytes());
        assert_eq!(store.cached_pack_roots(), roots);

        let files = store.pack_files(&manifest.lcas_root).unwrap();
        let listed = manifest.modules.iter().flat_map(|m| &m.files);
        let expected: std::collections::HashSet<_> = listed.map(|file| file.hash).collect();
        assert_eq!(files.len(), expected.len());
        assert!(files.iter().all(|hash| expected.contains(hash)));
        assert_eq!(store.pack_files(&garbage), None);
        assert_eq!(store.pack_files(&renamed), None);
    }

    #[test]
    fn wrong_content_never_reaches_disk() {
        let (_dir, store) = store(1 << 20);
        let mut data = sample(1, 5000);
        let hash = blake3::hash(&data);
        data[17] ^= 1;
        assert!(matches!(
            store.put_bytes(hash, &data),
            Err(StoreError::HashMismatch)
        ));
        assert!(!store.contains(&hash));
        assert_eq!(store.usage().used, 0);
        assert_eq!(files_in(&store.root().join(TMP_DIR)), 0);
    }

    #[test]
    fn eviction_is_lru_and_spares_pinned_objects() {
        let (_dir, store) = store(3000);
        let [a, b, c, d] = [1, 2, 3, 4].map(|seed| sample(seed, 1000));
        let pinned_a = put(&store, &a);
        drop(put(&store, &b));
        drop(put(&store, &c));
        // 重新使用 b，于是 c 成为最久未用且未固定的对象。
        drop(store.get(&blake3::hash(&b)).unwrap());
        drop(put(&store, &d));
        assert!(pinned_a.path().exists());
        assert!(store.contains(&blake3::hash(&b)));
        assert!(!store.contains(&blake3::hash(&c)));
        assert!(store.contains(&blake3::hash(&d)));
        assert_eq!(store.usage().used, 3000);
    }

    #[test]
    fn infeasible_request_evicts_nothing() {
        let (_dir, store) = store(3000);
        let pinned = put(&store, &sample(1, 1500));
        let small = sample(2, 1000);
        drop(put(&store, &small));
        for len in [1501, 3001] {
            let big = sample(3, len);
            let result = store.put_bytes(blake3::hash(&big), &big);
            assert!(matches!(result, Err(StoreError::CapacityExceeded { .. })));
            assert!(store.contains(&blake3::hash(&small)));
            assert_eq!(store.usage().used, 2500);
        }
        drop(pinned);
        drop(put(&store, &sample(3, 3000)));
        assert_eq!(store.usage().objects, 1);
    }

    #[test]
    fn shrink_keeps_pinned_objects() {
        let (_dir, store) = store(10_000);
        let pinned = put(&store, &sample(1, 1000));
        drop(put(&store, &sample(2, 1000)));
        assert_eq!(store.shrink_to(0), 1000);
        assert!(pinned.path().exists());
        drop(pinned);
        assert_eq!(store.shrink_to(0), 0);
    }

    #[test]
    fn truncated_or_missing_file_is_dropped_from_the_index() {
        let (_dir, store) = store(1 << 20);
        let data = sample(1, 5000);
        let hash = blake3::hash(&data);
        let stale = put(&store, &data);
        remove(&stale.path()).unwrap();
        assert!(store.get(&hash).is_none());
        assert_eq!(store.usage().used, 0);
        // 旧句柄释放时不得影响重新放入的对象。
        let fresh = put(&store, &data);
        drop(stale);
        assert_eq!(store.shrink_to(0), 5000);
        assert!(fresh.path().exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn pinned_link_identity_tracks_the_store_generation() {
        let (dir, store) = store(1024);
        let hash = put(&store, b"data").hash();
        let first = store.get(&hash).unwrap();
        let link = dir.path().join("held");
        fs::hard_link(first.path(), &link).unwrap();
        assert!(first.same_file(&store.get(&hash).unwrap()));
        assert!(first.matches_link(&fs::symlink_metadata(&link).unwrap()));
        fs::remove_file(first.path()).unwrap();
        assert!(store.get(&hash).is_none());
        drop(put(&store, b"data"));
        let second = store.get(&hash).unwrap();
        assert!(!first.same_file(&second));
        assert!(!second.matches_link(&fs::symlink_metadata(&link).unwrap()));
        drop(first);
        assert_eq!(store.shrink_to(0), 4);
    }

    #[cfg(target_os = "linux")]
    fn replace_read_only(path: &Path, bytes: &[u8]) {
        // 先建新文件再改名，保证 inode 不同，长度、只读位和 mtime 均相同。
        let original = fs::metadata(path).unwrap();
        assert_eq!(original.len(), bytes.len() as u64);
        let next = path.with_extension("replacement");
        let mut file = File::create_new(&next).unwrap();
        file.write_all(bytes).unwrap();
        file.set_modified(original.modified().unwrap()).unwrap();
        drop(file);
        set_read_only(&next).unwrap();
        fs::rename(next, path).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn same_length_replacement_is_rejected_without_a_live_pin() {
        let (_dir, store) = store(4);
        let hash = blake3::hash(b"data");
        let path = put(&store, b"data").path();
        // 首次 get 前就发生替换，不得把替换物作为这一代的身份基线。
        replace_read_only(&path, b"oops");
        assert!(store.get(&hash).is_none());
        assert_eq!(store.usage().used, 0);
        assert!(!path.exists());

        drop(put(&store, b"data"));
        let link = path.with_extension("workspace");
        fs::hard_link(store.get(&hash).unwrap().path(), &link).unwrap();
        fs::remove_file(link).unwrap();
        // 旧版工作区、旧 pin 都已释放，再次替换也应检出。
        replace_read_only(&path, b"oops");
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| assert!(store.get(&hash).is_none()));
            }
        });
        assert!(!store.contains(&hash));
        assert_eq!(store.usage().used, 0);
        let rebuilt = put(&store, b"data");
        assert_eq!(fs::read(rebuilt.path()).unwrap().as_slice(), b"data");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn scan_records_identity_before_the_first_pin_and_put_repairs_a_replacement() {
        let (dir, store) = store(4);
        let path = put(&store, b"data").path();
        drop(store);
        let store = LocalStore::open(dir.path().join("cas"), 4).unwrap();
        replace_read_only(&path, b"oops");
        // put_bytes 的已存在分支也必须检查身份，不能丢掉刚校验过的正确内容。
        let rebuilt = put(&store, b"data");
        assert_eq!(fs::read(rebuilt.path()).unwrap().as_slice(), b"data");
        assert_eq!(store.usage().used, 4);
        assert!(store.scrub(&rebuilt.hash()).unwrap());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn concurrent_old_pins_cannot_read_or_unpin_a_rebuilt_generation() {
        let (_dir, store) = store(4);
        let published = put(&store, b"data");
        let hash = published.hash();
        let old: Vec<_> = (0..8).map(|_| store.get(&hash).unwrap()).collect();
        replace_read_only(&published.path(), b"oops");
        assert!(published.open().is_err());
        assert!(store.get(&hash).is_none());
        drop(put(&store, b"data"));
        let fresh = store.get(&hash).unwrap();
        std::thread::scope(|scope| {
            let store = &store;
            let fresh = &fresh;
            for stale in old {
                scope.spawn(move || {
                    assert!(!stale.same_file(fresh));
                    assert!(stale.open().is_err());
                    drop(stale);
                    assert!(store.get(&hash).unwrap().same_file(fresh));
                });
            }
        });
        drop(published);
        assert_eq!(store.shrink_to(0), 4);
        assert!(fresh.open().is_ok());
        drop(fresh);
        assert_eq!(store.shrink_to(0), 0);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn partial_commit_records_identity_and_changed_mtime_invalidates_the_object() {
        let (_dir, store) = store(4);
        let data = b"data";
        let outboard = Outboard::create(data).unwrap();
        let mut first = partial(&store, &outboard);
        append(&mut first, &outboard, data, 1);
        let path = first.commit().unwrap().path();
        replace_read_only(&path, b"oops");
        let mut next = partial(&store, &outboard);
        append(&mut next, &outboard, data, 1);
        let valid = next.commit().unwrap();
        assert_eq!(fs::read(valid.path()).unwrap().as_slice(), data);
        File::open(&path)
            .unwrap()
            .set_modified(SystemTime::UNIX_EPOCH)
            .unwrap();
        assert!(store.get(&outboard.root()).is_none());
        assert_eq!(store.usage().used, 0);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn partial_commit_refuses_a_replaced_staging_file() {
        let (_dir, store) = store(4);
        let outboard = Outboard::create(b"data").unwrap();
        let mut pending = partial(&store, &outboard);
        append(&mut pending, &outboard, b"data", 1);
        replace_read_only(&pending.path(), b"oops");
        assert!(matches!(pending.commit(), Err(StoreError::HashMismatch)));
        assert!(!store.contains(&outboard.root()));
        let retry = partial(&store, &outboard);
        assert_eq!(retry.position(), 0);
        drop(retry);
        assert_eq!(store.usage().used, 0);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn invalidating_a_replaced_shard_preserves_the_external_file() {
        let (dir, store) = store(4);
        let pin = put(&store, b"data");
        let path = pin.path();
        let shard = path.parent().unwrap();
        fs::rename(shard, dir.path().join("original")).unwrap();
        let foreign = dir.path().join("foreign");
        fs::create_dir(&foreign).unwrap();
        let external = foreign.join(path.file_name().unwrap());
        fs::write(&external, b"oops").unwrap();
        set_read_only(&external).unwrap();
        std::os::unix::fs::symlink(&foreign, shard).unwrap();
        assert!(store.get(&pin.hash()).is_none());
        assert_eq!(fs::read(external).unwrap().as_slice(), b"oops");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn rechecking_a_cached_pin_preserves_lru_and_invalidates_only_its_generation() {
        let (dir, store) = store(16);
        let old = put(&store, b"data");
        let other = put(&store, b"next").hash();
        let link = dir.path().join("workspace");
        fs::hard_link(old.path(), &link).unwrap();
        assert!(old.is_current());
        assert!(old.matches_link(&fs::symlink_metadata(&link).unwrap()));
        assert_eq!(store.hashes(), [other, old.hash()]);

        // 旧硬链接仍然正确，CAS 正式文件却已被替换。两者必须分别检查。
        replace_read_only(&old.path(), b"oops");
        assert!(old.matches_link(&fs::symlink_metadata(&link).unwrap()));
        assert!(!old.is_current());
        assert_eq!(store.hashes(), [other]);
        assert_eq!(store.usage().used, 4);

        let rebuilt = put(&store, b"data");
        assert!(!old.is_current());
        assert!(rebuilt.is_current());
        assert!(!rebuilt.matches_link(&fs::symlink_metadata(&link).unwrap()));
        assert!(rebuilt.same_file(&store.get(&old.hash()).unwrap()));
        assert_eq!(store.hashes(), [old.hash(), other]);
        drop(old);
        assert_eq!(store.shrink_to(0), 4);
    }

    #[test]
    fn reopen_rebuilds_index_and_rejects_modified_files() {
        let dir = tempfile::tempdir().unwrap();
        let [good, bad] = [1, 2].map(|seed| sample(seed, 5000));
        let store = LocalStore::open(dir.path(), 1 << 20).unwrap();
        drop(put(&store, &good));
        let bad_path = put(&store, &bad).path();
        assert!(matches!(
            LocalStore::open(dir.path(), 1),
            Err(StoreError::Locked)
        ));
        fs::write(dir.path().join(TMP_DIR).join("left-over"), b"x").unwrap();
        drop(store);
        remove(&bad_path).unwrap();
        fs::write(&bad_path, sample(9, 5000)).unwrap();
        fs::write(dir.path().join("ab"), b"not a directory").unwrap();

        let store = LocalStore::open(dir.path(), 1 << 20).unwrap();
        assert_eq!(store.hashes(), [blake3::hash(&good)]);
        assert_eq!(store.usage().used, 5000);
        assert!(!bad_path.exists());
        assert_eq!(files_in(&dir.path().join(TMP_DIR)), 0);
        drop(store);
        let store = LocalStore::open(dir.path(), 4999).unwrap();
        assert_eq!(store.usage().used, 0);
    }

    #[test]
    fn scrub_removes_silently_corrupted_objects() {
        let (_dir, store) = store(1 << 20);
        let data = sample(1, 5000);
        let hash = blake3::hash(&data);
        let path = put(&store, &data).path();
        assert!(store.scrub(&hash).unwrap());
        // 长度与只读位都不变，Linux 也可能先在 get 时发现身份变化。
        remove(&path).unwrap();
        fs::write(&path, sample(2, 5000)).unwrap();
        set_read_only(&path).unwrap();
        assert!(store.contains(&hash));
        assert!(!store.scrub(&hash).unwrap());
        assert!(!store.contains(&hash));
        assert!(!path.exists());
    }

    #[test]
    fn partial_download_resumes_after_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let data = sample(1, GROUP_LEN * 3 + 100);
        let outboard = Outboard::create(&data).unwrap();
        let store = LocalStore::open(dir.path(), 1 << 20).unwrap();
        let mut first = partial(&store, &outboard);
        assert_eq!(store.usage().used, data.len() as u64);
        append(&mut first, &outboard, &data, 2);
        assert!(matches!(
            store.begin_partial(&outboard),
            Err(StoreError::Busy)
        ));
        assert!(!store.contains(&outboard.root()));
        drop(first);
        assert_eq!(store.usage().used, 2 * GROUP_LEN as u64);
        drop(store);

        let store = LocalStore::open(dir.path(), 1 << 20).unwrap();
        let mut second = partial(&store, &outboard);
        assert_eq!(second.position(), 2 * GROUP_LEN as u64);
        append(&mut second, &outboard, &data, 2);
        let pinned = second.commit().unwrap();
        assert_eq!(fs::read(pinned.path()).unwrap(), data);
        assert!(fs::metadata(pinned.path())
            .unwrap()
            .permissions()
            .readonly());
        assert_eq!(store.usage().used, data.len() as u64);
        assert_eq!(files_in(&dir.path().join(PARTIAL_DIR)), 0);
        assert!(matches!(
            store.begin_partial(&outboard),
            Ok(Begin::Cached(_))
        ));
    }

    #[test]
    fn tampered_partial_is_cut_back_to_the_last_good_group() {
        let (_dir, store) = store(1 << 20);
        let data = sample(1, GROUP_LEN * 4);
        let outboard = Outboard::create(&data).unwrap();
        let mut first = partial(&store, &outboard);
        append(&mut first, &outboard, &data, 3);
        let path = first.path();
        drop(first);
        let mut bytes = fs::read(&path).unwrap();
        bytes[GROUP_LEN + 5] ^= 1;
        fs::write(&path, bytes).unwrap();
        let second = partial(&store, &outboard);
        assert_eq!(second.position(), GROUP_LEN as u64);
        assert_eq!(fs::metadata(&path).unwrap().len(), GROUP_LEN as u64);
    }

    #[test]
    fn changed_prefix_cannot_be_published_even_after_all_groups_arrive() {
        let (_dir, store) = store(1 << 20);
        let data = sample(1, GROUP_LEN * 3);
        let outboard = Outboard::create(&data).unwrap();
        let mut first = partial(&store, &outboard);
        append(&mut first, &outboard, &data, 3);
        let mut other = OpenOptions::new().write(true).open(first.path()).unwrap();
        other.seek(SeekFrom::Start(GROUP_LEN as u64)).unwrap();
        other.write_all(&[data[GROUP_LEN] ^ 1]).unwrap();
        drop(other);
        assert!(matches!(first.commit(), Err(StoreError::HashMismatch)));
        assert!(!store.contains(&outboard.root()));
        let mut resumed = partial(&store, &outboard);
        assert_eq!(resumed.position(), GROUP_LEN as u64);
        append(&mut resumed, &outboard, &data, 2);
        assert_eq!(fs::read(resumed.commit().unwrap().path()).unwrap(), data);
    }

    #[cfg(unix)]
    #[test]
    fn resuming_a_hard_link_never_truncates_the_other_file() {
        let (dir, store) = store(1 << 20);
        let data = sample(1, GROUP_LEN * 2);
        let outboard = Outboard::create(&data).unwrap();
        let unrelated = dir.path().join("unrelated");
        fs::write(&unrelated, b"unchanged").unwrap();
        fs::hard_link(&unrelated, store.0.partial_path(&outboard.root())).unwrap();
        let mut download = partial(&store, &outboard);
        append(&mut download, &outboard, &data, 2);
        download.commit().unwrap();
        assert_eq!(fs::read(unrelated).unwrap(), b"unchanged");
    }

    #[cfg(unix)]
    #[test]
    fn partial_path_replacement_cannot_publish_or_chmod_an_unrelated_file() {
        let (dir, store) = store(1 << 20);
        let data = sample(1, GROUP_LEN);
        let outboard = Outboard::create(&data).unwrap();
        let mut download = partial(&store, &outboard);
        append(&mut download, &outboard, &data, 1);
        let unrelated = dir.path().join("unrelated");
        fs::write(&unrelated, b"unchanged").unwrap();
        remove(&download.path()).unwrap();
        std::os::unix::fs::symlink(&unrelated, download.path()).unwrap();
        assert!(matches!(
            download.commit(),
            Err(StoreError::UnsafeLayout(_))
        ));
        assert!(!store.contains(&outboard.root()));
        assert!(!fs::metadata(&unrelated).unwrap().permissions().readonly());
        assert_eq!(fs::read(&unrelated).unwrap(), b"unchanged");
    }

    #[cfg(unix)]
    #[test]
    fn metadata_writes_do_not_follow_preexisting_links() {
        let (dir, store) = store(1 << 20);
        let hash = blake3::hash(b"pack");
        let unrelated = dir.path().join("unrelated");
        fs::write(&unrelated, b"unchanged").unwrap();
        for temp in ["1.ltoc", "2.obao"] {
            std::os::unix::fs::symlink(&unrelated, store.root().join(TMP_DIR).join(temp)).unwrap();
        }
        assert!(store.cache_manifest(&hash, b"manifest").is_err());
        assert!(store.cache_outboard(&hash, b"tree").is_err());
        assert_eq!(fs::read(&unrelated).unwrap(), b"unchanged");
    }

    #[test]
    fn reopened_readonly_object_is_verified_before_a_cache_hit() {
        let (dir, store) = store(1 << 20);
        let data = sample(1, GROUP_LEN);
        let outboard = Outboard::create(&data).unwrap();
        let path = put(&store, &data).path();
        drop(store);
        remove(&path).unwrap();
        fs::write(&path, sample(2, data.len())).unwrap();
        set_read_only(&path).unwrap();
        let store = LocalStore::open(dir.path().join("cas"), 1 << 20).unwrap();
        let download = partial(&store, &outboard);
        assert_eq!(download.position(), 0);
        assert!(!store.contains(&outboard.root()));
        assert!(!path.exists());
    }

    #[test]
    fn partial_rejects_foreign_out_of_order_and_incomplete_data() {
        let (_dir, store) = store(1 << 20);
        let data = sample(1, GROUP_LEN * 2);
        let outboard = Outboard::create(&data).unwrap();
        let other = sample(2, GROUP_LEN * 2);
        let other_outboard = Outboard::create(&other).unwrap();
        let mut partial = partial(&store, &outboard);
        let foreign = other_outboard.verify_group(0, &other[..GROUP_LEN]).unwrap();
        assert!(matches!(
            partial.append(&foreign),
            Err(StoreError::WrongObject)
        ));
        let second = outboard
            .verify_group(GROUP_LEN as u64, &data[GROUP_LEN..])
            .unwrap();
        assert!(matches!(
            partial.append(&second),
            Err(StoreError::OutOfOrder {
                expected: 0,
                got: 16384
            })
        ));
        assert!(matches!(
            partial.commit(),
            Err(StoreError::Incomplete {
                have: 0,
                need: 32768
            })
        ));
        // 一个字节都没写进去的半成品不留痕迹。
        assert_eq!(store.usage().used, 0);
        assert_eq!(files_in(&store.root().join(PARTIAL_DIR)), 0);
    }

    #[test]
    fn idle_partials_are_evicted_before_objects() {
        let capacity = 4 * GROUP_LEN as u64;
        let (_dir, store) = store(capacity);
        let data = sample(1, GROUP_LEN * 2);
        let outboard = Outboard::create(&data).unwrap();
        let mut idle = partial(&store, &outboard);
        append(&mut idle, &outboard, &data, 1);
        drop(idle);
        let kept = sample(2, GROUP_LEN);
        drop(put(&store, &kept));
        drop(put(&store, &sample(3, GROUP_LEN * 3)));
        assert!(store.contains(&blake3::hash(&kept)));
        assert_eq!(store.usage().used, capacity);
        assert_eq!(files_in(&store.root().join(PARTIAL_DIR)), 0);
    }

    #[test]
    fn concurrent_puts_keep_accounting_consistent() {
        let (_dir, store) = store(1 << 20);
        let data: Vec<_> = (0..4).map(|seed| sample(seed, 3000)).collect();
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    for data in &data {
                        let pinned = put(&store, data);
                        assert_eq!(&fs::read(pinned.path()).unwrap(), data);
                    }
                });
            }
        });
        assert_eq!(store.usage().objects, 4);
        assert_eq!(store.usage().used, 12_000);
        assert_eq!(files_in(&store.root().join(TMP_DIR)), 0);
        assert_eq!(store.shrink_to(0), 0);
    }

    #[cfg(unix)]
    #[test]
    fn hard_linked_objects_and_symlinked_prefixes_are_respected() {
        let (dir, store) = store(1 << 20);
        let linked = put(&store, &sample(1, 1000));
        fs::hard_link(linked.path(), dir.path().join("workspace")).unwrap();
        drop(linked);
        drop(put(&store, &sample(2, 1000)));
        assert_eq!(store.shrink_to(0), 1000);

        let data = sample(3, 1000);
        let hash = blake3::hash(&data);
        let prefix = store.0.object_path(&hash);
        let prefix = prefix.parent().unwrap();
        let _ = fs::remove_dir(prefix);
        std::os::unix::fs::symlink(dir.path(), prefix).unwrap();
        assert!(matches!(
            store.put_bytes(hash, &data),
            Err(StoreError::UnsafeLayout(_))
        ));
        assert_eq!(store.usage().used, 1000);
    }
}
