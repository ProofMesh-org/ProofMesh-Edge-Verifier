//! 本地只读 CAS：对象存为 `<前两位十六进制>/<64 位十六进制>`，内容的 BLAKE3 即文件名。
//!
//! 所有写入都先落在根目录内部的临时文件，校验、fsync、设只读之后才改名为正式对象，
//! 因此正式路径上不会出现未校验或不完整的内容。临时文件放在根目录内部，也使 Windows 上的
//! 新文件能继承根目录授予沙箱的只读 ACE。
//!
//! 取出的对象以 [`Pinned`] 持有，持有期间不会被淘汰。沙箱从 CAS 硬链接文件时，
//! 应在工作区销毁之前一直持有对应的 [`Pinned`]。

mod eviction;
mod filesystem;
mod metadata;
mod objects;
mod partial;

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::SystemTime;

use blake3::Hash;

pub use crate::cold_tier::ColdUsage;
use crate::packfile::FileKind;
pub(crate) use filesystem::{
    ensure_dir, has_other_links, hex_name, remove, set_read_only, sync_dir,
};
use filesystem::{hash_file, relative_path};

const TMP_DIR: &str = ".tmp";
const PARTIAL_DIR: &str = ".partial";
const MANIFEST_DIR: &str = ".ltoc";
const OUTBOARD_DIR: &str = ".obao";
/// 即便原来是公开包，收到私有派单后也不能再自动做种。标记只记根哈希。
const PRIVATE_PACK_DIR: &str = ".private-packs";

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

/// 一个被固定的对象，存在期间不会被淘汰。
pub struct Pinned {
    store: LocalStore,
    hash: Hash,
    stamp: FileStamp,
    generation: u64,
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
}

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

#[cfg(test)]
mod tests;
