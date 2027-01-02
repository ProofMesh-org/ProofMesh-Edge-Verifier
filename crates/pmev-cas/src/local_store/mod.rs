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
mod open;
mod partial;
mod stamps;

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::SystemTime;

use blake3::Hash;

pub use crate::cold_tier::ColdUsage;
use crate::packfile::FileKind;
use filesystem::relative_path;
pub(crate) use filesystem::{
    ensure_dir, has_other_links, hex_name, remove, set_read_only, sync_dir,
};
pub(crate) use objects::ObjectWriter;
#[cfg(target_os = "linux")]
use stamps::link_identity;
use stamps::{verification_stamp, FileStamp, VerificationStamp};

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

struct Object {
    stamp: FileStamp,
    last_use: u64,
    pins: u64,
    /// 同一哈希被移除后重新放入时编号不同，旧的 [`Pinned`] 不会误减新对象的计数。
    generation: u64,
    /// 只在本进程中记忆校验结果。重启后首次使用、只读文件被替换或改写时必须重算。
    verified: Option<VerificationStamp>,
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
    _lock: open::StoreLock,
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

#[cfg(test)]
mod tests;
