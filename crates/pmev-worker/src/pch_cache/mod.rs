//! 本机严格隔离的只读 PCH 快照缓存（Lean 4.36.0 `--incr-header-save` / `--incr-load`）。
//!
//! # 红队安全不变量（不可违背）
//! 1. **绝对本地隔离，禁止跨节点分发**：`.snap`（`olean v3` compacted region）内嵌大量
//!    `TAG_CLOSURE` 函数指针重定位表与本机共享库绝对路径，截断或篡改会直接触发 `SIGSEGV` /
//!    `0xC0000005`。因此 `pch_dir` 与 CAS / P2P 彻底隔离，永不上传、下载或跨机共享。
//! 2. **完整选项与环境绑定**：Lean 4.36.0 `--incr-load` 快路径会静默忽略加载时传入的全部
//!    `-D*` 选项、`--setup` 与 `--trust`。缓存键对工具链版本/路径/可执行文件哈希、持久化基座
//!    标识与绝对路径、全部规范化排序的 `-D*` 选项、`--setup` 内容哈希、`--trust` 值与零宽容
//!    规范化 `import` 头做带长度前缀的 BLAKE3。
//! 3. **Single-Flight + 有界热度追踪**：同键并发构建只放行单个 `BuildGuard`（RAII 保证异常/
//!    panic 时必然释放）；`seen_hits` 有严格容量上限，防止长尾唯一头导致内存泄漏。
//! 4. **纯头构建 + 两阶段原子发布**：构建快照只向沙箱喂入经零宽容提取的纯 `import` 头（绝不
//!    执行用户正文），核验 `report.outputs` 并以防跟随符号链接的方式直接新建文件复制到
//!    `pch_dir`（确保 Windows 继承 `grant_read_only` ACL），先原子 `rename` `.deps` 再原子
//!    `rename` `.snap`，并在 Unix 上设为 `0o444` 只读权限。
//! 5. **Drop-only 引用计数淘汰**：淘汰或毒化仅从索引摘除并标记 `evicted`，待所有正在运行
//!    的沙箱释放 `Arc<SnapHandle>` 后由最后一次 `Drop` 删除磁盘文件，消除并发删在跑快照的
//!    TOCTOU；且每次发布使用单调递增代号 `<hex>-<gen>`，新旧快照互不覆盖。
//! 6. **非证明拒绝异常自动毒化冷重试**：`--incr-load` 遇到 `Signaled`、Windows NTSTATUS 崩溃
//!    （如 `0xC0000005`）或非正常证明报错时立即毒化缓存条目并冷编重试一次；正常证明拒绝
//!    （`Exited(1)` + 有效 JSON 错误诊断）与资源超限绝不误毒化健康快照。

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::{Arc, Mutex, PoisonError, Weak};

use pmev_cas::Hash;
use pmev_sandbox::limits::{GIB, MIB};
use pmev_sandbox::outcome::{ExecReport, Termination};

use crate::config::create_private_dir;
#[cfg(windows)]
use crate::host::allow_toolchain;
use crate::lean_engine::simplified;
use crate::verdict::{parse_messages, stopped_by_limits};

mod files;
mod key;
mod probe;
mod snapshot;

use files::{clean_stale_files, hash_regular_file, is_regular_non_symlink};
pub use key::{derive_snap_key, extract_d_options, extract_setup_and_trust, SnapKeyInputs};
pub use probe::*;

/// 默认本机 PCH 缓存磁盘上限（2 GiB，可容纳 ~30 份 Stdlib/Lean 或 ~4 份 Mathlib 快照）。
pub const DEFAULT_PCH_MAX_BYTES: u64 = 2 * GIB;
/// 同一规范化头至少命中几次后才触发构建，过滤长尾一次性 import 头。
pub const DEFAULT_PCH_MIN_HITS: u32 = 2;
/// 热度计数表上限，防止海量唯一头造成无界内存增长。
pub const DEFAULT_PCH_MAX_TRACKED_HEADERS: usize = 2_048;
/// 单份快照允许的最大体积（512 MiB），防止异常产物撑爆缓存。
pub const MAX_SINGLE_SNAP_BYTES: u64 = 512 * MIB;

pub const SNAP_OUTPUT_NAME: &str = "header.snap";
pub const DEPS_OUTPUT_NAME: &str = "header.snap.deps";
pub const LEAN_IMPORT_WORKERS_ENV: &str = "LEAN_IMPORT_WORKERS";
pub const DEFAULT_IMPORT_WORKERS: &str = "4";

/// 本机 PCH 缓存配置。
#[derive(Debug, Clone)]
pub struct PchCacheConfig {
    /// 独立于 CAS/P2P 的本机只读快照目录（例如 `<cache>/pch`）。
    pub dir: PathBuf,
    /// 快照总磁盘上限（字节）。
    pub max_bytes: u64,
    /// 触发构建前需要观察到的最小命中次数（`>= 1`）。
    pub min_hits_to_build: u32,
    /// `seen_hits` 热度追踪表条目上限（`>= 1`）。
    pub max_tracked_headers: usize,
}

impl PchCacheConfig {
    pub fn new(dir: PathBuf) -> Self {
        Self {
            dir,
            max_bytes: DEFAULT_PCH_MAX_BYTES,
            min_hits_to_build: DEFAULT_PCH_MIN_HITS,
            max_tracked_headers: DEFAULT_PCH_MAX_TRACKED_HEADERS,
        }
    }
}

/// 规范化头类型：严格区分传统非 `module` 与 Lean 4.36.0 `module` 头。
///
/// 实测（Wave 4 Part C）：将 `Classic` `.snap` 误用于 `Module` 源码（或反向）不会报错，
/// 而是静默触发慢路径重载并将 PeakWS 推高至 `1,722–1,859 MiB`（`11.0×–13.8×`），因此
/// `HeaderKind` 必须作为独立域标签进入 BLAKE3 缓存键。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HeaderKind {
    Classic,
    Module,
}

/// 经零宽容提取器验证的规范化导入头。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalHeader {
    pub kind: HeaderKind,
    pub text: String,
}

/// 持久化只读库作用域：决定当前作业能否安全使用本地 PCH 快照。
///
/// `.snap.deps` 会固化导入 `.olean` 的绝对路径，因此只能绑定到跨作业持久存在的只读库目录
/// （工具链内置库，或 Agent #9 的持久化 `CachedBaseView`），绝不能指向临时 `pmev-job-<lease>/lib`。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StableLibScope {
    pub base_view_key: Hash,
    pub stable_lib_dir: Option<PathBuf>,
}

impl StableLibScope {
    /// 纯工具链标准库作用域（无每任务外部依赖）。
    pub fn toolchain_only() -> Self {
        Self {
            base_view_key: Hash::from([0u8; 32]),
            stable_lib_dir: None,
        }
    }

    /// 叠加持久化只读 `CachedBaseView` 时的库作用域（要求真实存在且非符号链接目录）。
    pub fn with_base_view(base_view_key: Hash, lib_dir: PathBuf) -> Option<Self> {
        fs::symlink_metadata(&lib_dir)
            .is_ok_and(|meta| !meta.file_type().is_symlink() && meta.is_dir())
            .then_some(Self {
                base_view_key,
                stable_lib_dir: Some(lib_dir),
            })
    }
}

/// 判断一次使用 `--incr-load` 的沙箱运行是否因快照异常而应立即毒化并冷编重试。
///
/// 正常证明通过、资源/超时上限以及有效 JSON 诊断的证明拒绝（`Exited(1)`）绝不触发毒化。
/// 注意：严禁使用过宽前缀 `"failed to "`，以免误伤 Lean 常见的正常证明报错
/// （如 `failed to synthesize ...`、`failed to rewrite`、`failed to prove`）。
pub fn should_poison_pch_and_retry(report: &ExecReport, memory_bytes: u64) -> bool {
    if report.success() || stopped_by_limits(report, memory_bytes).is_some() {
        return false;
    }
    match report.termination {
        Termination::Signaled(_) => true,
        Termination::Killed(_) => false,
        Termination::Exited(code) if code < 0 => true, // Windows NTSTATUS 崩溃码（如 0xC0000005）
        Termination::Exited(_) => {
            let messages = parse_messages(&report.stdout.bytes);
            let has_import_or_snapshot_error = messages.iter().any(|m| {
                m.severity == "error"
                    && [
                        "unknown module prefix ",
                        "object file ",
                        "failed to load ",
                        "failed to read ",
                        "failed to open ",
                        "failed to map ",
                        "failed to import ",
                        "import ",
                        "invalid snapshot",
                    ]
                    .iter()
                    .any(|prefix| m.data.starts_with(prefix))
            });
            if has_import_or_snapshot_error {
                return true;
            }
            let has_proof_error = messages.iter().any(|m| m.severity == "error");
            !has_proof_error
        }
    }
}

/// 一份已原子发布的只读快照句柄。
///
/// 淘汰或毒化仅设置 `evicted = true`；只有当最后一个 `Arc<SnapHandle>` 离开作用域时
/// 才由 `Drop` 删除磁盘文件，彻底杜绝并发删在跑快照的 TOCTOU 竞争。
#[derive(Debug)]
pub struct SnapHandle {
    key: Hash,
    #[cfg_attr(target_os = "linux", allow(dead_code))]
    root: PathBuf,
    snap_path: PathBuf,
    deps_path: PathBuf,
    bytes: u64,
    evicted: AtomicBool,
}

/// 缓存查询结果：直接复用、当前线程独家构建，或跳过（冷编）。
pub enum PchPlan<'a> {
    Use(Arc<SnapHandle>),
    Build(BuildGuard<'a>),
    Skip,
}

/// Single-Flight 构建守卫：无论构建成功、失败或 panic，丢弃时必然清除 `in_flight` 占位。
pub struct BuildGuard<'a> {
    cache: &'a PchCache,
    key: Hash,
    released: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg(test)]
pub struct PchCacheStats {
    pub entry_count: usize,
    pub total_bytes: u64,
    pub in_flight_count: usize,
    pub tracked_headers_count: usize,
}

struct CachedEntry {
    handle: Arc<SnapHandle>,
    last_used: u64,
}

struct HeaderHistory {
    /// None 表示已确认固定地址冲突，在本条记录被淘汰前跳过构建。
    hits: Option<u32>,
    last_used: u64,
    /// 即使快照已被挤出，也能核对迟到的报告。弱引用不延迟磁盘文件清理。
    latest: Weak<SnapHandle>,
    failed: bool,
}

#[derive(Default)]
struct CacheState {
    entries: HashMap<Hash, CachedEntry>,
    total_bytes: u64,
    tick: u64,
    in_flight: HashSet<Hash>,
    seen_hits: HashMap<Hash, HeaderHistory>,
}

impl CacheState {
    /// 命中计数和冲突记录共用同一个有界 LRU。
    fn track_header(&mut self, key: Hash, capacity: usize) -> &mut HeaderHistory {
        if !self.seen_hits.contains_key(&key) && self.seen_hits.len() >= capacity {
            if let Some(oldest_key) = self
                .seen_hits
                .iter()
                .min_by_key(|(_, header)| header.last_used)
                .map(|(k, _)| *k)
            {
                self.seen_hits.remove(&oldest_key);
            }
        }
        let header = self.seen_hits.entry(key).or_insert_with(|| HeaderHistory {
            hits: Some(0),
            last_used: self.tick,
            latest: Weak::new(),
            failed: false,
        });
        header.last_used = self.tick;
        header
    }
}

/// 进程内线程安全的本地只读 PCH 快照缓存。
pub struct PchCache {
    root: PathBuf,
    max_bytes: u64,
    min_hits_to_build: u32,
    max_tracked_headers: usize,
    next_gen: AtomicU64,
    state: Mutex<CacheState>,
    exe_hashes: Mutex<HashMap<PathBuf, Hash>>,
}

impl PchCache {
    /// 打开或初始化隔离的本机只读 `pch_dir`，清理上次崩溃残留的临时/孤儿文件。
    pub fn open(config: PchCacheConfig) -> io::Result<Self> {
        create_private_dir(&config.dir)?;
        let root = simplified(fs::canonicalize(&config.dir)?);
        #[cfg(windows)]
        allow_toolchain(&root).map_err(|err| io::Error::other(err.to_string()))?;
        clean_stale_files(&root)?;
        Ok(Self {
            root,
            max_bytes: config.max_bytes.max(MIB),
            min_hits_to_build: config.min_hits_to_build.max(1),
            max_tracked_headers: config.max_tracked_headers.max(1),
            next_gen: AtomicU64::new(1),
            state: Mutex::default(),
            exe_hashes: Mutex::default(),
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// 计算并缓存工具链 `lean` 可执行文件的 BLAKE3 哈希。
    pub fn exe_hash(&self, lean_exe: &Path) -> io::Result<Hash> {
        {
            let guard = self
                .exe_hashes
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(hash) = guard.get(lean_exe) {
                return Ok(*hash);
            }
        }
        let hash = hash_regular_file(lean_exe, 512 * MIB)?;
        let mut guard = self
            .exe_hashes
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard.insert(lean_exe.to_path_buf(), hash);
        Ok(hash)
    }

    /// 查询缓存并给出执行计划：命中返回 `Use`，达到热度阈值且无并发构建时返回 `Build`，否则 `Skip`。
    pub fn lookup_or_plan(&self, key: Hash) -> PchPlan<'_> {
        let mut stale_to_drop: Option<Arc<SnapHandle>> = None;
        let plan = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            state.tick = state.tick.saturating_add(1);
            let now = state.tick;

            if let Some(entry) = state.entries.get_mut(&key) {
                if is_regular_non_symlink(&entry.handle.snap_path)
                    && is_regular_non_symlink(&entry.handle.deps_path)
                {
                    entry.last_used = now;
                    return PchPlan::Use(Arc::clone(&entry.handle));
                }
                if let Some(removed) = state.entries.remove(&key) {
                    state.total_bytes = state.total_bytes.saturating_sub(removed.handle.bytes);
                    removed.handle.mark_evicted();
                    stale_to_drop = Some(removed.handle);
                }
            }

            let header = state.track_header(key, self.max_tracked_headers);
            let Some(hits) = &mut header.hits else {
                return PchPlan::Skip;
            };
            *hits = hits.saturating_add(1);

            if *hits >= self.min_hits_to_build && state.in_flight.insert(key) {
                PchPlan::Build(BuildGuard {
                    cache: self,
                    key,
                    released: false,
                })
            } else {
                PchPlan::Skip
            }
        };
        drop(stale_to_drop);
        plan
    }

    /// 只摘除报错的那一代快照。固定依赖地址不会因重建而改变，避免隔次重建再失败。
    pub fn poison(&self, snap: &Arc<SnapHandle>, report: &ExecReport) {
        let key = snap.key();
        let conflict = snap.has_address_conflict(report);
        let dropped = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            // 同代普通异常只能清零一次，随后仍可由精确诊断升级为地址冲突。
            // 热度记录也已淘汰时无法证明代次，保守忽略迟报。
            let latest = match state.entries.get(&key) {
                Some(entry) => Arc::ptr_eq(&entry.handle, snap),
                None => state.seen_hits.get(&key).is_some_and(|header| {
                    (conflict || !header.failed) && header.latest.ptr_eq(&Arc::downgrade(snap))
                }),
            };
            if !latest || state.in_flight.contains(&key) {
                return;
            }
            state.tick = state.tick.saturating_add(1);
            let header = state.track_header(key, self.max_tracked_headers);
            header.hits = (!conflict).then_some(0);
            header.failed = true;
            header.latest = if conflict {
                Weak::new()
            } else {
                Arc::downgrade(snap)
            };
            state.entries.remove(&key).map(|removed| {
                state.total_bytes = state.total_bytes.saturating_sub(removed.handle.bytes);
                removed.handle.mark_evicted();
                removed.handle
            })
        };
        drop(dropped);
        if conflict {
            crate::log!(
                "PCH dependency base addresses overlap, skipping rebuild for this cache key"
            );
        }
    }

    #[cfg(test)]
    pub fn stats(&self) -> PchCacheStats {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        PchCacheStats {
            entry_count: state.entries.len(),
            total_bytes: state.total_bytes,
            in_flight_count: state.in_flight.len(),
            tracked_headers_count: state.seen_hits.len(),
        }
    }

    fn commit_handle(&self, key: Hash, handle: Arc<SnapHandle>) {
        let mut evicted_handles: Vec<Arc<SnapHandle>> = Vec::new();
        {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            state.in_flight.remove(&key);
            state.tick = state.tick.saturating_add(1);
            let now = state.tick;
            if let Some(header) = state.seen_hits.get_mut(&key) {
                header.latest = Arc::downgrade(&handle);
                header.failed = false;
            }

            if let Some(prev) = state.entries.remove(&key) {
                state.total_bytes = state.total_bytes.saturating_sub(prev.handle.bytes);
                prev.handle.mark_evicted();
                evicted_handles.push(prev.handle);
            }

            let new_bytes = handle.bytes;
            // LRU 淘汰：优先淘汰当前无人持有的空闲条目（strong_count == 1），绝不阻塞活跃沙箱。
            while state.total_bytes.saturating_add(new_bytes) > self.max_bytes
                && !state.entries.is_empty()
            {
                let victim = state
                    .entries
                    .iter()
                    .min_by_key(|(_, entry)| {
                        (Arc::strong_count(&entry.handle) > 1, entry.last_used)
                    })
                    .map(|(k, _)| *k);
                match victim {
                    Some(vk) => {
                        if let Some(removed) = state.entries.remove(&vk) {
                            state.total_bytes =
                                state.total_bytes.saturating_sub(removed.handle.bytes);
                            removed.handle.mark_evicted();
                            evicted_handles.push(removed.handle);
                        }
                    }
                    None => break,
                }
            }

            if state.total_bytes.saturating_add(new_bytes) <= self.max_bytes {
                state.total_bytes = state.total_bytes.saturating_add(new_bytes);
                state.entries.insert(
                    key,
                    CachedEntry {
                        handle,
                        last_used: now,
                    },
                );
            } else {
                // 极端情况下单份快照大于缓存预算：仍返回句柄供本次使用，但释放后立即删除。
                handle.mark_evicted();
            }
        }
        drop(evicted_handles);
    }
}

#[cfg(test)]
mod tests;
