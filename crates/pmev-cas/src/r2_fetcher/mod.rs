//! HTTPS 回源：合并 Range 请求、断点续传，字节先过 bao 或签名校验才交给调用方或落盘。
//!
//! 对象存储与 GitHub Release 都只当作不可信的字节源，不附加身份凭据。
//! R2 预签名 GET 地址只用于原请求，禁止重定向。公开地址逐跳检查，错误只记录源站。

use std::collections::HashMap;
use std::io;
use std::ops::Range;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use blake3::Hash;

use crate::bao_verify::{BaoError, Outboard, VerifiedGroup};
#[cfg(test)]
use crate::inflight_gate::GateError;
use crate::inflight_gate::InflightRawGate;
use crate::local_store::{LocalStore, Pinned, ResolvedFile, StoreError};
use crate::packfile::{
    Dictionary, FileEntry, ModuleLayout, PackError, TrustRootLedgerError, TrustStore,
    UnpackerLimits, VerifiedManifest,
};

mod admission;
mod client;
mod delta;
mod documents;
mod error;
mod install;
mod origin;
mod ranges;
mod selection;
mod transport;

pub use origin::is_presigned_pack;
pub use ranges::plan_ranges;

/// 单次 [`HttpFetcher::rotate_ledger`] 最多顺序推进的信任根版本数，防止极大的目标版本拖垮节点。
pub const MAX_TRUST_ROOT_ROTATION_STEPS: u64 = 64;

/// 等待数据和退避期间检查取消标志的间隔。
const CANCEL_POLL: Duration = Duration::from_millis(100);

#[derive(Clone, Debug)]
pub struct FetchConfig {
    /// 仅供测试：允许对回环 IP 字面量使用明文 HTTP，同时忽略代理环境变量。
    pub allow_loopback_http: bool,
    pub max_redirects: u32,
    /// 连续多少次没有进展后放弃。
    pub max_attempts: u32,
    pub backoff_base: Duration,
    /// 两段需要的数据相隔不超过此值时合并为一次请求。
    pub coalesce_gap: u64,
    /// 合并后单次请求的上限；单个文件更大时仍整体请求。
    pub max_request_len: u64,
    pub max_object_len: u64,
    pub connect_timeout: Duration,
    /// 等待响应头，或两次读到数据之间的最长间隔。
    pub idle_timeout: Duration,
    /// 响应体总时限为 30 秒加上按此速率传完所需的时间，防止对端无限慢发。
    pub min_bytes_per_sec: u64,
    /// 需要的内容超过包的一半时，把整个 `.lcas` 也留在 CAS 里，供 P2P 分享。
    /// 默认关闭，因为同一内容会占两份空间。
    pub keep_packs: bool,
    /// Wall time for optional updates across a preparation. Capped at
    /// 60 seconds. Zero skips all delta requests.
    pub delta_budget: Duration,
}

#[derive(Debug, thiserror::Error)]
pub enum FetchError {
    #[error("refused url: {0}")]
    BadUrl(&'static str),
    #[error("too many redirects")]
    TooManyRedirects,
    #[error("{url}: http status {status}")]
    Status {
        url: String,
        status: u16,
        retry_after: Option<Duration>,
        /// 已判定请求本身带 SigV4 签名，不保留其查询参数。
        presigned: bool,
    },
    #[error("{url}: {reason}")]
    Transport { url: String, reason: String },
    #[error("{url}: {reason}")]
    BadResponse { url: String, reason: &'static str },
    #[error("content exceeds the {limit} byte limit")]
    TooLarge { limit: u64 },
    #[error("optional delta budget exhausted")]
    DeltaBudgetExpired,
    #[error("download cancelled")]
    Cancelled,
    #[error(transparent)]
    Bao(BaoError),
    #[error(transparent)]
    Pack(#[from] PackError),
    #[error(transparent)]
    Ledger(#[from] TrustRootLedgerError),
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// 供调用方决定如何上报与处理的错误类别。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FetchErrorKind {
    /// 连接、超时或服务器异常，换源或稍后重试可能成功。
    Network,
    /// 源站没有该对象，或清单、本地 CAS 中缺少所需文件。
    Missing,
    /// 签名、哈希或任务要求不符。
    Untrusted,
    StorageFull,
    Storage,
    /// 地址不符合策略，未发出请求。
    Refused,
    Cancelled,
}

/// 一个包的下载来源。
#[derive(Clone, Copy)]
pub struct PackSource<'a> {
    pub lcas_url: &'a str,
    pub manifest: &'a VerifiedManifest,
    pub outboard: &'a Outboard,
    pub dictionary: Option<&'a Dictionary>,
}

/// 装入 CAS 的一个模块。各文件由 [`Pinned`] 固定，用完之前不要丢弃。
#[derive(Debug)]
pub struct InstalledModule {
    pub name: String,
    pub layout: ModuleLayout,
    /// 清单为该模块列出的全部文件。
    pub files: Vec<ResolvedFile>,
}

/// HTTPS 之外的可选字节源，例如 P2P。
///
/// 实现从 `range` 起点开始按顺序把已校验的组交给 `sink`，随时可以停下，剩余部分由 HTTPS
/// 补齐。自身的失败不算错误，只有 `sink` 返回的错误需要原样传出；`cancel` 置位后应尽快返回。
pub trait RangeSource: Send + Sync {
    fn stream(
        &self,
        outboard: &Outboard,
        range: Range<u64>,
        cancel: &AtomicBool,
        sink: &mut dyn FnMut(VerifiedGroup<'_>) -> io::Result<()>,
    ) -> io::Result<()>;
}

// Only the delta-only clone attaches the deadline to HTTP and admission
// waits. The parent keeps its original job cancellation and full-fetch policy.
fn request_time(
    cancel: &AtomicBool,
    deadline: Option<Instant>,
) -> Result<Option<Duration>, FetchError> {
    if cancel.load(Ordering::Relaxed) {
        return Err(FetchError::Cancelled);
    }
    let left = deadline.map(|t| t.saturating_duration_since(Instant::now()));
    if left == Some(Duration::ZERO) {
        return Err(FetchError::DeltaBudgetExpired);
    }
    Ok(left)
}

/// 阻塞式下载器，可在多个线程间共享，克隆共用连接池。
#[derive(Clone)]
pub struct HttpFetcher {
    delta_origin: Option<String>,
    delta_deadline: Option<Instant>,
    request_deadline: Option<Instant>,
    delta_stats: Arc<DeltaStats>,
    gate: Arc<InflightRawGate>,
    limits: UnpackerLimits,
    agent: ureq::Agent,
    config: FetchConfig,
    cancel: Arc<AtomicBool>,
    source: Option<Arc<dyn RangeSource>>,
}

/// Optional delta failures are counted separately from transport misses.
/// Never include URLs, bearer grants or raw bytes in diagnostics.
#[derive(Default)]
pub struct DeltaStats {
    pub installed: AtomicUsize,
    pub unavailable: AtomicUsize,
    pub invalid: AtomicUsize,
}

struct DeltaInstall<'a> {
    origin: &'a str,
    target: &'a VerifiedManifest,
    outboard: &'a Outboard,
    trust: &'a TrustStore,
    store: &'a LocalStore,
}

#[derive(Clone, Copy)]
struct Group<'a> {
    module: &'a str,
    files: &'a [FileEntry],
    raw_len: u64,
}

impl<'a> Group<'a> {
    fn new(module: &'a str, files: &'a [FileEntry]) -> Result<Self, PackError> {
        let raw_len = files
            .iter()
            .try_fold(0u64, |n, f| n.checked_add(f.raw_len))
            .filter(|&len| len > 0 && len <= crate::packfile::MAX_GROUP_RAW_LEN)
            .ok_or(PackError::LimitExceeded("group raw bytes"))?;
        Ok(Self {
            module,
            files,
            raw_len,
        })
    }

    fn leader(&self) -> &FileEntry {
        &self.files[0]
    }
    fn stored_range(&self) -> Range<u64> {
        self.leader().stored_range()
    }
}

#[derive(Default)]
struct InstallPlan<'a> {
    pins: HashMap<Hash, Pinned>,
    missing: Vec<Group<'a>>,
}

#[cfg(test)]
#[allow(clippy::single_range_in_vec_init)]
pub(crate) mod tests;
