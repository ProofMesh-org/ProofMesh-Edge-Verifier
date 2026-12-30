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
use crate::inflight_gate::{GateError, InflightRawGate};
use crate::local_store::{LocalStore, Pinned, ResolvedFile, StoreError};
use crate::packfile::{
    Dictionary, FileEntry, ModuleLayout, PackError, TrustRootLedgerError, TrustStore,
    UnpackerLimits, VerifiedManifest, MAX_LCAS_LEN,
};

mod admission;
mod delta;
mod documents;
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

impl Default for FetchConfig {
    fn default() -> Self {
        Self {
            allow_loopback_http: false,
            max_redirects: 5,
            max_attempts: 5,
            backoff_base: Duration::from_millis(500),
            coalesce_gap: 128 * 1024,
            // 64 MiB covers 100% of real 40-61.6 MiB base packs in 1 streaming GET
            // (-74% Range requests on cold start), kept low-RAM by rolling-window unpack.
            max_request_len: 64 * 1024 * 1024,
            max_object_len: MAX_LCAS_LEN,
            connect_timeout: Duration::from_secs(10),
            idle_timeout: Duration::from_secs(30),
            min_bytes_per_sec: 32 * 1024,
            keep_packs: false,
            delta_budget: Duration::from_secs(30),
        }
    }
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

impl From<GateError> for FetchError {
    fn from(error: GateError) -> Self {
        match error {
            GateError::Cancelled => Self::Cancelled,
            GateError::Deadline => Self::DeltaBudgetExpired,
            GateError::Limit => PackError::LimitExceeded("unpack workspace").into(),
        }
    }
}

impl From<BaoError> for FetchError {
    fn from(error: BaoError) -> Self {
        // 落盘回调的错误经过 BaoError::Sink 传出，这里还原，避免磁盘故障被当成校验失败。
        match error {
            BaoError::Sink(error) => match error.downcast::<StoreError>() {
                Ok(error) => Self::Store(error),
                Err(error) => Self::Store(StoreError::Io(error)),
            },
            error => Self::Bao(error),
        }
    }
}

impl FetchError {
    /// 只有实际被拒绝的请求携带预签名时，调用方才应尝试更新授权。
    /// 403 也可能表示对象不存在，调用方须限制更新次数。
    pub fn is_presigned_access_denied(&self) -> bool {
        matches!(
            self,
            Self::Status {
                status: 401 | 403,
                presigned: true,
                ..
            }
        )
    }

    pub fn kind(&self) -> FetchErrorKind {
        use FetchErrorKind as Kind;
        match self {
            // 对象存储对无权列目录的请求用 403 表示不存在。
            Self::Status {
                status: 401 | 403 | 404 | 410,
                ..
            } => Kind::Missing,
            Self::Status { .. }
            | Self::Transport { .. }
            | Self::BadResponse { .. }
            | Self::TooManyRedirects
            | Self::DeltaBudgetExpired => Kind::Network,
            Self::BadUrl(_) => Kind::Refused,
            Self::Cancelled => Kind::Cancelled,
            Self::Pack(PackError::MissingModule(_)) | Self::Store(StoreError::MissingFile(_)) => {
                Kind::Missing
            }
            Self::TooLarge { .. } | Self::Bao(_) | Self::Pack(_) => Kind::Untrusted,
            Self::Ledger(TrustRootLedgerError::Io(error))
                if matches!(
                    error.kind(),
                    io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded
                ) =>
            {
                Kind::StorageFull
            }
            Self::Ledger(TrustRootLedgerError::Io(_) | TrustRootLedgerError::UnsafeLayout(_)) => {
                Kind::Storage
            }
            Self::Ledger(_) => Kind::Untrusted,
            Self::Store(StoreError::CapacityExceeded { .. }) => Kind::StorageFull,
            Self::Store(StoreError::Io(error))
                if matches!(
                    error.kind(),
                    io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded
                ) =>
            {
                Kind::StorageFull
            }
            Self::Store(_) => Kind::Storage,
        }
    }

    /// 哈希不符、签名不符和协议错误重试也不会变好，换源由调用方决定。
    fn is_transient(&self) -> bool {
        match self {
            Self::Transport { .. } => true,
            Self::Status { status, .. } => matches!(status, 408 | 429 | 500..=599),
            _ => false,
        }
    }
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

impl HttpFetcher {
    pub fn new(config: FetchConfig) -> Self {
        Self::with_unpack_gate(
            config,
            UnpackerLimits::default(),
            Arc::new(InflightRawGate::default_gate()),
        )
    }

    pub fn with_unpack_gate(
        config: FetchConfig,
        limits: UnpackerLimits,
        gate: Arc<InflightRawGate>,
    ) -> Self {
        // 沿用项目的 ring TLS 提供者，包的完整性另由签名与 bao 保证。
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls = ureq::tls::TlsConfig::builder()
            .unversioned_rustls_crypto_provider(provider)
            .build();
        let mut builder = ureq::Agent::config_builder()
            .tls_config(tls)
            .https_only(!config.allow_loopback_http)
            .http_status_as_error(false)
            .max_redirects(0)
            .max_redirects_will_error(false)
            // Prevent TLS-handshake thrashing when parallelizing 46-pack fetches (default=3).
            .max_idle_connections(32)
            .max_idle_connections_per_host(16)
            .no_delay(true)
            .timeout_connect(Some(config.connect_timeout))
            .timeout_recv_response(Some(config.idle_timeout))
            .timeout_per_read(Some(config.idle_timeout));
        if config.allow_loopback_http {
            builder = builder.proxy(None);
        }
        Self {
            gate,
            limits,
            delta_origin: None,
            delta_deadline: None,
            request_deadline: None,
            delta_stats: Arc::default(),
            agent: builder.build().into(),
            config,
            cancel: Arc::default(),
            source: None,
        }
    }

    /// 返回先从 `source` 取大对象、不足部分再走 HTTPS 的克隆。清单、信任根和 `.obao`
    /// 始终只走 HTTPS。
    pub fn with_source(&self, source: Arc<dyn RangeSource>) -> Self {
        Self {
            source: Some(source),
            ..self.clone()
        }
    }

    /// 返回受 `cancel` 控制的克隆，置位后约 0.1 秒内以 [`FetchError::Cancelled`]
    /// 返回，即使对端没有任何响应。已校验的半成品留作续传。
    pub fn with_cancel(&self, cancel: Arc<AtomicBool>) -> Self {
        Self {
            cancel,
            ..self.clone()
        }
    }

    fn new_delta_deadline(&self) -> Instant {
        Instant::now() + self.config.delta_budget.min(Duration::from_secs(60))
    }

    /// Start one job's optional-update budget. Source clones, all base and
    /// overlay packs, and any retries share the same monotonic deadline.
    pub fn for_preparation(&self, cancel: Arc<AtomicBool>) -> Self {
        let mut fetcher = self.with_cancel(cancel);
        fetcher.delta_deadline = Some(self.new_delta_deadline());
        fetcher
    }

    fn check_cancel(&self) -> Result<(), FetchError> {
        request_time(&self.cancel, self.request_deadline).map(|_| ())
    }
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
