//! `pmev-edge-v2` 的阻塞式客户端。
//!
//! 令牌只放在 `Authorization` 头里。客户端不跟随重定向，避免把令牌带到别的主机。
//! 错误类型只保存类别，不含地址、请求头或响应正文。

use std::fmt;
use std::hash::{BuildHasher, Hasher};
use std::io::Read;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use pmev_contract::edge_v2::*;
use ureq::http::header;
use url::{Host, Url};

use crate::config::Token;

mod control;
pub(crate) mod device;
mod r2;
mod transport;
mod upload;

use transport::{decode, describe, encode, retry_after};
pub(crate) use upload::ChunkSession;

const CALL_TIMEOUT: Duration = Duration::from_secs(15);
const MIN_UPLOAD_BYTES_PER_SEC: u64 = 32 * 1024;
const MAX_ERROR_BODY: u64 = 4 * 1024;
const MAX_RETRY_AFTER: Duration = Duration::from_secs(600);
/// `Date` 头只有秒级精度，再给传输留一点余量。
const LEASE_MARGIN: Duration = Duration::from_secs(2);
const MAX_LEASE: Duration = Duration::from_secs(7 * 86_400);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallError {
    /// 断网、超时或服务繁忙，稍后可以原样重试。
    Transient {
        reason: String,
        retry_after: Option<Duration>,
    },
    /// 服务端给出的明确拒绝。
    Edge(EdgeErrorCode),
    /// 对端没有遵守协议。
    Protocol(String),
}

impl fmt::Display for CallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transient { reason, .. } => write!(f, "{reason}"),
            Self::Edge(code) => write!(f, "server refused: {code:?}"),
            Self::Protocol(reason) => write!(f, "protocol error: {reason}"),
        }
    }
}

impl std::error::Error for CallError {}

impl CallError {
    fn transient(reason: impl Into<String>) -> Self {
        Self::Transient {
            reason: reason.into(),
            retry_after: None,
        }
    }

    pub fn is_transient(&self) -> bool {
        matches!(self, Self::Transient { .. })
    }
}

/// 指数退避，每次在 [d/2, d] 内随机取值，避免大量节点同时重连。
#[derive(Debug)]
pub struct Backoff {
    base: Duration,
    max: Duration,
    failures: u32,
}

impl Backoff {
    pub fn new(base: Duration, max: Duration) -> Self {
        Self {
            base,
            max,
            failures: 0,
        }
    }

    pub fn reset(&mut self) {
        self.failures = 0;
    }

    pub fn next(&mut self) -> Duration {
        let full = self
            .base
            .saturating_mul(1 << self.failures.min(20))
            .min(self.max);
        self.failures = self.failures.saturating_add(1);
        let half = full / 2;
        half + half.mul_f64((random_u64() % 1_000) as f64 / 1_000.0)
    }

    /// 服务端要求等得更久时以 `Retry-After` 为下界并叠加 `+0..25%` 随机抖动，
    /// 避免 503 洪峰下 `own.max(wait)` 抹平抖动导致百节点在 `t = Retry-After` 同步二次撞墙。
    pub fn after(&mut self, error: &CallError) -> Duration {
        let own = self.next();
        match error {
            CallError::Transient {
                retry_after: Some(wait),
                ..
            } => {
                let extra = wait.mul_f64((random_u64() % 250) as f64 / 1_000.0);
                own.max(wait.saturating_add(extra).min(MAX_RETRY_AFTER))
            }
            _ => own,
        }
    }
}

/// 由随机密钥的 SipHash 得到，只用于抖动和 multipart 分隔符。
fn random_u64() -> u64 {
    std::hash::RandomState::new().build_hasher().finish()
}

/// 领到的任务，以及按服务端时钟换算到本机单调时钟的租约期限。
#[derive(Debug, Clone)]
pub struct Assigned {
    pub assignment: ClaimAssignment,
    pub deadline: Instant,
    /// 只使用本次领单响应协商的传输方式，其他槽位与后续心跳不会覆盖它。
    pub r2_upload: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Renewed {
    pub deadline: Instant,
    pub cancel: bool,
}

/// 拒绝预约后不再续租，关机期限和撤销标记仍可在后台排队期间改变。
#[derive(Debug, Clone)]
pub(crate) struct QueuedFaultGuard {
    pub deadline: Instant,
    pub invalidated: Arc<AtomicBool>,
    pub leave_by: Arc<OnceLock<Instant>>,
}

impl QueuedFaultGuard {
    fn ended(&self) -> bool {
        let now = Instant::now();
        now >= self.deadline
            || self.invalidated.load(Ordering::SeqCst)
            || self.leave_by.get().is_some_and(|end| now >= *end)
    }
}

/// 编码好的提交（分段视图，避免组装期扁平重分配大缓冲，并以 64 KiB 流式发送）。
/// 保留 `&[(&'static str, Vec<u8>)]` 签名以零侵入兼容 `loop_runner.rs`；重发时逐字节相同。
#[derive(Debug, Clone)]
pub struct EncodedSubmission {
    path: &'static str,
    /// Also retained by in-flight progress probes and the final metadata POST.
    pub(crate) chunk_session: Option<Arc<ChunkSession>>,
    pub(crate) queued_fault_guard: Option<QueuedFaultGuard>,
    /// Only requests that take the center's per-node UploadSlot need a turn.
    slot_lease: Option<String>,
    content_type: String,
    segments: Arc<Vec<Vec<u8>>>,
    pub(crate) compile_header: Option<String>,
    total_len: usize,
}

/// 发送途中可以中断的单段请求体。
struct Abortable<'a> {
    bytes: &'a [u8],
    abort: &'a AtomicBool,
}

impl Read for Abortable<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        if self.abort.load(Ordering::SeqCst) {
            return Err(std::io::Error::other("upload aborted"));
        }
        self.bytes.read(buffer)
    }
}

struct Reply {
    body: Vec<u8>,
    status: u16,
    server_ms: Option<u64>,
    at: Instant,
    r2_upload: bool,
}

impl Reply {
    /// 把服务端的绝对到期时间换算成本机的单调时刻，不受本机时钟误差影响。
    fn deadline(&self, expires_at_ms: u64) -> Instant {
        let now = self.server_ms.unwrap_or_else(system_now_ms);
        let left = Duration::from_millis(expires_at_ms.saturating_sub(now)).min(MAX_LEASE);
        self.at + left.saturating_sub(LEASE_MARGIN)
    }
}

pub fn system_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
        })
}

#[derive(Clone)]
pub struct EdgeClient {
    /// Split-Plane Control Agent: dedicated to heartbeat/claim/start/renew/decline
    /// so slow WAN `.kproof` uploads never cause HOL starvation on 10s renew deadlines.
    control_agent: ureq::Agent,
    /// Data agent for submissions, certificate chunks and direct-upload metadata.
    data_agent: ureq::Agent,
    /// 本机显式固定的 R2 源。独立的连接池只接触对象存储。
    r2: Option<r2::UploadTarget>,
    /// Dynamic capability learned from `X-PMEV-Accept-Kproof-Encoding` on heartbeat/claim.
    /// Defaults to `false` for zero-breakage automatic downgrade on older Centers.
    accepts_kproof_z2: Arc<AtomicBool>,
    /// The capacity extension is sent only after the latest heartbeat response opts in.
    accepts_capacity_report: Arc<AtomicBool>,
    base: String,
    authorization: String,
    worker_id: String,
    /// Shared by this worker's slots and client clones, never by unrelated clients.
    uploads: Arc<upload::UploadQueue>,
    chunk_sessions: Arc<upload::UploadQueue>,
    accepts_queued_kproof: Arc<AtomicBool>,
}

impl fmt::Debug for EdgeClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EdgeClient")
            .field("worker_id", &self.worker_id)
            .finish_non_exhaustive()
    }
}

impl EdgeClient {
    /// 已有 enroll 文件和显式环境令牌沿用旧行为。login 写入的身份还要核对站点。
    pub(crate) fn from_config(
        server_url: &str,
        from_env: Option<String>,
        file: &std::path::Path,
    ) -> Result<Self, String> {
        let (base, _) = Self::endpoint(server_url)?;
        let local = from_env.is_none();
        let token = Token::load(from_env, file).map_err(|error| error.to_string())?;
        if local {
            token.check_site(file, &base)?;
        }
        Self::new(&base, &token)
    }

    fn endpoint(server_url: &str) -> Result<(String, bool), String> {
        let url = Url::parse(server_url).map_err(|_| "server_url is not an absolute URL")?;
        let loopback = match url.host() {
            Some(Host::Ipv4(ip)) => ip.is_loopback(),
            Some(Host::Ipv6(ip)) => ip.is_loopback(),
            _ => false,
        };
        if url.scheme() != "https" && !(url.scheme() == "http" && loopback) {
            return Err("server_url must use https".into());
        }
        if !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err("server_url must be a plain origin or path prefix".into());
        }
        Ok((url.as_str().trim_end_matches('/').to_owned(), loopback))
    }

    fn agent(loopback: bool) -> ureq::Agent {
        #[allow(deprecated)]
        let provider = rustls::crypto::ring::default_provider();
        let tls = ureq::tls::TlsConfig::builder()
            .unversioned_rustls_crypto_provider(Arc::new(provider))
            .build();
        let mut builder = ureq::Agent::config_builder()
            .tls_config(tls)
            .https_only(!loopback)
            .http_status_as_error(false)
            .max_redirects(0)
            .max_redirects_will_error(false)
            .max_idle_connections(8)
            .max_idle_connections_per_host(4)
            .no_delay(true)
            .timeout_connect(Some(Duration::from_secs(10)))
            .user_agent(concat!("pmev-worker/", env!("CARGO_PKG_VERSION")));
        if loopback {
            builder = builder.proxy(None);
        }
        builder.build().new_agent()
    }

    pub fn new(server_url: &str, token: &Token) -> Result<Self, String> {
        let (base, loopback) = Self::endpoint(server_url)?;
        Ok(Self {
            control_agent: Self::agent(loopback),
            data_agent: Self::agent(loopback),
            r2: None,
            accepts_kproof_z2: Arc::new(AtomicBool::new(false)),
            accepts_capacity_report: Arc::new(AtomicBool::new(false)),
            base,
            authorization: format!("Bearer {}", token.expose()),
            worker_id: edge_worker_id(token.expose()),
            uploads: upload::UploadQueue::new("attachment slot"),
            chunk_sessions: upload::UploadQueue::new("chunk session"),
            accepts_queued_kproof: Arc::new(AtomicBool::new(false)),
        })
    }

    /// 中心是否为本机明文 HTTP 服务，只见于开发和测试。
    pub fn is_plain_loopback(&self) -> bool {
        // `new` 只放行回环地址的 HTTP，`Url` 已把协议名转成小写。
        self.base.starts_with("http://")
    }

    pub fn worker_id(&self) -> &str {
        &self.worker_id
    }

    /// Whether the connected Center advertised `kproof_z2` support on the latest heartbeat/claim.
    #[allow(dead_code)]
    pub fn accepts_kproof_z2(&self) -> bool {
        self.accepts_kproof_z2.load(Ordering::Relaxed)
    }

    /// Shared capability flag passed to `LeanEngine` without changing the `JobEngine` trait.
    pub fn kpz2_capability_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.accepts_kproof_z2)
    }

    pub(crate) fn accepts_capacity_report(&self) -> bool {
        self.accepts_capacity_report.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests;
