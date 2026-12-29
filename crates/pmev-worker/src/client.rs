//! `pmev-edge-v2` 的阻塞式客户端。
//!
//! 令牌只放在 `Authorization` 头里。客户端不跟随重定向，避免把令牌带到别的主机。
//! 错误类型只保存类别，不含地址、请求头或响应正文。

use std::fmt;
use std::hash::{BuildHasher, Hasher};
use std::io::Read;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use pmev_contract::edge_v2::*;
use sha2::{Digest, Sha256};
use ureq::http::{header, HeaderMap};
use url::{Host, Url};

use crate::config::Token;

mod r2;

const CALL_TIMEOUT: Duration = Duration::from_secs(15);
const RENEW_TIMEOUT: Duration = Duration::from_secs(10);
/// 长轮询之外留给网络和服务端的时间。
const CLAIM_GRACE: Duration = Duration::from_secs(20);
const CLAIM_BODY_TIMEOUT: Duration = Duration::from_secs(180);
const MIN_UPLOAD_BYTES_PER_SEC: u64 = 32 * 1024;
/// 上传期间多久看一次要不要中断。
const ABORT_POLL: Duration = Duration::from_millis(100);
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

/// 编码好的提交（分段视图，避免组装期扁平重分配大缓冲，并以 64 KiB 流式发送）。
/// 保留 `&[(&'static str, Vec<u8>)]` 签名以零侵入兼容 `loop_runner.rs`；重发时逐字节相同。
#[derive(Debug, Clone)]
pub struct EncodedSubmission {
    path: &'static str,
    content_type: String,
    segments: Arc<Vec<Vec<u8>>>,
    total_len: usize,
}

impl EncodedSubmission {
    pub fn new(
        meta: &SubmitResultRequest,
        attachments: &[(&'static str, Vec<u8>)],
    ) -> Result<Self, EdgeCodecError> {
        let meta_bytes = meta.encode()?;
        let blobs: Vec<(&str, &[u8])> = attachments
            .iter()
            .map(|(name, bytes)| (*name, bytes.as_slice()))
            .collect();
        Ok(Self::multipart_owned(
            PATH_SUBMIT_RESULT,
            meta_bytes,
            &blobs,
        ))
    }

    fn multipart(meta: &[u8], blobs: &[(&str, &[u8])]) -> Self {
        Self::multipart_owned(PATH_KPROOF_CHUNK, meta.to_vec(), blobs)
    }

    fn multipart_owned(path: &'static str, meta: Vec<u8>, blobs: &[(&str, &[u8])]) -> Self {
        let boundary = loop {
            let candidate = format!("pmev-{:016x}{:016x}", random_u64(), random_u64());
            let taken = |bytes: &[u8]| {
                bytes
                    .windows(candidate.len())
                    .any(|window| window == candidate.as_bytes())
            };
            if !taken(&meta) && !blobs.iter().any(|(_, bytes)| taken(bytes)) {
                break candidate;
            }
        };
        let mut segments = Vec::with_capacity(2 + blobs.len() * 3 + 1);
        segments.push(
            format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"{PART_META}\"\r\nContent-Type: application/json\r\n\r\n"
            )
            .into_bytes(),
        );
        segments.push(meta);
        segments.push(b"\r\n".to_vec());
        for (name, bytes) in blobs {
            segments.push(
                format!(
                    "--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"\r\nContent-Type: application/octet-stream\r\n\r\n"
                )
                .into_bytes(),
            );
            segments.push(bytes.to_vec());
            segments.push(b"\r\n".to_vec());
        }
        segments.push(format!("--{boundary}--\r\n").into_bytes());
        let total_len: usize = segments.iter().map(Vec::len).sum();
        Self {
            path,
            content_type: format!("multipart/form-data; boundary={boundary}"),
            segments: Arc::new(segments),
            total_len,
        }
    }
}

/// 64 KiB 流式发送且可随时中断的分段请求体读取器。
struct SegmentedAbortable<'a> {
    segments: &'a [Vec<u8>],
    seg_idx: usize,
    seg_off: usize,
    abort: &'a AtomicBool,
}

impl<'a> SegmentedAbortable<'a> {
    fn new(segments: &'a [Vec<u8>], abort: &'a AtomicBool) -> Self {
        Self {
            segments,
            seg_idx: 0,
            seg_off: 0,
            abort,
        }
    }
}

impl Read for SegmentedAbortable<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        if self.abort.load(Ordering::SeqCst) {
            return Err(std::io::Error::other("upload aborted"));
        }
        while self.seg_idx < self.segments.len() {
            let cur = &self.segments[self.seg_idx];
            if self.seg_off < cur.len() {
                let avail = &cur[self.seg_off..];
                let n = avail.len().min(buffer.len()).min(64 * 1024);
                buffer[..n].copy_from_slice(&avail[..n]);
                self.seg_off += n;
                return Ok(n);
            }
            self.seg_idx += 1;
            self.seg_off = 0;
        }
        Ok(0)
    }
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

type UploadOp = Box<dyn FnOnce() + Send + 'static>;

fn upload_op_pool() -> &'static mpsc::SyncSender<UploadOp> {
    static POOL: OnceLock<mpsc::SyncSender<UploadOp>> = OnceLock::new();
    POOL.get_or_init(|| {
        let (tx, rx) = mpsc::sync_channel::<UploadOp>(8);
        let rx = Arc::new(Mutex::new(rx));
        for idx in 0..2 {
            let rx = Arc::clone(&rx);
            let _ = thread::Builder::new()
                .name(format!("pmev-upload-{idx}"))
                .spawn(move || loop {
                    let task = {
                        let guard = rx.lock().unwrap_or_else(|e| e.into_inner());
                        guard.recv()
                    };
                    match task {
                        Ok(op) => op(),
                        Err(_) => break,
                    }
                });
        }
        tx
    })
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
}

impl fmt::Debug for EdgeClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EdgeClient")
            .field("worker_id", &self.worker_id)
            .finish_non_exhaustive()
    }
}

impl EdgeClient {
    pub fn new(server_url: &str, token: &Token) -> Result<Self, String> {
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
        let make_agent = || {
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
        };
        Ok(Self {
            control_agent: make_agent(),
            data_agent: make_agent(),
            r2: None,
            accepts_kproof_z2: Arc::new(AtomicBool::new(false)),
            accepts_capacity_report: Arc::new(AtomicBool::new(false)),
            base: url.as_str().trim_end_matches('/').to_owned(),
            authorization: format!("Bearer {}", token.expose()),
            worker_id: edge_worker_id(token.expose()),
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

    pub fn heartbeat(
        &self,
        request: &HeartbeatRequest,
        capacity: &CapacityReport,
    ) -> Result<HeartbeatResponse, CallError> {
        let body = encode(request)?;
        let report = if self.accepts_capacity_report() {
            capacity
                .validate()
                .map_err(|error| CallError::Protocol(error.to_string()))?;
            let value = serde_json::to_string(capacity)
                .map_err(|_| CallError::Protocol("cannot encode capacity report".into()))?;
            if value.len() > MAX_CAPACITY_REPORT_BYTES {
                return Err(CallError::Protocol("capacity report is too large".into()));
            }
            Some(value)
        } else {
            None
        };
        let never_abort = AtomicBool::new(false);
        let mut source = Abortable {
            bytes: &body,
            abort: &never_abort,
        };
        let reply = self.post_reader(
            &self.control_agent,
            PATH_HEARTBEAT,
            "application/json",
            body.len(),
            &mut source,
            CALL_TIMEOUT,
            CALL_TIMEOUT,
            HeartbeatResponse::MAX_BYTES,
            report
                .as_deref()
                .map(|value| (HEADER_CAPACITY_REPORT, value)),
        )?;
        decode(&reply)
    }

    /// 可由运行器在停机时中止请求体发送。已在服务端等待的响应仍由调用者用
    /// 短时窗口等待，以便在响应携带租约时先退租再退出。
    pub(crate) fn claim(
        &self,
        request: &ClaimRequest,
        memory_class: Option<MemoryClass>,
        abort: &AtomicBool,
    ) -> Result<Option<Assigned>, CallError> {
        let wait = Duration::from_secs(request.wait_secs.into()) + CLAIM_GRACE;
        let body = encode(request)?;
        let reply = self.post_reader(
            &self.control_agent,
            PATH_CLAIM,
            "application/json",
            body.len(),
            &mut Abortable {
                bytes: &body,
                abort,
            },
            wait,
            CLAIM_BODY_TIMEOUT,
            ClaimAssignment::MAX_BYTES,
            memory_class.map(|class| (HEADER_MEMORY_CLASS, class.header())),
        )?;
        if reply.status == 204 {
            return Ok(None);
        }
        let assignment: ClaimAssignment = decode(&reply)?;
        let deadline = reply.deadline(assignment.lease.expires_at_ms);
        Ok(Some(Assigned {
            assignment,
            deadline,
            r2_upload: reply.r2_upload,
        }))
    }

    pub fn start(&self, lease: &LeaseRef) -> Result<Instant, CallError> {
        let request = StartRequest {
            protocol_version: EDGE_PROTOCOL_VERSION,
            worker_id: self.worker_id.clone(),
            lease: lease.clone(),
        };
        let reply = self.message(PATH_START, &request, CALL_TIMEOUT, StartResponse::MAX_BYTES)?;
        let response: StartResponse = decode(&reply)?;
        Ok(reply.deadline(response.expires_at_ms))
    }

    pub fn renew(
        &self,
        lease: &LeaseRef,
        phase: ExecutionPhase,
        psi_some_avg10: f64,
    ) -> Result<Renewed, CallError> {
        let request = RenewRequest {
            protocol_version: EDGE_PROTOCOL_VERSION,
            worker_id: self.worker_id.clone(),
            lease: lease.clone(),
            phase,
            // 沙箱只在结束时报告峰值，运行中没有实时读数；零表示未测。
            rss_mb: 0,
            zram_used_mb: 0,
            psi_some_avg10,
        };
        let reply = self.message(
            PATH_RENEW,
            &request,
            RENEW_TIMEOUT,
            RenewResponse::MAX_BYTES,
        )?;
        let response: RenewResponse = decode(&reply)?;
        Ok(Renewed {
            deadline: reply.deadline(response.expires_at_ms),
            cancel: response.cancel,
        })
    }

    pub fn decline(&self, lease: &LeaseRef, reason: DeclineReason) -> Result<(), CallError> {
        self.decline_with_timeout(lease, reason, RENEW_TIMEOUT)
    }

    /// 暂停、排空或退出时只尝试一次。message 的总超时是收发两段之和。
    pub fn decline_promptly(
        &self,
        lease: &LeaseRef,
        reason: DeclineReason,
    ) -> Result<(), CallError> {
        self.decline_with_timeout(lease, reason, Duration::from_millis(500))
    }

    fn decline_with_timeout(
        &self,
        lease: &LeaseRef,
        reason: DeclineReason,
        timeout: Duration,
    ) -> Result<(), CallError> {
        let request = DeclineRequest {
            protocol_version: EDGE_PROTOCOL_VERSION,
            worker_id: self.worker_id.clone(),
            lease: lease.clone(),
            reason,
        };
        self.message(PATH_DECLINE, &request, timeout, MAX_ERROR_BODY as usize)?;
        Ok(())
    }

    /// `abort` 的含义同 [`Self::kproof_chunk`]。
    pub fn submit(
        &self,
        submission: &EncodedSubmission,
        abort: &dyn Fn() -> bool,
    ) -> Result<SubmitResultResponse, CallError> {
        let reply = self.upload(submission, SubmitResultResponse::MAX_BYTES, abort)?;
        decode(&reply)
    }

    /// 发送凭证的一块，或只询问进度；返回服务端还缺的块，升序。
    /// `abort` 变为真时中断正在发送的请求，此时返回可重试的错误。
    pub fn kproof_chunk(
        &self,
        lease: &LeaseRef,
        kproof: &KproofReport,
        chunk: Option<(u32, &[u8])>,
        abort: &dyn Fn() -> bool,
    ) -> Result<Vec<u32>, CallError> {
        let request = KproofChunkRequest {
            protocol_version: EDGE_PROTOCOL_VERSION,
            worker_id: self.worker_id.clone(),
            lease: lease.clone(),
            kproof: kproof.clone(),
            chunk: chunk.map(|(index, bytes)| ChunkRef {
                index,
                sha256: hex::encode(Sha256::digest(bytes)),
            }),
        };
        let blobs: Vec<_> = chunk
            .iter()
            .map(|(_, bytes)| (PART_CHUNK, *bytes))
            .collect();
        let encoded = EncodedSubmission::multipart(&encode(&request)?, &blobs);
        let reply = self.upload(&encoded, KproofChunkResponse::MAX_BYTES, abort)?;
        let missing = decode::<KproofChunkResponse>(&reply)?.missing;
        // 升序已由契约检查。
        if missing
            .last()
            .is_some_and(|last| *last >= kproof.chunk_count())
        {
            return Err(CallError::Protocol(
                "the server wants a chunk past the end".into(),
            ));
        }
        Ok(missing)
    }

    fn upload(
        &self,
        encoded: &EncodedSubmission,
        max_reply: usize,
        abort: &dyn Fn() -> bool,
    ) -> Result<Reply, CallError> {
        let sending = Duration::from_secs(encoded.total_len as u64 / MIN_UPLOAD_BYTES_PER_SEC);
        let (client, encoded) = (self.clone(), encoded.clone());
        Self::run_upload(abort, move |flag| {
            let mut reader = SegmentedAbortable::new(&encoded.segments, flag);
            client.post_reader(
                &client.data_agent,
                encoded.path,
                &encoded.content_type,
                encoded.total_len,
                &mut reader,
                Duration::from_secs(60) + sending,
                CALL_TIMEOUT,
                max_reply,
                None,
            )
        })
    }

    fn run_upload<T: Send + 'static>(
        abort: &dyn Fn() -> bool,
        send: impl FnOnce(&AtomicBool) -> Result<T, CallError> + Send + 'static,
    ) -> Result<T, CallError> {
        if abort() {
            return Err(CallError::transient("upload aborted"));
        }
        let aborted = Arc::new(AtomicBool::new(false));
        let (answer, answered) = mpsc::channel();
        let flag = Arc::clone(&aborted);
        let op: UploadOp = Box::new(move || {
            if !flag.load(Ordering::SeqCst) {
                let _ = answer.send(send(&flag));
            }
        });
        if let Err(mpsc::TrySendError::Full(op) | mpsc::TrySendError::Disconnected(op)) =
            upload_op_pool().try_send(op)
        {
            thread::Builder::new()
                .name("upload-overflow".into())
                .spawn(op)
                .map_err(|error| {
                    CallError::transient(format!("upload thread: {}", error.kind()))
                })?;
        }
        loop {
            match answered.recv_timeout(ABORT_POLL) {
                Ok(reply) => return reply,
                Err(mpsc::RecvTimeoutError::Timeout) if abort() => {
                    aborted.store(true, Ordering::SeqCst);
                    return Err(CallError::transient("upload aborted"));
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(CallError::transient("the upload thread failed"));
                }
            }
        }
    }

    fn message<M: EdgeMessage>(
        &self,
        path: &str,
        request: &M,
        timeout: Duration,
        max_reply: usize,
    ) -> Result<Reply, CallError> {
        let body = encode(request)?;
        self.post(
            path,
            "application/json",
            &body,
            timeout,
            timeout,
            max_reply,
            &AtomicBool::new(false),
        )
    }

    /// `respond` 覆盖发送请求和等到响应头，`receive` 覆盖读响应体。
    #[allow(clippy::too_many_arguments)]
    fn post(
        &self,
        path: &str,
        content_type: &str,
        body: &[u8],
        respond: Duration,
        receive: Duration,
        max_reply: usize,
        abort: &AtomicBool,
    ) -> Result<Reply, CallError> {
        let mut source = Abortable { bytes: body, abort };
        self.post_reader(
            &self.control_agent,
            path,
            content_type,
            body.len(),
            &mut source,
            respond,
            receive,
            max_reply,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn post_reader(
        &self,
        agent: &ureq::Agent,
        path: &str,
        content_type: &str,
        content_len: usize,
        source: &mut dyn Read,
        respond: Duration,
        receive: Duration,
        max_reply: usize,
        extra_header: Option<(&'static str, &str)>,
    ) -> Result<Reply, CallError> {
        let request = agent
            .post(format!("{}{path}", self.base))
            .header(header::AUTHORIZATION, &self.authorization)
            .header(header::CONTENT_TYPE, content_type)
            // 从 `Read` 发送时 ureq 不知道长度，不写明就会改用分块传输编码。
            .header(header::CONTENT_LENGTH, content_len)
            .header(header::ACCEPT_ENCODING, "zstd, identity");
        let request = if path == PATH_CLAIM {
            request.header(HEADER_PRIVATE_PACKS, PRIVATE_PACKS_R2_GET_V1)
        } else {
            request
        };
        let request = if let Some((name, value)) = extra_header {
            request.header(name, value)
        } else {
            request
        };
        let response = request
            .config()
            .timeout_send_request(Some(respond))
            .timeout_send_body(Some(respond))
            .timeout_recv_response(Some(respond))
            .timeout_recv_body(Some(receive))
            .timeout_global(Some(respond + receive))
            .build()
            .send(ureq::SendBody::from_reader(source))
            .map_err(|error| CallError::transient(describe(&error)))?;
        let at = Instant::now();
        let status = response.status().as_u16();
        let r2_upload = self.r2.is_some()
            && path == PATH_CLAIM
            && status == 200
            && response
                .headers()
                .get(HEADER_KPROOF_UPLOAD)
                .is_some_and(|value| value == KPROOF_UPLOAD_R2_PUT_V1);
        if status == 200 && matches!(path, PATH_HEARTBEAT | PATH_CLAIM) {
            let negotiated = response
                .headers()
                .get(HEADER_ACCEPT_KPROOF_ENCODING)
                .and_then(|v| v.to_str().ok())
                .is_some_and(header_accepts_kproof_z2);
            self.accepts_kproof_z2.store(negotiated, Ordering::Relaxed);
        }
        if path == PATH_HEARTBEAT {
            let negotiated = response
                .headers()
                .get(HEADER_ACCEPT_CAPACITY_REPORT)
                .and_then(|value| value.to_str().ok())
                .is_some_and(|value| value.eq_ignore_ascii_case(ACCEPT_CAPACITY_REPORT_VALUE));
            self.accepts_capacity_report
                .store(negotiated, Ordering::Relaxed);
        }
        let server_ms = date_ms(response.headers());
        let retry_after = retry_after(response.headers());
        let encoding = response
            .headers()
            .get(header::CONTENT_ENCODING)
            .and_then(|v| v.to_str().ok())
            .map(|v| v.trim().to_ascii_lowercase());
        let is_zstd = match encoding.as_deref() {
            None | Some("") | Some("identity") => false,
            Some("zstd") => true,
            Some(_) => {
                if matches!(status, 200 | 204) {
                    return Err(CallError::Protocol("unsupported content-encoding".into()));
                }
                return Err(refusal(status, &[], retry_after));
            }
        };
        let limit = if matches!(status, 200 | 204) {
            max_reply as u64
        } else {
            MAX_ERROR_BODY
        };
        // Read wire bytes first under strict cap, then decode zstd uniformly for BOTH
        // 2xx and 4xx/5xx responses so compressed JSON error bodies never turn into binary garbage.
        let wire_limit = if is_zstd {
            limit.saturating_add(1024)
        } else {
            limit
        };
        let mut raw = Vec::new();
        let read = response
            .into_body()
            .into_reader()
            .take(wire_limit + 1)
            .read_to_end(&mut raw);
        let bytes = if is_zstd {
            match read {
                Ok(_) if raw.is_empty() => Ok(Vec::new()),
                Ok(_) if raw.len() as u64 > wire_limit => Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "compressed reply too large",
                )),
                Ok(_) => match zstd::stream::read::Decoder::new(&raw[..]) {
                    Ok(mut dec) => {
                        if let Err(err) = dec.window_log_max(24) {
                            Err(err)
                        } else {
                            let mut decoded = Vec::new();
                            dec.take(limit + 1)
                                .read_to_end(&mut decoded)
                                .map(|_| decoded)
                        }
                    }
                    Err(err) => Err(err),
                },
                Err(err) => Err(err),
            }
        } else {
            read.map(|_| raw)
        };
        if matches!(status, 200 | 204) {
            let bytes = bytes.map_err(|error| {
                CallError::transient(format!("reading reply: {}", error.kind()))
            })?;
            if bytes.len() as u64 > limit {
                return Err(CallError::Protocol("reply is too large".into()));
            }
            return Ok(Reply {
                body: bytes,
                status,
                server_ms,
                at,
                r2_upload,
            });
        }
        let err_bytes = bytes.unwrap_or_default();
        Err(refusal(status, &err_bytes, retry_after))
    }
}

fn encode(request: &impl EdgeMessage) -> Result<Vec<u8>, CallError> {
    request
        .encode()
        .map_err(|error| CallError::Protocol(format!("cannot encode request: {error}")))
}

fn decode<M: EdgeMessage>(reply: &Reply) -> Result<M, CallError> {
    if reply.status != 200 {
        return Err(CallError::Protocol(format!(
            "unexpected status {}",
            reply.status
        )));
    }
    M::decode(&reply.body).map_err(|error| match error {
        EdgeCodecError::UnsupportedVersion => CallError::Edge(EdgeErrorCode::UnsupportedVersion),
        other => CallError::Protocol(other.to_string()),
    })
}

/// 错误码与状态码必须相符，否则可能是中间代理的页面，不能据此丢弃任务。
fn refusal(status: u16, body: &[u8], retry_after: Option<Duration>) -> CallError {
    use EdgeErrorCode::*;
    let code = serde_json::from_slice::<EdgeErrorBody>(body)
        .ok()
        .map(|body| body.error)
        .filter(|code| {
            let expected = match code {
                InvalidRequest => 400,
                Unauthorized => 401,
                WorkerQuarantined => 403,
                StaleLease | NotStarted | AlreadyStarted | IncompleteUpload => 409,
                PayloadTooLarge => 413,
                UnsupportedVersion => 426,
                ServerBusy => 503,
                InternalError => 500,
            };
            status == expected
        });
    match code {
        Some(ServerBusy | InternalError) | None
            if matches!(status, 408 | 425 | 429 | 500..=599) =>
        {
            CallError::Transient {
                reason: format!("server answered {status}"),
                retry_after,
            }
        }
        Some(code) => CallError::Edge(code),
        None if status == 401 => CallError::Edge(Unauthorized),
        None => CallError::Protocol(format!("unexpected status {status}")),
    }
}

fn date_ms(headers: &HeaderMap) -> Option<u64> {
    let text = headers.get(header::DATE)?.to_str().ok()?;
    let time = httpdate::parse_http_date(text).ok()?;
    u64::try_from(time.duration_since(UNIX_EPOCH).ok()?.as_millis()).ok()
}

fn retry_after(headers: &HeaderMap) -> Option<Duration> {
    let seconds: u64 = headers
        .get(header::RETRY_AFTER)?
        .to_str()
        .ok()?
        .trim()
        .parse()
        .ok()?;
    Some(Duration::from_secs(seconds).min(MAX_RETRY_AFTER))
}

/// ureq 的错误文本可能带地址，只保留类别。
fn describe(error: &ureq::Error) -> String {
    match error {
        ureq::Error::Timeout(_) => "timed out".into(),
        ureq::Error::HostNotFound => "host not found".into(),
        ureq::Error::Io(error) => format!("network error: {}", error.kind()),
        _ => "connection or protocol error".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn token() -> Token {
        Token::parse("pmt_unit_test_token").unwrap()
    }

    #[test]
    fn only_https_or_loopback_servers_are_accepted() {
        for good in [
            "https://edge.example.org",
            "https://e.org/prefix/",
            "http://127.0.0.1:8792",
            "http://[::1]:1",
        ] {
            assert!(EdgeClient::new(good, &token()).is_ok(), "{good}");
        }
        for bad in [
            "http://edge.example.org",
            "http://localhost:8792",
            "http://127.0.0.1.example.org",
            "https://user:pw@e.org",
            "https://e.org/?token=x",
            "ftp://e.org",
            "e.org",
        ] {
            assert!(EdgeClient::new(bad, &token()).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_token_does_not_leak_through_debug() {
        let client = EdgeClient::new("https://e.org", &token()).unwrap();
        assert!(!format!("{client:?}").contains("pmt_"));
        assert!(client.worker_id().starts_with("draft-"));
    }

    #[test]
    fn capacity_report_header_is_negotiated_and_revoked_per_heartbeat() {
        use std::collections::BTreeSet;
        use std::io::{BufRead, BufReader, Read, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let mut sent_capacity = Vec::new();
            for index in 0..3 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut first = String::new();
                reader.read_line(&mut first).unwrap();
                let mut has_capacity = false;
                let mut content_length = 0usize;
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    if line == "\r\n" || line.is_empty() {
                        break;
                    }
                    if line
                        .split_once(':')
                        .is_some_and(|(name, _)| name.eq_ignore_ascii_case(HEADER_CAPACITY_REPORT))
                    {
                        has_capacity = true;
                    }
                    if let Some((name, value)) = line.split_once(':') {
                        if name.eq_ignore_ascii_case("content-length") {
                            content_length = value.trim().parse().unwrap();
                        }
                    }
                }
                let mut request_body = vec![0; content_length];
                reader.read_exact(&mut request_body).unwrap();
                sent_capacity.push(has_capacity);
                let body = HeartbeatResponse {
                    protocol_version: EDGE_PROTOCOL_VERSION,
                    drain: false,
                    next_heartbeat_secs: 1,
                    need_profile: false,
                    need_baseline: false,
                    custody_challenge: None,
                    prewarm_packs: Vec::new(),
                    min_trust_root_version: None,
                    trust_root_base_url: None,
                }
                .encode()
                .unwrap();
                let accept = if index == 0 {
                    format!("{HEADER_ACCEPT_CAPACITY_REPORT}: {ACCEPT_CAPACITY_REPORT_VALUE}\r\n")
                } else {
                    String::new()
                };
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n{accept}\r\n",
                    body.len()
                )
                .unwrap();
                stream.write_all(&body).unwrap();
                stream.flush().unwrap();
            }
            sent_capacity
        });
        let client = EdgeClient::new(
            &format!("http://{address}"),
            &Token::parse("pmt_capacity_negotiation").unwrap(),
        )
        .unwrap();
        let request = HeartbeatRequest {
            protocol_version: EDGE_PROTOCOL_VERSION,
            worker_id: client.worker_id().to_owned(),
            free_ram_mb: 1_024,
            sandbox_slots_free: 1,
            p2p: P2pStatus {
                iroh_node_id: None,
                listen_port: None,
                nat_type: NatType::Cone,
                uplink_kbps: 5_000,
                upload_limit_kbps: 1_000,
            },
            cache: CacheReport::default(),
            profile: None,
            custody_response: None,
            trust_root_version: None,
        };
        let capacity = CapacityReport {
            configured_slots: 1,
            effective_slots: 1,
            active_slots: 0,
            available_slots: 1,
            capabilities: BTreeSet::new(),
            toolchains: BTreeSet::new(),
            private_packs: false,
            capacity_reason: "ok".into(),
        };
        for _ in 0..3 {
            client.heartbeat(&request, &capacity).unwrap();
        }
        assert_eq!(server.join().unwrap(), vec![false, true, false]);
    }

    #[test]
    fn backoff_grows_jitters_and_stays_bounded() {
        let mut backoff = Backoff::new(Duration::from_secs(1), Duration::from_secs(60));
        for step in 0..100u32 {
            let full = Duration::from_secs(1u64 << step.min(6)).min(Duration::from_secs(60));
            let wait = backoff.next();
            assert!(wait >= full / 2 && wait <= full, "{step}: {wait:?}");
        }
        backoff.reset();
        assert!(backoff.next() <= Duration::from_secs(1));
        let samples: std::collections::BTreeSet<_> = (0..50)
            .map(|_| {
                backoff.reset();
                backoff.next()
            })
            .collect();
        assert!(samples.len() > 5, "no jitter");
        let asked = CallError::Transient {
            reason: String::new(),
            retry_after: Some(Duration::from_secs(90)),
        };
        let retry_samples: std::collections::BTreeSet<_> = (0..25)
            .map(|_| {
                backoff.reset();
                let w = backoff.after(&asked);
                assert!(
                    w >= Duration::from_secs(90) && w <= Duration::from_millis(112_500),
                    "retry_after wait out of [90s, 112.5s]: {w:?}"
                );
                w
            })
            .collect();
        assert!(retry_samples.len() > 3, "retry_after lost jitter");
    }

    #[test]
    fn refusals_need_a_matching_status() {
        let body = |code: &str| format!(r#"{{"error":"{code}"}}"#).into_bytes();
        assert_eq!(
            refusal(409, &body("stale_lease"), None),
            CallError::Edge(EdgeErrorCode::StaleLease)
        );
        // 代理的 502 页面不能冒充“租约已失效”。
        assert!(refusal(502, &body("stale_lease"), None).is_transient());
        assert!(refusal(503, &body("server_busy"), None).is_transient());
        assert!(refusal(500, b"<html>", None).is_transient());
        assert!(matches!(refusal(404, b"", None), CallError::Protocol(_)));
        assert!(matches!(refusal(302, b"", None), CallError::Protocol(_)));
        assert_eq!(
            refusal(401, b"", None),
            CallError::Edge(EdgeErrorCode::Unauthorized)
        );
    }

    #[test]
    fn lease_deadline_uses_the_server_clock() {
        let at = Instant::now();
        let reply = |server_ms| Reply {
            body: Vec::new(),
            status: 200,
            server_ms,
            at,
            r2_upload: false,
        };
        // 本机时钟与服务端差了几十年也不影响剩余时间。
        assert_eq!(
            reply(Some(1_000)).deadline(61_000),
            at + Duration::from_secs(58)
        );
        assert_eq!(reply(Some(61_000)).deadline(1_000), at);
        assert_eq!(
            reply(Some(0)).deadline(u64::MAX),
            at + MAX_LEASE - LEASE_MARGIN
        );
    }

    #[test]
    fn a_stalled_upload_can_be_abandoned() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let client = EdgeClient::new(&url, &Token::parse("pmt_abort_test").unwrap()).unwrap();
        let lease = LeaseRef {
            lease_id: "lease-0000000000000001".into(),
            request_id: format!("job-{:048x}", 1),
            epoch: 1,
            attempt: 1,
        };
        let size = MAX_DIRECT_KPROOF_BYTES + 1;
        let report = KproofReport {
            kproof_sha256: "0".repeat(64),
            kproof_size_bytes: size,
            encoding: BlobEncoding::Identity,
            encoded_size_bytes: size,
        };
        let chunk = vec![7; KPROOF_CHUNK_BYTES as usize];
        // 对端收下连接却从不读取，发送会一直卡在缓冲区里。
        let began = Instant::now();
        let abort = || began.elapsed() > Duration::from_millis(500);
        let error = client
            .kproof_chunk(&lease, &report, Some((0, &chunk)), &abort)
            .unwrap_err();
        assert!(error.is_transient(), "{error}");
        assert!(began.elapsed() > Duration::from_millis(500), "{error}");
        assert!(began.elapsed() < Duration::from_secs(10));
        drop(listener);
    }

    #[test]
    fn multipart_puts_meta_first_and_never_splits_content() {
        let meta = SubmitResultRequest {
            protocol_version: EDGE_PROTOCOL_VERSION,
            worker_id: "draft-0123456789ab".into(),
            lease: LeaseRef {
                lease_id: "lease-0000000000000001".into(),
                request_id: format!("job-{:048x}", 1),
                epoch: 1,
                attempt: 1,
            },
            elapsed_ms: 1,
            result: EdgeResult::DraftPassed(DraftPassedReport { diagnostics: None }),
        };
        let blob = b"--pmev-\r\n--\0\xff".to_vec();
        let encoded = EncodedSubmission::new(&meta, &[(PART_KPROOF, blob.clone())]).unwrap();
        let boundary = encoded.content_type.split_once("boundary=").unwrap().1;
        let mut parts = Vec::new();
        let marker = format!("--{boundary}");
        let body = encoded.segments.concat();
        let mut rest = &body[..];
        while let Some(at) = rest
            .windows(marker.len())
            .position(|w| w == marker.as_bytes())
        {
            parts.push(&rest[..at]);
            rest = &rest[at + marker.len()..];
        }
        assert_eq!(rest, b"--\r\n");
        assert_eq!(parts.len(), 3);
        assert!(String::from_utf8_lossy(parts[1]).contains("name=\"meta\""));
        assert!(parts[2].ends_with(&[&b"\r\n\r\n"[..], &blob[..], b"\r\n"].concat()));
    }
}
