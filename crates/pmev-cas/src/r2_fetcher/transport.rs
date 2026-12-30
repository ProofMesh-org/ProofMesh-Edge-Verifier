//! HTTP 请求、响应校验、重定向和重试。

use std::hash::{BuildHasher, Hasher};
use std::io::{self, Read};
use std::ops::Range;
use std::sync::atomic::AtomicBool;
use std::sync::{mpsc, Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use ureq::http::{header, HeaderMap, Response};
use url::Url;

use super::origin::{is_presigned, redacted};
use super::{request_time, FetchError, HttpFetcher, CANCEL_POLL};
use crate::bao_verify::BaoError;

/// 一次下载中（即使每次都有进展）允许的失败总数。
const MAX_FAILURES: u32 = 64;
const MAX_BACKOFF: Duration = Duration::from_secs(30);
const READ_BUFFER: usize = 64 * 1024;
const QUEUED_CHUNKS: usize = 4;
const MAX_REDIRECT_DRAIN_BYTES: u64 = 4 * 1024;
/// Persistent fetch thread pool size (eliminates per-HTTP-request OS thread churn).
const FETCH_OP_POOL_WORKERS: usize = 8;

type FetchOp = Box<dyn FnOnce() + Send + 'static>;

fn fetch_op_pool() -> &'static mpsc::SyncSender<FetchOp> {
    static POOL: OnceLock<mpsc::SyncSender<FetchOp>> = OnceLock::new();
    POOL.get_or_init(|| {
        let (tx, rx) = mpsc::sync_channel::<FetchOp>(FETCH_OP_POOL_WORKERS * 2);
        let shared_rx = Arc::new(Mutex::new(rx));
        for idx in 0..FETCH_OP_POOL_WORKERS {
            let rx = Arc::clone(&shared_rx);
            let _ = std::thread::Builder::new()
                .name(format!("pmev-fetch-{idx}"))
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

impl HttpFetcher {
    /// 发一次 Range 请求，响应体按到达顺序交给 `sink`。
    pub(super) fn request_range(
        &self,
        url: &Url,
        range: Range<u64>,
        total: u64,
        sink: &mut dyn FnMut(&[u8]) -> Result<(), BaoError>,
    ) -> Result<(), FetchError> {
        let len = range.end - range.start;
        // 多读一个字节，用来发现超长的响应体。
        let (head, mut body) = self.exchange(url, Some(range.clone()), len + 1)?;
        let bad = |reason| FetchError::BadResponse {
            url: redacted(&head.url),
            reason,
        };
        match head.status {
            206 => {
                let expected = format!("bytes {}-{}/{total}", range.start, range.end - 1);
                let mut actual = head.headers.get_all(header::CONTENT_RANGE).iter();
                if actual
                    .next()
                    .is_none_or(|value| value.as_bytes() != expected.as_bytes())
                    || actual.next().is_some()
                {
                    return Err(bad("content-range does not match the request"));
                }
                if head.content_length.is_some_and(|n| n != len) {
                    return Err(bad("content-length does not match the request"));
                }
            }
            // 兼容会忽略 Range 的公开源站。R2 预签名 Range 必须精确返回 206。
            200 if range.start == 0 && !is_presigned(&head.url) => {
                if head.content_length.is_some_and(|n| n != total) {
                    return Err(bad("content-length does not match the object"));
                }
            }
            200 => return Err(bad("server ignored the range request")),
            _ => return Err(head.status_error()),
        }
        let prefix_of_whole = head.status == 200 && len < total;
        let mut received = 0u64;
        while let Some(chunk) = body.next()? {
            let mut chunk = chunk.as_slice();
            if prefix_of_whole {
                // 差值不超过块长，窄化不会截断。
                let wanted = (len - received).min(chunk.len() as u64);
                chunk = &chunk[..wanted as usize];
            }
            received += chunk.len() as u64;
            sink(chunk)?;
            if prefix_of_whole && received == len {
                break;
            }
        }
        if received < len {
            return Err(head.ended_early());
        }
        Ok(())
    }

    /// 下载不超过 `limit` 字节的小文档。内容未经校验，只供本模块内立即校验。
    pub(super) fn document(&self, url: &str, limit: u64) -> Result<Vec<u8>, FetchError> {
        let url = self.parse_url(url)?;
        let mut failures = 0;
        loop {
            match self.request_document(&url, limit) {
                Ok(bytes) => return Ok(bytes),
                Err(error) => {
                    failures += 1;
                    self.pause_or_fail(error, failures, failures)?;
                }
            }
        }
    }

    fn request_document(&self, url: &Url, limit: u64) -> Result<Vec<u8>, FetchError> {
        let (head, mut body) = self.exchange(url, None, limit.saturating_add(1))?;
        if head.status != 200 {
            return Err(head.status_error());
        }
        if head.content_length.is_some_and(|len| len > limit) {
            return Err(FetchError::TooLarge { limit });
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = body.next()? {
            bytes.extend_from_slice(&chunk);
        }
        let len = bytes.len() as u64;
        if len > limit {
            return Err(FetchError::TooLarge { limit });
        }
        if head.content_length.is_some_and(|declared| declared != len) {
            return Err(head.ended_early());
        }
        Ok(bytes)
    }

    // ------------------------------------------------------------ 传输

    /// 在独立线程里完成一次请求，最多读取 `limit` 字节响应体。
    ///
    /// 阻塞的套接字调用无法中途打断，放在独立线程里，取消时调用方可以立即返回；
    /// 被放弃的线程在下一次交出数据或超时后自行结束。
    fn exchange(
        &self,
        url: &Url,
        range: Option<Range<u64>>,
        limit: u64,
    ) -> Result<(Head, Body), FetchError> {
        self.check_cancel()?;
        let (events, receiver) = mpsc::sync_channel(QUEUED_CHUNKS);
        let fetcher = self.clone();
        let target = url.clone();
        let task: FetchOp = Box::new(move || {
            // 接收端消失说明调用方已放弃，发送失败时直接结束。
            if let Err(error) = fetcher.transfer(&target, range.as_ref(), limit, &events) {
                let _ = events.send(Err(error));
            }
        });
        if let Err(mpsc::TrySendError::Full(task) | mpsc::TrySendError::Disconnected(task)) =
            fetch_op_pool().try_send(task)
        {
            std::thread::Builder::new()
                .name("pmev-fetch-overflow".to_owned())
                .spawn(task)
                .map_err(|error| transport(url, &error))?;
        }
        let mut body = Body {
            receiver,
            cancel: self.cancel.clone(),
            deadline: self.request_deadline,
        };
        match body.event()? {
            Some(Event::Head(head)) => Ok((head, body)),
            _ => Err(FetchError::Transport {
                url: redacted(url),
                reason: "transfer aborted".to_owned(),
            }),
        }
    }

    fn transfer(
        &self,
        url: &Url,
        range: Option<&Range<u64>>,
        limit: u64,
        events: &mpsc::SyncSender<Result<Event, FetchError>>,
    ) -> Result<(), FetchError> {
        let (url, response) = self.send(url, range, limit)?;
        let head = Head {
            url: url.clone(),
            status: response.status().as_u16(),
            headers: response.headers().clone(),
            content_length: response.body().content_length(),
        };
        let read_body = matches!(head.status, 200 | 206);
        if events.send(Ok(Event::Head(head))).is_err() || !read_body {
            return Ok(());
        }
        // Coalesce multiple 16 KiB TLS reads into each 64 KiB chunk buffer before
        // sending across the channel (~4x fewer allocations & zero-fills on bulk streams).
        let mut body = response.into_body().into_reader().take(limit);
        loop {
            let mut chunk = vec![0; READ_BUFFER];
            let mut filled = 0usize;
            while filled < READ_BUFFER {
                self.check_cancel()?;
                match read_some(&mut body, &mut chunk[filled..]) {
                    Ok(0) => break,
                    Ok(count) => filled += count,
                    Err(error) => {
                        if filled > 0 {
                            chunk.truncate(filled);
                            let _ = events.send(Ok(Event::Chunk(chunk)));
                        }
                        return Err(transport(&url, &error));
                    }
                }
            }
            if filled == 0 {
                break;
            }
            chunk.truncate(filled);
            if events.send(Ok(Event::Chunk(chunk))).is_err() {
                break;
            }
        }
        Ok(())
    }

    /// 发送请求并跟随重定向，返回最终地址与响应。每次重试都从原始地址开始，
    /// 因为重定向得到的临时签名地址可能已经过期。
    fn send(
        &self,
        url: &Url,
        range: Option<&Range<u64>>,
        body_len: u64,
    ) -> Result<(Url, Response<ureq::Body>), FetchError> {
        let body_timeout =
            Duration::from_secs(30 + body_len / self.config.min_bytes_per_sec.max(1));
        let mut url = url.clone();
        for _ in 0..=self.config.max_redirects {
            self.check_cancel()?;
            let mut request = self
                .agent
                .get(url.as_str())
                .header(header::ACCEPT_ENCODING, "identity");
            if let Some(range) = range {
                let value = format!("bytes={}-{}", range.start, range.end - 1);
                request = request.header(header::RANGE, value);
            }
            let mut options = request.config().timeout_recv_body(Some(body_timeout));
            if let Some(remaining) = request_time(&self.cancel, self.request_deadline)? {
                // Also bound the blocking transport after the receiver exits.
                options = options.timeout_global(Some(remaining));
            }
            if is_presigned(&url) {
                // 私有 GET 与直传使用相同的直连策略，不从进程环境继承代理凭据。
                options = options.proxy(None);
            }
            let response = options
                .build()
                .call()
                .map_err(|error| FetchError::Transport {
                    url: redacted(&url),
                    reason: describe(&error),
                })?;
            if !matches!(response.status().as_u16(), 301 | 302 | 303 | 307 | 308) {
                if response.status().is_success() {
                    let headers = response.headers();
                    let bad = |reason| FetchError::BadResponse {
                        url: redacted(&url),
                        reason,
                    };
                    if !is_identity(headers) {
                        return Err(bad("unexpected content-encoding"));
                    }
                    if headers.contains_key(header::CONTENT_LENGTH)
                        && (headers.contains_key(header::TRANSFER_ENCODING)
                            || headers.get_all(header::CONTENT_LENGTH).iter().count() != 1)
                    {
                        return Err(bad("ambiguous response length"));
                    }
                    if response.status().as_u16() == 200
                        && headers.contains_key(header::CONTENT_RANGE)
                    {
                        return Err(bad("unexpected content-range"));
                    }
                }
                return Ok((url, response));
            }
            // 签名绑定原始对象和主机。即使是同源跳转也不能据此换对象或续期。
            if is_presigned(&url) {
                return Err(FetchError::BadUrl("redirect from a presigned url"));
            }
            let target = response
                .headers()
                .get(header::LOCATION)
                .and_then(|value| value.to_str().ok())
                .and_then(|value| url.join(value).ok())
                .ok_or(FetchError::BadUrl("redirect without a valid location"))?;
            // Drain bounded redirect body so ureq returns the origin socket to the
            // keep-alive pool (e.g. repeated GitHub Releases / R2 302 redirects).
            let _ = io::copy(
                &mut response
                    .into_body()
                    .into_reader()
                    .take(MAX_REDIRECT_DRAIN_BYTES),
                &mut io::sink(),
            );
            url = self.check_url(target)?;
        }
        Err(FetchError::TooManyRedirects)
    }

    pub(super) fn pause_or_fail(
        &self,
        error: FetchError,
        stalled: u32,
        failures: u32,
    ) -> Result<(), FetchError> {
        if !error.is_transient() || stalled >= self.config.max_attempts || failures >= MAX_FAILURES
        {
            return Err(error);
        }
        let exponential = self
            .config
            .backoff_base
            .saturating_mul(1 << (stalled - 1).min(10));
        // 错开大量节点同时重试的时刻。
        let random = std::hash::RandomState::new().build_hasher().finish() % 1024;
        let jitter = exponential.saturating_mul(random as u32) / 2048;
        let requested = match &error {
            FetchError::Status { retry_after, .. } => retry_after.unwrap_or_default(),
            _ => Duration::ZERO,
        };
        let mut left = (exponential + jitter).max(requested).min(MAX_BACKOFF);
        while !left.is_zero() {
            self.check_cancel()?;
            let step = left.min(CANCEL_POLL);
            std::thread::sleep(step);
            left -= step;
        }
        self.check_cancel()
    }
}

struct Head {
    url: Url,
    status: u16,
    headers: HeaderMap,
    content_length: Option<u64>,
}

impl Head {
    fn status_error(&self) -> FetchError {
        let retry_after = self
            .headers
            .get(header::RETRY_AFTER)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.trim().parse().ok())
            .map(Duration::from_secs);
        FetchError::Status {
            url: redacted(&self.url),
            status: self.status,
            retry_after,
            presigned: is_presigned(&self.url),
        }
    }

    fn ended_early(&self) -> FetchError {
        FetchError::Transport {
            url: redacted(&self.url),
            reason: "response body ended early".to_owned(),
        }
    }
}

enum Event {
    Head(Head),
    Chunk(Vec<u8>),
}

struct Body {
    deadline: Option<Instant>,
    receiver: mpsc::Receiver<Result<Event, FetchError>>,
    cancel: Arc<AtomicBool>,
}

impl Body {
    fn event(&mut self) -> Result<Option<Event>, FetchError> {
        loop {
            let wait = request_time(&self.cancel, self.deadline)?
                .unwrap_or(CANCEL_POLL)
                .min(CANCEL_POLL);
            match self.receiver.recv_timeout(wait) {
                Ok(event) => return event.map(Some),
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => return Ok(None),
            }
        }
    }

    fn next(&mut self) -> Result<Option<Vec<u8>>, FetchError> {
        Ok(match self.event()? {
            Some(Event::Chunk(chunk)) => Some(chunk),
            _ => None,
        })
    }
}

fn read_some(reader: &mut impl Read, buffer: &mut [u8]) -> io::Result<usize> {
    loop {
        match reader.read(buffer) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            result => return result,
        }
    }
}

fn is_identity(headers: &HeaderMap) -> bool {
    headers
        .get_all(header::CONTENT_ENCODING)
        .iter()
        .all(|value| value.as_bytes().eq_ignore_ascii_case(b"identity"))
}

/// ureq 的错误文本可能带完整地址，这里只保留类别。
fn describe(error: &ureq::Error) -> String {
    match error {
        ureq::Error::Timeout(_) => "timed out".to_owned(),
        ureq::Error::HostNotFound => "host not found".to_owned(),
        ureq::Error::Io(error) => format!("i/o error: {}", error.kind()),
        _ => "connection or protocol error".to_owned(),
    }
}

fn transport(url: &Url, error: &io::Error) -> FetchError {
    FetchError::Transport {
        url: redacted(url),
        reason: format!("reading body: {}", error.kind()),
    }
}
