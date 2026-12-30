use std::io::{self, Read};
use std::ops::Range;
use std::sync::atomic::AtomicBool;
use std::sync::{mpsc, Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use ureq::http::{header, HeaderMap};
use url::Url;

use crate::r2_fetcher::origin::{is_presigned, redacted};
use crate::r2_fetcher::{request_time, FetchError, HttpFetcher, CANCEL_POLL};

const READ_BUFFER: usize = 64 * 1024;
const QUEUED_CHUNKS: usize = 4;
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
    /// 在独立线程里完成一次请求，最多读取 `limit` 字节响应体。
    ///
    /// 阻塞的套接字调用无法中途打断，放在独立线程里，取消时调用方可以立即返回；
    /// 被放弃的线程在下一次交出数据或超时后自行结束。
    pub(super) fn exchange(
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
}

pub(super) struct Head {
    pub(super) url: Url,
    pub(super) status: u16,
    pub(super) headers: HeaderMap,
    pub(super) content_length: Option<u64>,
}

impl Head {
    pub(super) fn status_error(&self) -> FetchError {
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

    pub(super) fn ended_early(&self) -> FetchError {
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

pub(super) struct Body {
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

    pub(super) fn next(&mut self) -> Result<Option<Vec<u8>>, FetchError> {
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

fn transport(url: &Url, error: &io::Error) -> FetchError {
    FetchError::Transport {
        url: redacted(url),
        reason: format!("reading body: {}", error.kind()),
    }
}
