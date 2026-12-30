use super::{
    part_writer, PartSpec, StoredPart, Upload, UploadError, UploadTimeouts, MAX_META_BYTES,
};
use axum::body::{Body, Bytes};
use axum::http::{header, HeaderMap};
use futures_util::StreamExt;
use multer::{Field, Multipart};
use pmev_contract::edge_v2::{MAX_DIRECT_KPROOF_BYTES, PART_META};
use std::future::Future;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{ready, Poll};
use std::time::Duration;
use tokio::sync::mpsc;
use tokio::time::{timeout, timeout_at, Instant};

/// Boundary, part headers and line breaks around one part.
const PART_OVERHEAD: u64 = 4 * 1024;
const DISCARD_WAIT: Duration = Duration::from_secs(20);
const MAX_UPLOAD_BYTES: u64 = 128 * 1024 + MAX_DIRECT_KPROOF_BYTES;

#[derive(Clone, Copy)]
pub(super) struct Clock {
    idle: Duration,
    end: Instant,
}

/// Bytes that may still be taken from the connection. The parser reads ahead as far
/// as it can, so an empty budget pauses the stream instead of failing it. Only a
/// caller that cannot continue without more bytes reports the excess.
pub(super) struct Meter {
    left: AtomicU64,
    paused: AtomicBool,
}

impl Meter {
    fn grant(&self, bytes: u64) {
        self.left.fetch_add(bytes, Ordering::Relaxed);
        self.paused.store(false, Ordering::Relaxed);
    }

    async fn step<T>(
        &self,
        clock: Clock,
        read: impl Future<Output = multer::Result<T>>,
    ) -> Result<T, UploadError> {
        tokio::pin!(read);
        let within_budget = std::future::poll_fn(|cx| match read.as_mut().poll(cx) {
            Poll::Ready(result) => Poll::Ready(result.map_err(|_| UploadError::Invalid)),
            Poll::Pending if self.paused.load(Ordering::Relaxed) => {
                Poll::Ready(Err(UploadError::TooLarge))
            }
            Poll::Pending => Poll::Pending,
        });
        timeout_at(clock.end.min(Instant::now() + clock.idle), within_budget)
            .await
            .map_err(|_| UploadError::Timeout)?
    }
}

impl Upload {
    /// Read the announcement. Call this only after authentication.
    pub async fn open(
        headers: &HeaderMap,
        body: Body,
        timeouts: UploadTimeouts,
    ) -> Result<(Vec<u8>, Self), UploadError> {
        let boundary = headers
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| multer::parse_boundary(value).ok())
            .filter(|boundary| (1..=70).contains(&boundary.len()))
            .ok_or(UploadError::Invalid)?;
        let meter = Arc::new(Meter {
            left: AtomicU64::new(MAX_META_BYTES as u64 + PART_OVERHEAD),
            paused: AtomicBool::new(false),
        });
        let metered = {
            let meter = meter.clone();
            let mut data = body.into_data_stream();
            futures_util::stream::poll_fn(move |cx| {
                let left = meter.left.load(Ordering::Relaxed);
                if left == 0 {
                    // Polled again by `step` after the budget has grown.
                    meter.paused.store(true, Ordering::Relaxed);
                    return Poll::Pending;
                }
                let next = ready!(data.poll_next_unpin(cx));
                if let Some(Ok(chunk)) = &next {
                    let rest = left.saturating_sub(chunk.len() as u64);
                    meter.left.store(rest, Ordering::Relaxed);
                }
                Poll::Ready(next)
            })
        };
        let mut upload = Self {
            multipart: Multipart::new(metered, boundary),
            meter,
            clock: Clock {
                idle: timeouts.idle,
                end: Instant::now() + timeouts.total,
            },
        };
        let mut field = upload.expect_part(PART_META).await?;
        let mut meta = Vec::new();
        while let Some(chunk) = upload.next_chunk(&mut field).await? {
            if meta.len() + chunk.len() > MAX_META_BYTES {
                return Err(UploadError::TooLarge);
            }
            meta.extend_from_slice(&chunk);
        }
        drop(field);
        Ok((meta, upload))
    }

    /// Receive exactly the announced attachments, in order, into files in `dir`.
    pub async fn receive(
        mut self,
        specs: Vec<PartSpec>,
        dir: &Path,
    ) -> Result<Vec<StoredPart>, UploadError> {
        // More than announced is not what was announced, whichever check sees it first.
        // `TooLarge` is for announcements beyond a limit; nodes report that as a fault.
        let result = match self.receive_parts(specs, dir).await {
            Err(UploadError::TooLarge) => Err(UploadError::Invalid),
            result => result,
        };
        if result.is_err() {
            self.discard().await;
        }
        result
    }

    async fn receive_parts(
        &mut self,
        specs: Vec<PartSpec>,
        dir: &Path,
    ) -> Result<Vec<StoredPart>, UploadError> {
        let budget = specs
            .iter()
            .fold(PART_OVERHEAD, |sum, spec| {
                sum.saturating_add(spec.encoded_size)
                    .saturating_add(PART_OVERHEAD)
            })
            .min(MAX_UPLOAD_BYTES);
        self.meter.grant(budget);
        let mut stored = Vec::with_capacity(specs.len());
        for spec in specs {
            let mut field = self.expect_part(spec.name).await?;
            let (chunks, writer) = part_writer(spec, dir);
            // The writer sees the channel close when feeding ends, for whatever reason
            // and even if this future is dropped, and then removes an incomplete file.
            let fed = self.feed(&mut field, chunks).await;
            let written = writer.await.map_err(|_| UploadError::Storage)?;
            fed?;
            stored.push(written?);
        }
        let next = self.meter.step(self.clock, self.multipart.next_field());
        match next.await? {
            None => Ok(stored),
            Some(_) => Err(UploadError::Invalid),
        }
    }

    /// Read and discard the rest of the body, within limits. Answering while the
    /// client still sends could reset the connection and lose the answer.
    pub async fn discard(mut self) {
        self.meter.grant(MAX_UPLOAD_BYTES);
        let _ = timeout(DISCARD_WAIT, async {
            while let Ok(Some(_)) = self.multipart.next_field().await {}
        })
        .await;
    }

    async fn feed(
        &self,
        field: &mut Field<'static>,
        chunks: mpsc::Sender<Bytes>,
    ) -> Result<(), UploadError> {
        while let Some(chunk) = self.next_chunk(field).await? {
            // The writer gave up; it reports why.
            if chunks.send(chunk).await.is_err() {
                break;
            }
        }
        Ok(())
    }

    async fn expect_part(&mut self, name: &str) -> Result<Field<'static>, UploadError> {
        let next = self.meter.step(self.clock, self.multipart.next_field());
        match next.await? {
            Some(field) if field.name() == Some(name) => Ok(field),
            _ => Err(UploadError::Invalid),
        }
    }

    async fn next_chunk(&self, field: &mut Field<'static>) -> Result<Option<Bytes>, UploadError> {
        self.meter.step(self.clock, field.chunk()).await
    }
}
