//! HTTP 请求、响应校验、重定向和重试。

mod exchange;
mod request;

use std::hash::{BuildHasher, Hasher};
use std::ops::Range;
use std::time::Duration;

use ureq::http::header;
use url::Url;

use super::origin::{is_presigned, redacted};
use super::{FetchError, HttpFetcher, CANCEL_POLL};
use crate::bao_verify::BaoError;

/// 一次下载中（即使每次都有进展）允许的失败总数。
const MAX_FAILURES: u32 = 64;
const MAX_BACKOFF: Duration = Duration::from_secs(30);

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
