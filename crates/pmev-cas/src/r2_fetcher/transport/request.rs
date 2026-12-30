use std::io::{self, Read};
use std::ops::Range;
use std::time::Duration;

use ureq::http::{header, HeaderMap, Response};
use url::Url;

use crate::r2_fetcher::origin::{is_presigned, redacted};
use crate::r2_fetcher::{request_time, FetchError, HttpFetcher};

const MAX_REDIRECT_DRAIN_BYTES: u64 = 4 * 1024;

impl HttpFetcher {
    /// 发送请求并跟随重定向，返回最终地址与响应。每次重试都从原始地址开始，
    /// 因为重定向得到的临时签名地址可能已经过期。
    pub(super) fn send(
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
