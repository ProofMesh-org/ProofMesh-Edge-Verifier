//! HTTP 请求、响应解码与错误分类。

use super::*;
use ureq::http::HeaderMap;

impl EdgeClient {
    pub(super) fn message<M: EdgeMessage>(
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
    pub(super) fn post_reader(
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
            let queued = status == 200
                && response
                    .headers()
                    .get(HEADER_ACCEPT_QUEUED_KPROOF)
                    .is_some_and(|v| v == ACCEPT_QUEUED_KPROOF_VALUE);
            self.accepts_queued_kproof.store(queued, Ordering::Relaxed);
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
        let encodings = response.headers().get_all(header::CONTENT_ENCODING);
        let mut values = encodings.iter();
        let first = values.next();
        let encoding = first
            .and_then(|v| v.to_str().ok())
            .map(|v| v.trim().to_ascii_lowercase());
        // A 413 can turn into a resource report. Require an unambiguous encoding.
        if status == 413
            && first.is_some()
            && (values.next().is_some() || encoding.as_deref().is_none_or(str::is_empty))
        {
            return Err(refusal(status, &[], retry_after));
        }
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

pub(super) fn encode(request: &impl EdgeMessage) -> Result<Vec<u8>, CallError> {
    request
        .encode()
        .map_err(|error| CallError::Protocol(format!("cannot encode request: {error}")))
}

pub(super) fn decode<M: EdgeMessage>(reply: &Reply) -> Result<M, CallError> {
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

fn error_code(body: &[u8]) -> Option<EdgeErrorCode> {
    // Both identity and zstd read one extra byte. Never parse a truncated prefix.
    if body.len() as u64 > MAX_ERROR_BODY {
        return None;
    }
    let code = serde_json::from_slice::<EdgeErrorBody>(body).ok()?.error;
    if code == EdgeErrorCode::PayloadTooLarge {
        // Serde also accepts a positional struct array and an externally tagged
        // unit variant. Only an object with a string error can trigger a fault.
        let value: serde_json::Value = serde_json::from_slice(body).ok()?;
        value.get("error")?.as_str()?;
    }
    Some(code)
}

/// 错误码与状态码必须相符，否则可能是中间代理的页面，不能据此丢弃任务。
pub(super) fn refusal(status: u16, body: &[u8], retry_after: Option<Duration>) -> CallError {
    use EdgeErrorCode::*;
    let code = error_code(body).filter(|code| {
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

pub(super) fn retry_after(headers: &HeaderMap) -> Option<Duration> {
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
pub(super) fn describe(error: &ureq::Error) -> String {
    match error {
        ureq::Error::Timeout(_) => "timed out".into(),
        ureq::Error::HostNotFound => "host not found".into(),
        ureq::Error::Io(error) => format!("network error: {}", error.kind()),
        _ => "connection or protocol error".into(),
    }
}
