//! 凭证直传。中心只收到申请和完成消息，R2 只收到带签名的 PUT。
//! 不将带签名的地址写进错误、日志或完成消息。

use super::*;

#[derive(Clone)]
pub(super) struct UploadTarget {
    origin: url::Origin,
    agent: ureq::Agent,
}

fn lower_hex(text: &str, len: usize) -> bool {
    text.len() == len
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

fn r2_host(host: &str) -> bool {
    let Some(prefix) = host.strip_suffix(".r2.cloudflarestorage.com") else {
        return false;
    };
    match prefix.split_once('.') {
        None => lower_hex(prefix, 32),
        Some((account, "eu" | "us" | "fedramp")) => lower_hex(account, 32),
        _ => false,
    }
}

impl UploadTarget {
    fn new(endpoint: &str, allow_loopback: bool) -> Result<Self, &'static str> {
        const INVALID: &str =
            "invalid PMEV_R2_UPLOAD_ENDPOINT: expected an R2 account HTTPS origin";
        let url = Url::parse(endpoint).map_err(|_| INVALID)?;
        let origin = url.origin();
        // 只接受规范的源字符串，拒绝路径、用户信息、查询串、片段及解析器自动修正的地址。
        if endpoint.strip_suffix('/').unwrap_or(endpoint) != origin.ascii_serialization() {
            return Err(INVALID);
        }
        let local = allow_loopback
            && url.scheme() == "http"
            && matches!(url.host_str(), Some("127.0.0.1" | "[::1]"))
            && url.port() != Some(0);
        if !local
            && !(url.scheme() == "https"
                && url.port().is_none()
                && url.host_str().is_some_and(r2_host))
        {
            return Err(INVALID);
        }
        #[allow(deprecated)]
        let provider = rustls::crypto::ring::default_provider();
        let tls = ureq::tls::TlsConfig::builder()
            .unversioned_rustls_crypto_provider(Arc::new(provider))
            .build();
        let agent = ureq::Agent::config_builder()
            .tls_config(tls)
            .https_only(!local)
            .proxy(None)
            .http_status_as_error(false)
            .max_redirects(0)
            .max_redirects_will_error(false)
            .timeout_connect(Some(Duration::from_secs(10)))
            .build()
            .new_agent();
        Ok(Self { origin, agent })
    }

    /// 校验目标和签名覆盖的字段，签名本身由 R2 核验。请求保持原始查询串的编码与顺序。
    fn check_url(&self, raw: &str) -> Result<Duration, CallError> {
        let refused = || CallError::Protocol("refused signed upload URL".into());
        let url = Url::parse(raw).map_err(|_| refused())?;
        if url.origin() != self.origin
            || url.as_str() != raw
            || !url.username().is_empty()
            || url.password().is_some()
            || url.fragment().is_some()
            || url
                .path()
                .split('/')
                .filter(|part| !part.is_empty())
                .count()
                < 2
        {
            return Err(refused());
        }
        let mut query = std::collections::HashMap::new();
        for (key, value) in url.query_pairs() {
            if query.insert(key, value).is_some() {
                return Err(refused());
            }
        }
        let param = |key: &str| query.get(key).map(|s| s.as_ref()).unwrap_or_default();
        let ttl = param("X-Amz-Expires")
            .parse::<u64>()
            .map_err(|_| refused())?;
        if query.len() != 6
            || param("X-Amz-Algorithm") != "AWS4-HMAC-SHA256"
            || param("X-Amz-Credential").is_empty()
            || param("X-Amz-Date").is_empty()
            || !(1..=3600).contains(&ttl)
            || param("X-Amz-SignedHeaders") != "content-length;host;x-amz-meta-sha256"
            || !lower_hex(param("X-Amz-Signature"), 64)
        {
            return Err(refused());
        }
        Ok(Duration::from_secs(ttl))
    }

    fn put(
        &self,
        url: &str,
        digest: &str,
        body: &[u8],
        deadline: Instant,
        abort: &AtomicBool,
    ) -> Result<(), CallError> {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() || abort.load(Ordering::SeqCst) {
            return Err(CallError::transient("upload grant expired or cancelled"));
        }
        let budget = Duration::from_secs(60 + body.len() as u64 / MIN_UPLOAD_BYTES_PER_SEC);
        let mut source = Abortable { bytes: body, abort };
        let response = self
            .agent
            .put(url)
            .header(header::CONTENT_LENGTH, body.len())
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .header(KPROOF_UPLOAD_SHA256_HEADER, digest)
            .config()
            .timeout_global(Some(remaining.min(budget)))
            .build()
            .send(ureq::SendBody::from_reader(&mut source))
            .map_err(|error| CallError::transient(describe(&error)))?;
        // PUT 的成功不是验收。中心仍需独立拉取、校验并提交终审；永不回传 R2 的正文或响应头。
        let status = response.status().as_u16();
        match status {
            200 | 204 if source.bytes.is_empty() => Ok(()),
            401 | 403 | 408 | 425 | 429 | 500..=599 => Err(CallError::Transient {
                reason: format!("object upload returned {status}"),
                retry_after: retry_after(response.headers()),
            }),
            _ => Err(CallError::Protocol(format!(
                "unexpected object upload status {status}"
            ))),
        }
    }
}

impl EncodedSubmission {
    fn json(
        path: &'static str,
        message: &impl EdgeMessage,
        slot: Option<&LeaseRef>,
    ) -> Result<Self, CallError> {
        let body = encode(message)?;
        Ok(Self {
            path,
            chunk_session: None,
            queued_fault_guard: None,
            slot_lease: slot.map(|lease| lease.lease_id.clone()),
            content_type: "application/json".into(),
            total_len: body.len(),
            segments: Arc::new(vec![body]),
            compile_header: None,
        })
    }
}

impl EdgeClient {
    pub fn with_r2_upload_endpoint(mut self, endpoint: &str) -> Result<Self, String> {
        self.r2 = Some(UploadTarget::new(endpoint, self.is_plain_loopback())?);
        Ok(self)
    }

    /// 仅 PUT 可重试时重取短效地址。成功后调用者只重发同一份完成消息。
    pub fn upload_r2(
        &self,
        submit: &SubmitResultRequest,
        body: &Arc<Vec<u8>>,
        digest: &str,
        abort: &dyn Fn() -> bool,
    ) -> Result<EncodedSubmission, CallError> {
        let (Some(target), EdgeResult::KproofUploaded(report)) = (&self.r2, &submit.result) else {
            return Err(CallError::Protocol("direct upload unavailable".into()));
        };
        if report.encoded_size_bytes != body.len() as u64 {
            return Err(CallError::Protocol("certificate length mismatch".into()));
        }
        let request = KproofUploadTicketRequest {
            protocol_version: EDGE_PROTOCOL_VERSION,
            worker_id: self.worker_id.clone(),
            lease: submit.lease.clone(),
            kproof: report.clone(),
            encoded_sha256: digest.to_owned(),
        };
        let ticket = EncodedSubmission::json(PATH_KPROOF_UPLOAD_TICKET, &request, None)?;
        let reply = self.upload(&ticket, KproofUploadTicketResponse::MAX_BYTES, abort)?;
        let grant = decode::<KproofUploadTicketResponse>(&reply)?;
        let ttl = target.check_url(&grant.put_url)?;
        let deadline = reply
            .deadline(grant.expires_at_ms)
            .min(reply.at + ttl.saturating_sub(LEASE_MARGIN));
        let complete = EncodedSubmission::json(
            PATH_KPROOF_UPLOAD_COMPLETE,
            &KproofUploadCompleteRequest {
                protocol_version: EDGE_PROTOCOL_VERSION,
                submit: submit.clone(),
                upload_id: grant.upload_id,
                encoded_sha256: request.encoded_sha256.clone(),
            },
            Some(&submit.lease),
        )?;
        let body = Arc::clone(body);
        let target = target.clone();
        // 不让含有中心令牌的 EdgeClient 进入 PUT 请求。
        Self::run_upload(&|| abort() || Instant::now() >= deadline, move |flag| {
            target.put(
                &grant.put_url,
                &request.encoded_sha256,
                &body,
                deadline,
                flag,
            )
        })?;
        Ok(complete)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_pinned_r2_account_origins_or_local_test_servers_are_allowed() {
        let account = "a".repeat(32);
        for suffix in ["", ".us", ".eu", ".fedramp"] {
            let origin = format!("https://{account}{suffix}.r2.cloudflarestorage.com/");
            assert!(UploadTarget::new(&origin, false).is_ok());
        }
        for local in ["http://127.0.0.1:8000", "http://[::1]:9000"] {
            assert!(UploadTarget::new(local, true).is_ok());
            assert!(UploadTarget::new(local, false).is_err());
        }
        let origin = format!("https://{account}.r2.cloudflarestorage.com");
        for invalid in [
            "".into(),
            "http://localhost:8000".into(),
            "https://r2.cloudflarestorage.com".into(),
            "https://x.r2.cloudflarestorage.com".into(),
            origin.replace("https", "http"),
            origin.replace("://", "://name:pmt_secret@"),
            format!("{origin}.example.org"),
            format!("{origin}:9443"),
            format!("{origin}/bucket"),
            format!("{origin}?pmt_secret"),
            format!("{origin}#pmt_secret"),
            format!("{origin}/../"),
        ] {
            let error = UploadTarget::new(&invalid, true).err().unwrap();
            assert!(!error.contains("pmt_secret"));
        }
    }

    #[test]
    fn wrong_origin_or_unsigned_metadata_is_rejected_without_echoing_url() {
        let origin = "http://127.0.0.1:8000";
        let target = UploadTarget::new(origin, true).unwrap();
        let signed = format!(
            "{origin}/bucket/object?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Date=20261227T123000Z&X-Amz-Credential=test&X-Amz-Expires=60&X-Amz-SignedHeaders=content-length%3Bhost%3Bx-amz-meta-sha256&X-Amz-Signature={}",
            "c".repeat(64)
        );
        assert_eq!(target.check_url(&signed), Ok(Duration::from_secs(60)));
        for invalid in [
            signed.replace("8000", "8001"),
            signed.replace("127.0.0.1", "127.0.0.2"),
            signed.replace("://", "://pmt_secret@"),
            signed.replace("Expires=60", "Expires=0"),
            signed.replace("Expires=60", "Expires=3601"),
            signed.replace("content-length%3B", ""),
            signed.replace("%3Bx-amz-meta-sha256", ""),
            signed.replace("X-Amz-Signature", "ignored"),
            format!("{signed}&X-Amz-Expires=60"),
            format!("{signed}#pmt_secret"),
        ] {
            let error = format!("{:?}", target.check_url(&invalid).unwrap_err());
            assert!(
                !error.contains("pmt_secret")
                    && !error.contains("X-Amz")
                    && !error.contains(origin)
            );
        }
    }
}
