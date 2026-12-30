use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::{request_time, FetchConfig, FetchError, HttpFetcher, RangeSource};
use crate::inflight_gate::InflightRawGate;
use crate::packfile::{UnpackerLimits, MAX_LCAS_LEN};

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

    pub(super) fn new_delta_deadline(&self) -> Instant {
        Instant::now() + self.config.delta_budget.min(Duration::from_secs(60))
    }

    /// Start one job's optional-update budget. Source clones, all base and
    /// overlay packs, and any retries share the same monotonic deadline.
    pub fn for_preparation(&self, cancel: Arc<AtomicBool>) -> Self {
        let mut fetcher = self.with_cancel(cancel);
        fetcher.delta_deadline = Some(self.new_delta_deadline());
        fetcher
    }

    pub(super) fn check_cancel(&self) -> Result<(), FetchError> {
        request_time(&self.cancel, self.request_deadline).map(|_| ())
    }
}
